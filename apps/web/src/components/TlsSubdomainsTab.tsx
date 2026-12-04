import { Fragment, useState } from 'react';
import { AlertTriangle, ChevronDown, ChevronRight, Terminal } from 'lucide-react';
import type { CertInfo, TlsEndpointResult } from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { friendlyHostName, statusLabel, verdictToTone } from '../lib/scan-model';
import { AreaSummaryCard, type SummaryBarRow, type SummaryTone } from './AreaSummaryCard';
import { CopyButton, VerdictBadge } from './VerdictBadge';

interface TlsSubdomainsTabProps {
  domain: string;
  apex?: TlsEndpointResult;
  subdomains: TlsEndpointResult[];
  streaming?: boolean;
}

function CertChainNode({ cert, index, total }: { cert: CertInfo; index: number; total: number }) {
  const roleLabel =
    index === 0
      ? 'LEAF'
      : index === total - 1 && cert.isSelfSigned
        ? 'ROOT'
        : index === total - 1
          ? 'ISSUER / ROOT'
          : `INTERMEDIATE ${index}`;

  return (
    <div className="cert-node">
      <div className="cert-node-top">
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
          <span className="cert-role-tag">{roleLabel}</span>
          <span className="mono" style={{ fontSize: 12, fontWeight: 500 }}>
            {cert.subject}
          </span>
        </div>
        <VerdictBadge verdict={cert.verdict} />
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 14px', fontSize: 11.5, color: 'var(--ink-secondary)' }}>
        <span>
          Key:{' '}
          <strong className="mono" style={{ color: 'var(--ink-primary)' }}>
            {cert.keyAlgorithm} {cert.keyBits}-bit{cert.curve ? ` (${cert.curve})` : ''}
          </strong>
        </span>
        <span>
          Sig: <span className="mono">{cert.signatureAlgorithm}</span>
        </span>
        <span>
          Issuer: <span>{cert.issuer}</span>
        </span>
        <span className="mono">
          {cert.validFrom.slice(0, 10)} → {cert.validTo.slice(0, 10)}
        </span>
      </div>
      {cert.note && <div style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>{cert.note}</div>}
    </div>
  );
}

function oldProtocolText(ep: TlsEndpointResult, isSimple: boolean): string {
  const w = ep.wire;
  if (!w) return ep.errorCode ? 'unreachable' : '—';
  const ver = w.negotiatedVersion ?? '';
  if (/1\.2/.test(ver) && !/1\.3/.test(ver)) {
    return isSimple ? 'Old version only' : 'TLS 1.2 only';
  }
  if (w.tls12Supported) {
    return isSimple ? 'Old fallback on' : 'TLS 1.2 allowed';
  }
  return isSimple ? 'Modern only' : 'TLS 1.3 only';
}

export function TlsSubdomainsTab({ domain, apex, subdomains, streaming }: TlsSubdomainsTabProps) {
  const { isSimple } = useAudience();
  const [expandedHosts, setExpandedHosts] = useState<Set<string>>(() => new Set());

  const endpoints: TlsEndpointResult[] = [
    ...(apex ? [apex] : []),
    ...subdomains,
  ];

  // Sort outdated first so attention goes straight to problems (matching Website.png)
  const toneOrder: Record<SummaryTone, number> = { bad: 0, warn: 1, unknown: 2, good: 3 };
  const sorted = [...endpoints].sort(
    (a, b) => toneOrder[verdictToTone(a.verdict)] - toneOrder[verdictToTone(b.verdict)],
  );

  const toggleHost = (rowKey: string) => {
    setExpandedHosts((prev) => {
      const next = new Set(prev);
      if (next.has(rowKey)) next.delete(rowKey);
      else next.add(rowKey);
      return next;
    });
  };

  if (endpoints.length === 0) {
    return (
      <div className="qf-card-panel">
        <div className="clean-empty-state">
          {streaming
            ? isSimple
              ? `Checking ${domain} and hidden web addresses…`
              : `Probing ${domain} and discovered subdomains over TLS 1.3 RFC 10024…`
            : 'No web addresses were probed.'}
        </div>
      </div>
    );
  }

  const exposedCount = endpoints.filter((e) => verdictToTone(e.verdict) === 'bad').length;
  const unitTones: SummaryTone[] = sorted.map((e) => verdictToTone(e.verdict));

  // Build breakdown bars: Technical = key exchange groups, Simple = plain-English status buckets
  let bars: SummaryBarRow[] = [];
  if (isSimple) {
    const safe = unitTones.filter((t) => t === 'good').length;
    const warn = unitTones.filter((t) => t === 'warn').length;
    const bad = unitTones.filter((t) => t === 'bad').length;
    const unk = unitTones.filter((t) => t === 'unknown').length;
    bars = [
      { key: 'good', label: 'Quantum-safe', pct: Math.round((safe / endpoints.length) * 100), tone: 'good' },
      ...(warn > 0
        ? [{ key: 'warn', label: 'Halfway', pct: Math.round((warn / endpoints.length) * 100), tone: 'warn' as SummaryTone }]
        : []),
      { key: 'bad', label: 'Needs upgrade', pct: Math.round((bad / endpoints.length) * 100), tone: 'bad' },
      ...(unk > 0
        ? [{ key: 'unk', label: 'Not checked', pct: Math.round((unk / endpoints.length) * 100), tone: 'unknown' as SummaryTone }]
        : []),
    ];
  } else {
    const groupMap = new Map<string, { count: number; tone: SummaryTone }>();
    for (const ep of endpoints) {
      const name = ep.wire?.negotiatedGroup?.name ?? (ep.errorCode ? 'unreachable' : 'none');
      const tone = verdictToTone(ep.verdict);
      const cur = groupMap.get(name);
      if (cur) cur.count += 1;
      else groupMap.set(name, { count: 1, tone });
    }
    bars = Array.from(groupMap.entries())
      .sort((a, b) => b[1].count - a[1].count)
      .slice(0, 5)
      .map(([name, info]) => ({
        key: name,
        label: name,
        pct: Math.round((info.count / endpoints.length) * 100),
        tone: info.tone,
        mono: true,
      }));
  }

  return (
    <div className="area-page-stack">
      <AreaSummaryCard
        leftTitle={isSimple ? 'Pages needing upgrade' : 'Outdated addresses'}
        leftSubtitle={
          isSimple
            ? 'Web addresses still using older encryption locks.'
            : 'Key exchange that quantum computers can break.'
        }
        metricNum={exposedCount}
        metricTotal={endpoints.length}
        iconKind="globe"
        unitTones={unitTones}
        rightTitle={isSimple ? 'Protection status' : 'Key exchange in use'}
        rightSubtitle={
          isSimple
            ? 'Share of checked pages at each safety level.'
            : 'Share of addresses using each method.'
        }
        bars={bars}
      />

      <section className="qf-table-card" aria-label="Checked web addresses">
        <div className="qf-table-card-head">
          <h2 className="qf-table-card-title">{isSimple ? 'Web pages' : 'Addresses'}</h2>
        </div>

        <div className="table-scroll">
          <table className="qf-clean-table">
            <thead>
              <tr>
                <th>{isSimple ? 'Page' : 'Address'}</th>
                <th>{isSimple ? 'Current lock' : 'Now'}</th>
                <th>{isSimple ? 'Upgrade to' : 'Change to'}</th>
                <th>{isSimple ? 'Legacy fallback' : 'Old protocol'}</th>
                <th>Status</th>
                <th className="col-chevron" aria-label="Details" />
              </tr>
            </thead>
            <tbody>
              {sorted.map((ep) => {
                const rowKey = `${ep.host}:${ep.port}`;
                const isOpen = expandedHosts.has(rowKey);
                const tone = verdictToTone(ep.verdict);
                const wire = ep.wire;
                const certs = ep.cert
                  ? [ep.cert.leaf, ...ep.cert.chain.filter((c) => c.subject !== ep.cert?.leaf.subject)]
                  : [];

                const nowText = isSimple
                  ? tone === 'good'
                    ? 'Quantum-safe'
                    : tone === 'warn'
                      ? 'Halfway lock'
                      : tone === 'bad'
                        ? 'Older lock'
                        : 'Not reachable'
                  : wire?.negotiatedGroup?.name ?? ep.errorCode ?? '—';

                const changeText =
                  tone === 'good' || tone === 'unknown'
                    ? ''
                    : isSimple
                      ? 'Quantum-safe'
                      : 'X25519MLKEM768';

                return (
                  <Fragment key={rowKey}>
                    <tr
                      className={`qf-data-row${isOpen ? ' is-open' : ''}`}
                      onClick={() => toggleHost(rowKey)}
                    >
                      <td>
                        {isSimple ? (
                          <div className="cell-primary-stack">
                            <span className="cell-strong">{friendlyHostName(ep.host, domain)}</span>
                            <span className="cell-sub mono">{ep.host}</span>
                          </div>
                        ) : (
                          <span className="cell-strong mono">
                            {ep.host}
                            {ep.port !== 443 ? `:${ep.port}` : ''}
                          </span>
                        )}
                      </td>
                      <td>
                        <span className={`cell-algo tone-${tone}${isSimple ? '' : ' mono'}`}>
                          {nowText}
                        </span>
                      </td>
                      <td>
                        {changeText ? (
                          <span className={`cell-algo tone-good${isSimple ? '' : ' mono'}`}>
                            {changeText}
                          </span>
                        ) : (
                          <span className="cell-muted">—</span>
                        )}
                      </td>
                      <td className="cell-muted">{oldProtocolText(ep, isSimple)}</td>
                      <td>
                        <span className={`qf-status-pill is-${tone}`}>
                          {statusLabel(tone, isSimple)}
                        </span>
                      </td>
                      <td className="col-chevron">
                        <button
                          type="button"
                          className="row-chevron-btn"
                          aria-expanded={isOpen}
                          aria-label={`${isOpen ? 'Collapse' : 'Expand'} details for ${ep.host}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleHost(rowKey);
                          }}
                        >
                          {isOpen ? <ChevronDown size={14} strokeWidth={1.8} /> : <ChevronRight size={14} strokeWidth={1.8} />}
                        </button>
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="wire-proof-row">
                        <td colSpan={6}>
                          <div className="wire-proof-drawer">
                            <div style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                              <strong style={{ color: 'var(--ink-primary)' }}>Assessment: </strong>
                              {ep.summary}
                              {ep.cdnProvider && (
                                <span className="mono" style={{ marginLeft: 8, color: 'var(--ink-muted)' }}>
                                  · CDN: {ep.cdnProvider}
                                </span>
                              )}
                              {ep.error && (
                                <span style={{ color: 'var(--status-exposed-fg)', marginLeft: 8 }}>
                                  ({ep.error})
                                </span>
                              )}
                            </div>

                            <div className="wire-proof-grid">
                              <div className="wire-box">
                                <div className="wire-box-title">
                                  <span>Raw TLS 1.3 Wire Proof</span>
                                  {wire?.resolvedIp && (
                                    <span className="mono">
                                      {wire.resolvedIp}:{wire.port} · {wire.latencyMs} ms
                                    </span>
                                  )}
                                </div>

                                {wire ? (
                                  <div className="kv-list">
                                    <div className="kv-key">Protocol</div>
                                    <div className="kv-val mono">
                                      {wire.negotiatedVersion}
                                      {wire.negotiatedCipher ? ` · ${wire.negotiatedCipher}` : ''}
                                    </div>

                                    <div className="kv-key">Negotiated Group</div>
                                    <div className="kv-val mono">
                                      {wire.negotiatedGroup
                                        ? `${wire.negotiatedGroup.hex} ${wire.negotiatedGroup.name}`
                                        : 'None negotiated'}
                                    </div>

                                    <div className="kv-key">Supported PQC</div>
                                    <div className="kv-val">
                                      {wire.supportedPqcGroups.length > 0 ? (
                                        <div className="group-chip-list">
                                          {wire.supportedPqcGroups.map((g) => (
                                            <span key={g.hex} className="group-chip pqc">
                                              {g.hex} {g.name}
                                            </span>
                                          ))}
                                        </div>
                                      ) : (
                                        <span className="mono" style={{ color: 'var(--status-exposed-fg)' }}>
                                          None (0 PQC groups accepted)
                                        </span>
                                      )}
                                    </div>

                                    <div className="kv-key">TLS 1.2 Downgrade</div>
                                    <div className="kv-val mono">
                                      {wire.tls12Supported ? 'Accepted (consider TLS 1.3-only)' : 'Disabled'}
                                    </div>
                                  </div>
                                ) : (
                                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, color: 'var(--ink-muted)' }}>
                                    <AlertTriangle size={14} strokeWidth={1.6} />
                                    <span>{ep.error ?? 'No wire trace captured for this host.'}</span>
                                  </div>
                                )}
                              </div>

                              <div className="wire-box">
                                <div className="wire-box-title">
                                  <span>X.509 Certificate Chain</span>
                                  {ep.cert && (
                                    <span className="mono">
                                      {certs.length} cert{certs.length === 1 ? '' : 's'}
                                    </span>
                                  )}
                                </div>
                                {certs.length > 0 ? (
                                  <div className="cert-chain">
                                    {certs.map((c, idx) => (
                                      <CertChainNode key={`${c.subject}-${idx}`} cert={c} index={idx} total={certs.length} />
                                    ))}
                                  </div>
                                ) : (
                                  <div style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                                    {ep.cert?.error ?? 'Certificate chain unavailable.'}
                                  </div>
                                )}
                              </div>
                            </div>

                            {wire?.opensslReproCmd && (
                              <div className="repro-bar">
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                                  <Terminal size={13} strokeWidth={1.6} style={{ color: 'var(--ink-muted)', flexShrink: 0 }} />
                                  <code className="repro-cmd">{wire.opensslReproCmd}</code>
                                </div>
                                <div className="no-print" style={{ flexShrink: 0 }}>
                                  <CopyButton text={wire.opensslReproCmd} label="Copy OpenSSL" className="btn btn-xs" />
                                </div>
                              </div>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
