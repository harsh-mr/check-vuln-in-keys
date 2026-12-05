import { Fragment, useState } from 'react';
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Terminal } from 'lucide-react';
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
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          {cert.derBytes !== undefined && (
            <span className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
              {cert.derBytes.toLocaleString()} B
            </span>
          )}
          {cert.expiresAfterY2038 && (
            <span className="qf-status-pill is-warn" title="Validity extends past Jan 19, 2038 (32-bit time_t overflow risk on legacy embedded devices)">
              Y2038
            </span>
          )}
          <VerdictBadge verdict={cert.verdict} />
        </div>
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

  // TLS size budget (use heaviest wire chain across checked endpoints, defaulting to apex)
  const budgetedEndpoints = endpoints.filter((e) => e.cert?.sizeBudget);
  const heaviestEndpoint =
    budgetedEndpoints.sort(
      (a, b) =>
        (b.cert?.sizeBudget?.withMlkemFirstFlightBytes ?? 0) -
        (a.cert?.sizeBudget?.withMlkemFirstFlightBytes ?? 0),
    )[0] ?? apex;
  const sizeBudget = heaviestEndpoint?.cert?.sizeBudget;

  // Middlebox drop & HRR summary across all probed endpoints
  const wireEndpoints = endpoints.filter((e) => Boolean(e.wire));
  const middleboxDrops = wireEndpoints.filter((e) => e.wire?.middleboxDropDetected);
  const hrrHosts = wireEndpoints.filter((e) => e.wire?.hrrTriggered);
  const sampleClientHello =
    apex?.wire?.clientHelloBytes ?? wireEndpoints.find((e) => e.wire?.clientHelloBytes)?.wire?.clientHelloBytes;
  const y2038Hosts = endpoints.filter((e) => (e.cert?.sizeBudget?.y2038CertCount ?? 0) > 0);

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

      {(sizeBudget || wireEndpoints.length > 0) && (
        <section className="qf-compat-grid" aria-label="TLS size and middlebox compatibility check">
          {sizeBudget && (
            <div className="qf-compat-card">
              <div className="qf-compat-head">
                <div>
                  <h2 className="qf-compat-title">
                    {isSimple
                      ? 'Certificate chain size vs first-packet budget'
                      : 'TLS certificate chain vs 14.6 KB IW10 first-burst budget'}
                  </h2>
                  <p className="qf-compat-sub">
                    {heaviestEndpoint && heaviestEndpoint.host !== domain
                      ? `${heaviestEndpoint.host} (largest chain): ${sizeBudget.summary}`
                      : sizeBudget.summary}
                  </p>
                </div>
                <span className={`qf-status-pill is-${sizeBudget.fitsIw10WithMlkem ? 'good' : 'warn'}`}>
                  {sizeBudget.fitsIw10WithMlkem
                    ? isSimple
                      ? 'Fits first burst'
                      : 'Fits IW10'
                    : isSimple
                      ? 'Extra round-trip'
                      : 'Exceeds IW10'}
                </span>
              </div>

              <div className="qf-meter-block">
                <div className="qf-meter-labels mono">
                  <span>
                    Chain on wire: <strong>{sizeBudget.chainWireBytes.toLocaleString()} B</strong> (
                    {sizeBudget.wireCertCount} cert{sizeBudget.wireCertCount === 1 ? '' : 's'})
                  </span>
                  <span>
                    With ML-KEM: ~{sizeBudget.withMlkemFirstFlightBytes.toLocaleString()} /{' '}
                    {sizeBudget.iw10BudgetBytes.toLocaleString()} B
                  </span>
                </div>
                <div className="qf-meter-track">
                  <div
                    className={`qf-meter-fill tone-${sizeBudget.fitsIw10WithMlkem ? 'good' : 'warn'}`}
                    style={{
                      width: `${Math.min(
                        100,
                        Math.max(5, Math.round((sizeBudget.withMlkemFirstFlightBytes / sizeBudget.iw10BudgetBytes) * 100)),
                      )}%`,
                    }}
                  />
                </div>
              </div>

              <div className="qf-proj-grid">
                <div className={`qf-proj-chip ${sizeBudget.fitsIw10Now ? 'is-ok' : 'is-over'}`}>
                  <span className="qf-proj-alg mono">Today</span>
                  <span className="qf-proj-bytes mono tabular">
                    ~{sizeBudget.currentFirstFlightBytes.toLocaleString()} B
                  </span>
                </div>
                <div className={`qf-proj-chip ${sizeBudget.fitsIw10WithMlkem ? 'is-ok' : 'is-over'}`}>
                  <span className="qf-proj-alg mono">+ ML-KEM-768</span>
                  <span className="qf-proj-bytes mono tabular">
                    ~{sizeBudget.withMlkemFirstFlightBytes.toLocaleString()} B
                  </span>
                </div>
                <div
                  className={`qf-proj-chip ${sizeBudget.projectedMldsa65FirstFlightBytes <= sizeBudget.iw10BudgetBytes ? 'is-ok' : 'is-over'}`}
                >
                  <span className="qf-proj-alg mono">Future ML-DSA-65</span>
                  <span className="qf-proj-bytes mono tabular">
                    ~{sizeBudget.projectedMldsa65FirstFlightBytes.toLocaleString()} B
                  </span>
                </div>
              </div>

              {y2038Hosts.length > 0 && (
                <div className="qf-health-strip is-warn" style={{ marginTop: 8 }}>
                  <AlertTriangle size={14} strokeWidth={1.8} style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>
                    <strong>Y2038 certificate expiry:</strong> {y2038Hosts.map((h) => h.host).join(', ')} has a certificate expiring after Jan 19, 2038 — test 32-bit embedded clients.
                  </span>
                </div>
              )}
            </div>
          )}

          {wireEndpoints.length > 0 && (
            <div className="qf-compat-card">
              <div className="qf-compat-head">
                <div>
                  <h2 className="qf-compat-title">Will turning on ML-KEM break any of your users?</h2>
                  <p className="qf-compat-sub">
                    {middleboxDrops.length > 0
                      ? isSimple
                        ? `${middleboxDrops.length} address(es) dropped our modern handshake — a firewall or load balancer in front of it is choking on the larger quantum-safe greeting.`
                        : `${middleboxDrops.length} of ${wireEndpoints.length} endpoints timed out or reset on the ~${(sampleClientHello ?? 1580).toLocaleString()} B hybrid ML-KEM ClientHello, indicating middlebox / DPI intolerance.`
                      : isSimple
                        ? `All ${wireEndpoints.length} checked addresses accepted our larger quantum-safe greeting cleanly. Keep classical fallback enabled so legacy corporate firewalls stay connected.`
                        : `All ${wireEndpoints.length} probed endpoints cleanly accepted the ~${(sampleClientHello ?? 1580).toLocaleString()} B hybrid ML-KEM ClientHello (${hrrHosts.length > 0 ? `${hrrHosts.length} triggered HelloRetryRequest` : '0 middlebox drops'}).`}
                  </p>
                </div>
                <span className={`qf-status-pill is-${middleboxDrops.length > 0 ? 'bad' : 'good'}`}>
                  {middleboxDrops.length > 0
                    ? `${middleboxDrops.length} drop${middleboxDrops.length === 1 ? '' : 's'}`
                    : isSimple
                      ? 'Looks safe'
                      : '0 drops'}
                </span>
              </div>

              {middleboxDrops.length > 0 ? (
                <div className="qf-health-strip is-bad">
                  <AlertTriangle size={14} strokeWidth={1.8} style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>
                    <strong>Middlebox drop detected on:</strong>{' '}
                    <span className="mono">{middleboxDrops.map((e) => e.host).join(', ')}</span>. Update front-door firewall/WAF firmware before turning on ML-KEM globally.
                  </span>
                </div>
              ) : (
                <div className="qf-health-strip is-good">
                  <CheckCircle2 size={14} strokeWidth={1.8} style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>
                    {isSimple
                      ? 'Servers handled the multi-packet handshake properly. Older corporate firewalls (~0.5–1% of traffic) can still fail if classical fallback is removed.'
                      : `ClientHello size: ~${(sampleClientHello ?? 1580).toLocaleString()} B (spans 2 TCP packets on 1,500 B MTU). Always retain X25519 / secp384r1 fallback alongside X25519MLKEM768.`}
                  </span>
                </div>
              )}
            </div>
          )}
        </section>
      )}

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

                                    <div className="kv-key">ML-KEM Middlebox</div>
                                    <div className="kv-val mono">
                                      {wire.middleboxDropDetected
                                        ? 'Drop / stall detected on large ClientHello'
                                        : `Clean${wire.clientHelloBytes ? ` (${wire.clientHelloBytes.toLocaleString()} B ClientHello)` : ''}${wire.hrrTriggered ? ' · HRR' : ''}`}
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
                                      {ep.cert.sizeBudget
                                        ? ` · ${ep.cert.sizeBudget.chainWireBytes.toLocaleString()} B / 14.6 KB IW10`
                                        : ''}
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
