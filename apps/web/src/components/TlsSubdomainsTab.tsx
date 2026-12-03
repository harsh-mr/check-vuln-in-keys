import { Fragment, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Lock,
  Terminal,
} from 'lucide-react';
import type { CertInfo, TlsEndpointResult } from '@quantafeed/core/browser';
import { CopyButton, VerdictBadge } from './VerdictBadge';

interface TlsSubdomainsTabProps {
  apex?: TlsEndpointResult;
  subdomains: TlsEndpointResult[];
  streaming?: boolean;
}

function formatCertSummary(ep: TlsEndpointResult): string {
  const leaf = ep.cert?.leaf;
  if (!leaf) return ep.error ? '—' : 'Pending…';
  if (leaf.curve) return `${leaf.keyAlgorithm} (${leaf.curve})`;
  return `${leaf.keyAlgorithm} ${leaf.keyBits}-bit`;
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
      {cert.note && (
        <div style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>{cert.note}</div>
      )}
    </div>
  );
}

export function TlsSubdomainsTab({ apex, subdomains, streaming }: TlsSubdomainsTabProps) {
  const endpoints: TlsEndpointResult[] = [
    ...(apex ? [apex] : []),
    ...subdomains,
  ];
  const [expandedHosts, setExpandedHosts] = useState<Set<string>>(
    () => new Set(apex ? [`${apex.host}:${apex.port}`] : []),
  );
  const [filterMode, setFilterMode] = useState<'all' | 'exposed' | 'pqc'>('all');

  const toggleHost = (rowKey: string) => {
    setExpandedHosts((prev) => {
      const next = new Set(prev);
      if (next.has(rowKey)) next.delete(rowKey);
      else next.add(rowKey);
      return next;
    });
  };

  const filtered = endpoints.filter((ep) => {
    if (filterMode === 'exposed') return ep.verdict === 'PP_26_4956_EXPOSED';
    if (filterMode === 'pqc')
      return ep.verdict === 'CNSA_2_READY' || ep.verdict === 'RFC_10024_HYBRID';
    return true;
  });

  if (endpoints.length === 0) {
    return (
      <div className="panel">
        <div className="empty-state">
          {streaming
            ? 'Probing apex and discovered subdomains over raw TLS 1.3 RFC 10024 ClientHello…'
            : 'No TLS endpoints were probed.'}
        </div>
      </div>
    );
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <div className="panel-title">
          <Lock size={14} strokeWidth={1.6} />
          <span>TLS 1.3 &amp; Subdomain Wire Metrology</span>
          <span className="meta-pill">{endpoints.length} endpoints</span>
        </div>
        <div className="no-print" style={{ display: 'flex', gap: 4 }}>
          {(['all', 'exposed', 'pqc'] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              className={`btn btn-xs${filterMode === mode ? ' btn-primary' : ''}`}
              aria-pressed={filterMode === mode}
              onClick={() => setFilterMode(mode)}
            >
              {mode === 'all' ? 'All' : mode === 'exposed' ? 'Exposed Only' : 'Quantum-Safe'}
            </button>
          ))}
        </div>
      </div>

      <div className="table-scroll">
        <table className="metro-table">
          <thead>
            <tr>
              <th style={{ width: 28 }} aria-label="Expand" />
              <th>Host</th>
              <th>Role</th>
              <th>Verdict</th>
              <th>Negotiated Group</th>
              <th>Cert Key</th>
              <th style={{ textAlign: 'right' }}>Latency</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((ep) => {
              const rowKey = `${ep.host}:${ep.port}`;
              const isOpen = expandedHosts.has(rowKey);
              const wire = ep.wire;
              const certs = ep.cert
                ? [ep.cert.leaf, ...ep.cert.chain.filter((c) => c.subject !== ep.cert?.leaf.subject)]
                : [];

              return (
                <Fragment key={rowKey}>
                  <tr
                    className={`clickable-row${isOpen ? ' expanded-parent' : ''}`}
                    onClick={() => toggleHost(rowKey)}
                  >
                    <td style={{ paddingRight: 0, color: 'var(--ink-muted)' }}>
                      <button
                        type="button"
                        className="row-expand-btn"
                        aria-expanded={isOpen}
                        aria-label={`${isOpen ? 'Collapse' : 'Expand'} raw TLS wire proof for ${ep.host}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          toggleHost(rowKey);
                        }}
                      >
                        {isOpen ? (
                          <ChevronDown size={14} strokeWidth={1.8} />
                        ) : (
                          <ChevronRight size={14} strokeWidth={1.8} />
                        )}
                      </button>
                    </td>
                    <td>
                      <div className="mono" style={{ fontWeight: 500 }}>
                        {ep.host}
                        {ep.port !== 443 ? `:${ep.port}` : ''}
                      </div>
                      {ep.cdnProvider && (
                        <div style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                          CDN: {ep.cdnProvider}
                        </div>
                      )}
                    </td>
                    <td>
                      <span className="meta-pill">{ep.role.toUpperCase()}</span>
                    </td>
                    <td>
                      <VerdictBadge verdict={ep.verdict} />
                    </td>
                    <td>
                      {wire?.negotiatedGroup ? (
                        <div className="mono" style={{ fontSize: 12.5 }}>
                          <span style={{ color: 'var(--ink-muted)', marginRight: 6 }}>
                            {wire.negotiatedGroup.hex}
                          </span>
                          <span style={{ fontWeight: 500 }}>{wire.negotiatedGroup.name}</span>
                        </div>
                      ) : ep.error ? (
                        <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
                          {ep.errorCode ?? 'probe error'}
                        </span>
                      ) : (
                        <span className="mono" style={{ color: 'var(--ink-muted)' }}>
                          —
                        </span>
                      )}
                      {wire && (
                        <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                          {wire.negotiatedVersion}
                          {wire.tls12Supported ? ' · TLS 1.2 accepted' : ''}
                          {wire.middleboxDropDetected ? ' · middlebox drop' : ''}
                        </div>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {formatCertSummary(ep)}
                    </td>
                    <td className="mono" style={{ textAlign: 'right', color: 'var(--ink-secondary)' }}>
                      {wire ? `${wire.latencyMs} ms` : '—'}
                    </td>
                  </tr>

                  {isOpen && (
                    <tr className="wire-proof-row">
                      <td colSpan={7}>
                        <div className="wire-proof-drawer">
                          <div style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                            <strong style={{ color: 'var(--ink-primary)' }}>Assessment: </strong>
                            {ep.summary}
                            {ep.error && (
                              <span style={{ color: 'var(--status-exposed-fg)', marginLeft: 8 }}>
                                ({ep.error})
                              </span>
                            )}
                          </div>

                          <div className="wire-proof-grid">
                            {/* Left: Raw TLS Wire Proof */}
                            <div className="wire-box">
                              <div className="wire-box-title">
                                <span>Raw TLS 1.3 Wire Proof</span>
                                {wire?.resolvedIp && (
                                  <span className="mono">
                                    {wire.resolvedIp}:{wire.port}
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
                                      ? `${wire.negotiatedGroup.hex} ${wire.negotiatedGroup.name} (${wire.negotiatedGroup.category})`
                                      : 'None negotiated'}
                                  </div>

                                  <div className="kv-key">Offered Groups</div>
                                  <div className="kv-val">
                                    <div className="group-chip-list">
                                      {wire.offeredGroups.map((g) => (
                                        <span key={g} className="group-chip">
                                          {g}
                                        </span>
                                      ))}
                                    </div>
                                  </div>

                                  <div className="kv-key">Supported PQC</div>
                                  <div className="kv-val">
                                    {wire.supportedPqcGroups.length > 0 ? (
                                      <div className="group-chip-list">
                                        {wire.supportedPqcGroups.map((g) => (
                                          <span
                                            key={g.hex}
                                            className={`group-chip ${
                                              g.category === 'cnsa2_pure' ||
                                              g.category === 'cnsa2_hybrid'
                                                ? 'cnsa2'
                                                : 'pqc'
                                            }`}
                                          >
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

                                  <div className="kv-key">Classical Fallback</div>
                                  <div className="kv-val">
                                    {wire.supportedClassicalGroups.length > 0 ? (
                                      <div className="group-chip-list">
                                        {wire.supportedClassicalGroups.map((g) => (
                                          <span key={g.hex} className="group-chip">
                                            {g.hex} {g.name}
                                          </span>
                                        ))}
                                      </div>
                                    ) : (
                                      <span className="mono">None observed</span>
                                    )}
                                  </div>

                                  <div className="kv-key">HRR / Middlebox</div>
                                  <div className="kv-val mono">
                                    HRR: {wire.hrrTriggered ? 'Triggered' : 'Direct'} · Middlebox Drop:{' '}
                                    {wire.middleboxDropDetected ? 'DETECTED' : 'No'}
                                  </div>

                                  <div className="kv-key">TLS 1.2 Downgrade</div>
                                  <div className="kv-val mono">
                                    {wire.tls12Supported ? 'Accepted (consider TLS 1.3-only)' : 'Disabled'}
                                    {wire.tls12WeakCiphers && wire.tls12WeakCiphers.length > 0
                                      ? ` · Weak: ${wire.tls12WeakCiphers.join(', ')}`
                                      : ''}
                                  </div>
                                </div>
                              ) : (
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, color: 'var(--ink-muted)' }}>
                                  <AlertTriangle size={14} strokeWidth={1.6} />
                                  <span>{ep.error ?? 'No wire trace captured for this host.'}</span>
                                </div>
                              )}
                            </div>

                            {/* Right: Full X.509 Certificate Chain */}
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
                                    <CertChainNode
                                      key={`${c.subject}-${idx}`}
                                      cert={c}
                                      index={idx}
                                      total={certs.length}
                                    />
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
                                <Terminal
                                  size={13}
                                  strokeWidth={1.6}
                                  style={{ color: 'var(--ink-muted)', flexShrink: 0 }}
                                />
                                <code className="repro-cmd">{wire.opensslReproCmd}</code>
                              </div>
                              <div className="no-print" style={{ flexShrink: 0 }}>
                                <CopyButton
                                  text={wire.opensslReproCmd}
                                  label="Copy OpenSSL Repro"
                                  className="btn btn-xs"
                                />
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
    </div>
  );
}
