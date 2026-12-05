import { AlertTriangle, CheckCircle2, Lock, ShieldCheck } from 'lucide-react';
import type { PasteInspectionResult } from '@quantafeed/core/browser';
import { DiffBlock } from './DiffBlock';
import { ClockBadge, VerdictBadge } from './VerdictBadge';

const DETECTED_LABELS: Record<PasteInspectionResult['detectedType'], string> = {
  ssh_public_key: 'SSH PUBLIC KEY',
  jwt: 'JSON WEB TOKEN (JWT)',
  x509_cert: 'X.509 CERTIFICATE PEM',
  public_key_pem: 'PUBLIC KEY PEM (SPKI)',
  wireguard_conf: 'WIREGUARD CONFIGURATION',
  private_key_blocked: 'PRIVATE KEY BLOCKED',
  unknown: 'UNRECOGNIZED ARTIFACT',
};

export function PasteResultView({ result }: { result: PasteInspectionResult }) {
  const entries = Object.entries(result.details);
  const headroom = result.tokenHeadroom;

  return (
    <div className="report-wrap">
      {/* Zero-transmission browser-local guarantee bar */}
      <div className="privacy-bar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Lock size={15} strokeWidth={1.8} />
          <span>Parsed 100% locally in your browser · Zero bytes transmitted</span>
        </div>
        <span className="meta-pill">{DETECTED_LABELS[result.detectedType]}</span>
      </div>

      {/* Main Verdict Summary Card */}
      <section className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <ShieldCheck size={15} strokeWidth={1.7} />
            <span>{result.title}</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <ClockBadge clock={result.clock} />
            <VerdictBadge verdict={result.verdict} size="lg" />
          </div>
        </div>
        <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <p style={{ fontSize: 14, color: 'var(--ink-secondary)', lineHeight: 1.55 }}>
            {result.summary}
          </p>

          {entries.length > 0 && (
            <div className="table-scroll">
              <table className="metro-table">
                <thead>
                  <tr>
                    <th style={{ width: 220 }}>Cryptographic Field</th>
                    <th>Observed Value</th>
                  </tr>
                </thead>
                <tbody>
                  {entries.map(([k, v]) => (
                    <tr key={k}>
                      <td className="mono" style={{ color: 'var(--ink-muted)', fontSize: 12 }}>
                        {k}
                      </td>
                      <td className="mono" style={{ fontSize: 12.5, wordBreak: 'break-all' }}>
                        {v}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {/* JWT Post-Quantum Token Size Headroom vs 4 KB Cookie & 8 KB Header */}
      {headroom && (
        <section className="qf-compat-card" aria-label="Post-quantum token size headroom">
          <div className="qf-compat-head">
            <div>
              <h2 className="qf-compat-title">
                Will switching this JWT to ML-DSA break cookies or HTTP headers?
              </h2>
              <p className="qf-compat-sub">{headroom.summary}</p>
            </div>
            <span className="qf-status-pill is-warn mono">
              Now {headroom.currentBytes.toLocaleString()} B
            </span>
          </div>

          <div className="table-scroll">
            <table className="qf-clean-table">
              <thead>
                <tr>
                  <th>Signing Algorithm</th>
                  <th>Est. Token Size</th>
                  <th>4 KB Cookie ({headroom.cookieLimitBytes.toLocaleString()} B)</th>
                  <th>8 KB Header ({headroom.headerLimitBytes.toLocaleString()} B)</th>
                </tr>
              </thead>
              <tbody>
                {headroom.projections.map((p) => (
                  <tr key={p.algorithm}>
                    <td className="cell-strong mono">{p.algorithm}</td>
                    <td className="mono tabular">{p.totalBytes.toLocaleString()} B</td>
                    <td>
                      <span className={`qf-status-pill is-${p.exceedsCookieLimit ? 'bad' : 'good'}`}>
                        {p.exceedsCookieLimit ? (
                          <>
                            <AlertTriangle size={11} strokeWidth={2} style={{ marginRight: 4 }} />
                            Over by {Math.abs(p.cookieHeadroomBytes).toLocaleString()} B
                          </>
                        ) : (
                          <>
                            <CheckCircle2 size={11} strokeWidth={2} style={{ marginRight: 4 }} />
                            {p.cookieHeadroomBytes.toLocaleString()} B left
                          </>
                        )}
                      </span>
                    </td>
                    <td>
                      <span className={`qf-status-pill is-${p.exceedsHeaderLimit ? 'bad' : 'good'}`}>
                        {p.exceedsHeaderLimit ? (
                          <>
                            <AlertTriangle size={11} strokeWidth={2} style={{ marginRight: 4 }} />
                            Over by {Math.abs(p.headerHeadroomBytes).toLocaleString()} B
                          </>
                        ) : (
                          <>
                            <CheckCircle2 size={11} strokeWidth={2} style={{ marginRight: 4 }} />
                            {p.headerHeadroomBytes.toLocaleString()} B left
                          </>
                        )}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Actionable Remediations */}
      {result.remediations.length > 0 && (
        <div className="remediation-list">
          {result.remediations.map((rem) => (
            <DiffBlock key={rem.id} item={rem} domain={result.title} />
          ))}
        </div>
      )}
    </div>
  );
}
