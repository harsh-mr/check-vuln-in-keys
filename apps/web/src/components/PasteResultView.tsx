import { Lock, ShieldCheck } from 'lucide-react';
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
