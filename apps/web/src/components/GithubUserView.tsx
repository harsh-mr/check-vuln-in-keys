import { ExternalLink, KeyRound } from 'lucide-react';
import type { GithubUserKeysResult } from '@quantafeed/core/browser';
import { DiffBlock } from './DiffBlock';
import { CopyButton, VerdictBadge } from './VerdictBadge';

interface GithubUserViewProps {
  loading: boolean;
  username: string;
  result: GithubUserKeysResult | null;
  error: string | null;
}

export function GithubUserView({ loading, username, result, error }: GithubUserViewProps) {
  if (loading) {
    return (
      <div className="panel">
        <div className="empty-state" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10 }}>
          <span className="spinner" />
          <span className="mono">Fetching public keys from github.com/{username}.keys…</span>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="inline-error" role="alert">
        <span>{error}</span>
      </div>
    );
  }

  if (!result) return null;

  const uniqueRemediations = result.keys
    .map((k) => k.remediation)
    .filter((r): r is NonNullable<typeof r> => Boolean(r))
    .filter((r, i, arr) => arr.findIndex((x) => x.id === r.id) === i);

  const rotateCmd = 'ssh-keygen -t rsa -b 4096 -C "cnsa1-interim-2026"';

  return (
    <div className="report-wrap">
      <div className="report-meta-bar">
        <div className="report-domain-heading">
          <h2 className="report-domain-title">@{result.username}</h2>
          <VerdictBadge verdict={result.verdict} size="lg" />
          <span className="meta-pill">GITHUB PUBLIC SSH KEYS</span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <a href={result.profileUrl} target="_blank" rel="noreferrer" className="btn btn-xs">
            <span>GitHub Profile</span>
            <ExternalLink size={12} />
          </a>
          <a href={result.keysUrl} target="_blank" rel="noreferrer" className="btn btn-xs">
            <span className="mono">.keys Raw</span>
            <ExternalLink size={12} />
          </a>
        </div>
      </div>

      <section className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <KeyRound size={14} strokeWidth={1.6} />
            <span>Published SSH Keys ({result.keys.length})</span>
          </div>
          <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
            Fetched {new Date(result.fetchedAt).toLocaleTimeString()}
          </span>
        </div>
        <div className="panel-body" style={{ borderBottom: '1px solid var(--border-hairline)' }}>
          <p style={{ fontSize: 13.5, color: 'var(--ink-secondary)' }}>{result.summary}</p>
        </div>

        {result.keys.length === 0 ? (
          <div className="empty-state">
            No public SSH keys are published on <span className="mono">{result.keysUrl}</span>.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="metro-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Key Type</th>
                  <th>Size</th>
                  <th>Verdict</th>
                  <th>NSA PP-26-4956 Assessment</th>
                </tr>
              </thead>
              <tbody>
                {result.keys.map((k, idx) => (
                  <tr key={`${k.file}-${idx}`}>
                    <td className="mono" style={{ color: 'var(--ink-muted)' }}>
                      {idx + 1}
                    </td>
                    <td>
                      <div className="mono" style={{ fontWeight: 600 }}>
                        {k.keyType}
                      </div>
                      {k.fingerprint && (
                        <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                          {k.fingerprint}
                        </div>
                      )}
                    </td>
                    <td className="mono">{k.bits ? `${k.bits}-bit` : '—'}</td>
                    <td>
                      <VerdictBadge verdict={k.verdict} />
                    </td>
                    <td style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>{k.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {uniqueRemediations.length > 0 ? (
        <div className="remediation-list">
          {uniqueRemediations.map((rem) => (
            <DiffBlock key={rem.id} item={rem} domain={`@${result.username}`} />
          ))}
        </div>
      ) : (
        <section className="panel">
          <div className="panel-header">
            <div className="panel-title">
              <span>OpenSSH Post-Quantum Transition Guidance (NSA PP-26-4956)</span>
            </div>
            <CopyButton text={rotateCmd} label="Copy Keygen Cmd" className="btn btn-xs" />
          </div>
          <div className="panel-body" style={{ fontSize: 13, color: 'var(--ink-secondary)', display: 'flex', flexDirection: 'column', gap: 8 }}>
            <p>
              Upgrade local OpenSSH clients and servers to <strong>OpenSSH 10.0+</strong> so{' '}
              <span className="mono">mlkem768x25519-sha256</span> protects every session KEX against
              Harvest-Now-Decrypt-Later. For CNSA 1.0 interim authentication keys while waiting for
              GitHub &amp; OpenSSH 10.6 <span className="mono">ssh-mldsa44-ed25519</span> adoption,
              use RSA-4096 or ECDSA P-384.
            </p>
            <div className="repro-bar">
              <code className="repro-cmd">{rotateCmd}</code>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
