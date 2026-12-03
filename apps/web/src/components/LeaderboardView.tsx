import { useEffect, useState } from 'react';
import { BarChart3, RefreshCw } from 'lucide-react';
import type { LeaderboardEntry } from '@quantafeed/core/browser';
import { fetchLeaderboard } from '../lib/api';
import { VerdictBadge } from './VerdictBadge';

interface LeaderboardViewProps {
  onLiveRescan: (domain: string) => void;
}

export function LeaderboardView({ onLiveRescan }: LeaderboardViewProps) {
  const [entries, setEntries] = useState<LeaderboardEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    setLoading(true);
    fetchLeaderboard()
      .then((list) => {
        if (mounted) {
          setEntries(list);
          setError(null);
        }
      })
      .catch((err) => {
        if (mounted) {
          setError(err instanceof Error ? err.message : 'Unable to load leaderboard');
        }
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });
    return () => {
      mounted = false;
    };
  }, []);

  return (
    <div className="report-wrap">
      <div className="report-meta-bar">
        <div className="report-domain-heading">
          <BarChart3 size={20} strokeWidth={1.6} />
          <h2 style={{ fontSize: 20 }}>Top Tech &amp; AI — The CDN Illusion Index</h2>
        </div>
        <span className="meta-pill">EDGE FRONT DOOR VS REAL COMPANY SURFACE</span>
      </div>

      {error && (
        <div className="inline-error" role="alert">
          <span>{error}</span>
        </div>
      )}

      <section className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <span>Public Reference Benchmarks</span>
            <span className="meta-pill">{entries.length} organizations</span>
          </div>
          <span style={{ fontSize: 12, color: 'var(--ink-muted)' }}>
            Click Live Re-Scan on any row to verify live RFC 10024 wire handshakes now
          </span>
        </div>

        {loading ? (
          <div className="empty-state" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10 }}>
            <span className="spinner" />
            <span>Loading CDN Illusion index…</span>
          </div>
        ) : entries.length === 0 ? (
          <div className="empty-state">No leaderboard entries available.</div>
        ) : (
          <div className="table-scroll">
            <table className="metro-table">
              <thead>
                <tr>
                  <th>Organization</th>
                  <th>CDN</th>
                  <th>Front Door / Edge</th>
                  <th>Full Surface</th>
                  <th>Exposed Subdomains</th>
                  <th>Exposed Vendors</th>
                  <th>Illusion Gap</th>
                  <th style={{ textAlign: 'right' }}>Verify</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((row) => (
                  <tr key={row.domain}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{row.name}</div>
                      <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                        {row.domain} · {row.category}
                      </div>
                    </td>
                    <td>
                      <span className="meta-pill">{row.cdnProvider ?? 'Direct / Origin'}</span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 3, alignItems: 'flex-start' }}>
                        <VerdictBadge verdict={row.edgeVerdict} />
                        <span className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                          {row.edgeGroup}
                        </span>
                      </div>
                    </td>
                    <td>
                      <VerdictBadge verdict={row.surfaceVerdict} />
                    </td>
                    <td className="mono">
                      {row.exposedSubdomains} / {row.totalSubdomains}
                    </td>
                    <td className="mono">
                      {row.exposedVendors} / {row.totalVendors}
                    </td>
                    <td style={{ fontSize: 12.5, color: 'var(--ink-secondary)', maxWidth: 260 }}>
                      {row.illusionGap}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        type="button"
                        className="btn btn-xs btn-primary"
                        onClick={() => onLiveRescan(row.domain)}
                      >
                        <RefreshCw size={11} strokeWidth={1.7} />
                        <span>Live Re-Scan</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
