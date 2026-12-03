import { useEffect, useState } from 'react';
import { BarChart3, Columns2, RefreshCw } from 'lucide-react';
import type { LeaderboardEntry } from '@quantafeed/core/browser';
import { fetchLeaderboard } from '../lib/api';
import { VerdictBadge } from './VerdictBadge';

interface LeaderboardViewProps {
  onLiveRescan: (domain: string) => void;
  onCompareDomain?: (domainA: string, domainB: string) => void;
}

function estimateBaselineGrade(row: LeaderboardEntry): { grade: string; tone: string } {
  if (row.surfaceVerdict === 'CNSA_2_READY') {
    return { grade: 'A+', tone: 'var(--status-cnsa2-fg)' };
  }
  if (row.surfaceVerdict === 'RFC_10024_HYBRID') {
    return { grade: 'A', tone: 'var(--status-hybrid-fg)' };
  }
  if (row.surfaceVerdict === 'CNSA_1_INTERIM') {
    return { grade: 'B', tone: 'var(--status-interim-fg)' };
  }
  const safeRatio =
    row.totalSubdomains > 0
      ? (row.totalSubdomains - row.exposedSubdomains) / row.totalSubdomains
      : 0;
  if (row.edgeVerdict === 'RFC_10024_HYBRID' || row.edgeVerdict === 'CNSA_2_READY') {
    return safeRatio >= 0.65
      ? { grade: 'C', tone: 'var(--status-interim-fg)' }
      : { grade: 'D', tone: 'var(--status-exposed-fg)' };
  }
  return { grade: 'F', tone: 'var(--status-exposed-fg)' };
}

export function LeaderboardView({
  onLiveRescan,
  onCompareDomain,
}: LeaderboardViewProps) {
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
            Click Live Re-Scan to verify live TLS 1.3 handshakes or Compare against Google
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
                  <th>Est. Grade</th>
                  <th>CDN</th>
                  <th>Front Door / Edge</th>
                  <th>Full Surface</th>
                  <th>Exposed Subdomains</th>
                  <th>Illusion Gap</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((row) => {
                  const est = estimateBaselineGrade(row);
                  const peer = row.domain === 'google.com' ? 'cloudflare.com' : 'google.com';
                  return (
                    <tr key={row.domain}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{row.name}</div>
                        <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                          {row.domain} · {row.category}
                        </div>
                      </td>
                      <td>
                        <span
                          className="leaderboard-grade mono"
                          style={{ color: est.tone, borderColor: est.tone }}
                        >
                          {est.grade}
                        </span>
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
                      <td style={{ fontSize: 12.5, color: 'var(--ink-secondary)', maxWidth: 240 }}>
                        {row.illusionGap}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <div style={{ display: 'inline-flex', gap: 6, justifyContent: 'flex-end' }}>
                          {onCompareDomain && (
                            <button
                              type="button"
                              className="btn btn-xs"
                              onClick={() => onCompareDomain(row.domain, peer)}
                              title={`Compare ${row.domain} live against ${peer}`}
                            >
                              <Columns2 size={11} strokeWidth={1.7} />
                              <span>vs {peer === 'google.com' ? 'Google' : 'Cloudflare'}</span>
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-xs btn-primary"
                            onClick={() => onLiveRescan(row.domain)}
                          >
                            <RefreshCw size={11} strokeWidth={1.7} />
                            <span>Live Scan</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
