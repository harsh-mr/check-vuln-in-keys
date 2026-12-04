import { useEffect, useMemo, useState } from 'react';
import { Columns2, RefreshCw } from 'lucide-react';
import type { LeaderboardEntry } from '@quantafeed/core/browser';
import { fetchLeaderboard } from '../lib/api';
import { useAudience } from '../lib/audience';
import { verdictToTone } from '../lib/scan-model';
import { AreaSummaryCard, type SummaryBarRow, type SummaryTone } from './AreaSummaryCard';

interface LeaderboardViewProps {
  onLiveRescan: (domain: string) => void;
  onCompareDomain?: (domainA: string, domainB: string) => void;
}

type CategoryTab = 'All' | 'AI' | 'Cloud' | 'Finance' | 'Other';

function bucketCategory(cat: string): Exclude<CategoryTab, 'All'> {
  const c = cat.toLowerCase();
  if (c.includes('ai')) return 'AI';
  if (c.includes('cloud') || c.includes('edge') || c.includes('cdn')) return 'Cloud';
  if (c.includes('pay') || c.includes('fin') || c.includes('crypto') || c.includes('bank')) return 'Finance';
  return 'Other';
}

export function LeaderboardView({
  onLiveRescan,
  onCompareDomain,
}: LeaderboardViewProps) {
  const { isSimple } = useAudience();
  const [entries, setEntries] = useState<LeaderboardEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [category, setCategory] = useState<CategoryTab>('All');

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

  // Sort best first: fewest exposed subdomains, then pure CNSA 2.0 before hybrid
  const sortedEntries = useMemo(() => {
    const rankOrder = (e: LeaderboardEntry) => {
      const ratio = e.totalSubdomains > 0 ? e.exposedSubdomains / e.totalSubdomains : 1;
      const edgeBonus = e.edgeVerdict === 'CNSA_2_READY' ? -0.1 : e.edgeVerdict === 'RFC_10024_HYBRID' ? -0.05 : 0;
      return ratio + edgeBonus;
    };
    return [...entries].sort((a, b) => rankOrder(a) - rankOrder(b));
  }, [entries]);

  const filtered = useMemo(
    () =>
      category === 'All'
        ? sortedEntries
        : sortedEntries.filter((e) => bucketCategory(e.category) === category),
    [sortedEntries, category],
  );

  const fullySafeCount = filtered.filter(
    (e) =>
      e.exposedSubdomains === 0 &&
      (e.edgeVerdict === 'CNSA_2_READY' || e.edgeVerdict === 'RFC_10024_HYBRID'),
  ).length;

  const shieldTones: SummaryTone[] = filtered.map((e) =>
    e.exposedSubdomains === 0 &&
    (e.edgeVerdict === 'CNSA_2_READY' || e.edgeVerdict === 'RFC_10024_HYBRID')
      ? 'good'
      : 'unknown',
  );

  const bars: SummaryBarRow[] = useMemo(() => {
    const total = Math.max(1, filtered.length);
    if (isSimple) {
      const safe = filtered.filter((e) => verdictToTone(e.edgeVerdict) === 'good').length;
      const warn = filtered.filter((e) => verdictToTone(e.edgeVerdict) === 'warn').length;
      const bad = filtered.filter((e) => verdictToTone(e.edgeVerdict) === 'bad').length;
      return [
        { key: 'good', label: 'Quantum-safe', pct: Math.round((safe / total) * 100), tone: 'good' },
        { key: 'warn', label: 'Halfway', pct: Math.round((warn / total) * 100), tone: 'warn' },
        { key: 'bad', label: 'Older lock', pct: Math.round((bad / total) * 100), tone: 'bad' },
      ];
    }
    const byGroup = new Map<string, { count: number; tone: SummaryTone }>();
    for (const e of filtered) {
      const g = e.edgeGroup || 'Unknown';
      const tone = verdictToTone(e.edgeVerdict);
      const cur = byGroup.get(g);
      if (cur) cur.count += 1;
      else byGroup.set(g, { count: 1, tone });
    }
    return Array.from(byGroup.entries())
      .sort((a, b) => b[1].count - a[1].count)
      .slice(0, 5)
      .map(([label, info]) => ({
        key: label,
        label,
        pct: Math.round((info.count / total) * 100),
        tone: info.tone,
        mono: true,
      }));
  }, [filtered, isSimple]);

  const categories: CategoryTab[] = ['All', 'AI', 'Cloud', 'Finance', 'Other'];

  return (
    <div className="area-page-stack">
      {/* Header + Category Filter Pills */}
      <div className="page-header-row">
        <div>
          <h1 className="page-h1">Leaderboard</h1>
          <p className="page-sub">
            {entries.length || 12} well-known sites, scanned with the same checks.
          </p>
        </div>

        <div className="qf-segment-pills no-print" role="tablist" aria-label="Filter by category">
          {categories.map((cat) => (
            <button
              key={cat}
              type="button"
              role="tab"
              aria-selected={category === cat}
              className={`qf-seg-pill${category === cat ? ' active' : ''}`}
              onClick={() => setCategory(cat)}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="inline-error" role="alert">
          <span>{error}</span>
        </div>
      )}

      {!loading && filtered.length > 0 && (
        <AreaSummaryCard
          leftTitle="Fully quantum-safe"
          leftSubtitle="Homepage and every address behind it."
          metricNum={fullySafeCount}
          metricTotal={filtered.length}
          iconKind="shield"
          unitTones={shieldTones}
          highlightGood
          rightTitle={isSimple ? 'Homepage protection' : 'Homepage key exchange'}
          rightSubtitle={`Share of the ${filtered.length} sites using each method.`}
          bars={bars}
        />
      )}

      <section className="qf-table-card" aria-label="Public site benchmarks">
        {loading ? (
          <div className="clean-empty-state">
            <span className="spinner" />
            <span>Loading benchmarks…</span>
          </div>
        ) : filtered.length === 0 ? (
          <div className="clean-empty-state">No sites match this filter.</div>
        ) : (
          <div className="table-scroll">
            <table className="qf-clean-table">
              <thead>
                <tr>
                  <th style={{ width: 42 }}>#</th>
                  <th>Site</th>
                  <th>Category</th>
                  <th>Homepage</th>
                  <th>{isSimple ? 'Hidden pages exposed' : 'Addresses behind it exposed'}</th>
                  <th className="no-print" style={{ textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((row, idx) => {
                  const edgeTone = verdictToTone(row.edgeVerdict);
                  const peer = row.domain === 'google.com' ? 'cloudflare.com' : 'google.com';
                  const totalSquares = Math.max(1, Math.min(10, row.totalSubdomains));
                  const badSquares = Math.min(totalSquares, row.exposedSubdomains);

                  return (
                    <tr
                      key={row.domain}
                      className="qf-data-row"
                      onClick={() => onLiveRescan(row.domain)}
                    >
                      <td className="cell-muted mono tabular">{idx + 1}</td>
                      <td>
                        <span className="cell-strong mono">{row.domain}</span>
                      </td>
                      <td className="cell-muted">{row.category}</td>
                      <td>
                        <span className={`cell-algo tone-${edgeTone}${isSimple ? '' : ' mono'}`}>
                          {isSimple
                            ? edgeTone === 'good'
                              ? 'Quantum-safe'
                              : edgeTone === 'warn'
                                ? 'Halfway'
                                : 'Older lock'
                            : row.edgeGroup}
                        </span>
                      </td>
                      <td>
                        <div className="sq-meter">
                          <div className="sq-meter-blocks" aria-hidden="true">
                            {Array.from({ length: totalSquares }).map((_, i) => (
                              <span
                                key={i}
                                className={`sq-block${i < badSquares ? ' is-bad' : ''}`}
                              />
                            ))}
                          </div>
                          <span className="sq-meter-ratio mono tabular">
                            {row.exposedSubdomains}/{row.totalSubdomains}
                          </span>
                        </div>
                      </td>
                      <td
                        className="no-print"
                        style={{ textAlign: 'right' }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div style={{ display: 'inline-flex', gap: 6 }}>
                          {onCompareDomain && (
                            <button
                              type="button"
                              className="qf-pill-btn sm"
                              onClick={() => onCompareDomain(row.domain, peer)}
                              title={`Compare ${row.domain} vs ${peer}`}
                            >
                              <Columns2 size={11} strokeWidth={1.7} />
                              <span>Compare</span>
                            </button>
                          )}
                          <button
                            type="button"
                            className="qf-pill-btn sm strong"
                            onClick={() => onLiveRescan(row.domain)}
                          >
                            <RefreshCw size={11} strokeWidth={1.7} />
                            <span>Scan</span>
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
