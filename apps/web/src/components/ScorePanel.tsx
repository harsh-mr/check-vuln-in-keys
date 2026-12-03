import { ArrowRight, Columns2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAudience } from '../lib/audience';
import { TOP_BENCHMARKS, type QuantumScoreResult } from '../lib/verdict';

interface ScorePanelProps {
  domain: string;
  score: QuantumScoreResult;
  hasIllusion: boolean;
  streaming: boolean;
  hasApex: boolean;
  onCompareWith?: (benchmarkDomain: string) => void;
}

const TONE_COLOR: Record<QuantumScoreResult['tone'], string> = {
  cnsa2: 'var(--status-cnsa2-fg)',
  hybrid: 'var(--status-hybrid-fg)',
  interim: 'var(--status-interim-fg)',
  exposed: 'var(--status-exposed-fg)',
  inconclusive: 'var(--status-inconclusive-fg)',
};

export function ScorePanel({
  domain,
  score,
  hasIllusion,
  streaming,
  hasApex,
  onCompareWith,
}: ScorePanelProps) {
  const { isSimple } = useAudience();

  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const displayScore = hasApex ? score.score : 0;
  const dashOffset = circumference - (displayScore / 100) * circumference;
  const ringColor = TONE_COLOR[score.tone];

  const normalizedDomain = domain.trim().toLowerCase();
  const comparePeers = TOP_BENCHMARKS.filter(
    (b) => b.domain !== normalizedDomain,
  ).slice(0, 3);

  // Key ruler landmarks (spaced cleanly across 0–100 so labels never collide)
  const rulerLandmarks = [
    TOP_BENCHMARKS.find((b) => b.domain === 'github.com')!,
    TOP_BENCHMARKS.find((b) => b.domain === 'cloudflare.com')!,
    TOP_BENCHMARKS.find((b) => b.domain === 'google.com')!,
  ].filter(Boolean);

  const googleBench = TOP_BENCHMARKS[0]!;
  const diffFromGoogle = score.score - googleBench.score;

  return (
    <section className="score-panel" aria-label={`Quantum Readiness Score for ${domain}`}>
      <div className="score-panel-main">
        <div className="score-gauge-col">
          <div className="score-ring-wrap">
            <svg width="112" height="112" viewBox="0 0 112 112" className="score-ring-svg">
              <circle
                cx="56"
                cy="56"
                r={radius}
                fill="none"
                stroke="var(--border-hairline)"
                strokeWidth="8"
              />
              <circle
                cx="56"
                cy="56"
                r={radius}
                fill="none"
                stroke={ringColor}
                strokeWidth="8"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                transform="rotate(-90 56 56)"
                className="score-ring-progress"
              />
            </svg>
            <div className="score-ring-center">
              {!hasApex && streaming ? (
                <span className="spinner" />
              ) : (
                <>
                  <span className="score-grade" style={{ color: ringColor }}>
                    {score.grade}
                  </span>
                  <span className="score-number mono">{score.score} / 100</span>
                </>
              )}
            </div>
          </div>

          <div className="score-meta">
            <div className="score-kicker">
              {isSimple ? 'QUANTUM SAFETY SCORE' : 'QUANTUM READINESS INDEX'}
            </div>
            <div className="score-summary-line">
              {!hasApex && streaming
                ? isSimple
                  ? `Measuring ${domain}'s live encryption strength…`
                  : `Computing transparent 100-point score for ${domain}…`
                : isSimple
                  ? score.simpleLine
                  : score.verdictLine}
            </div>

            {hasApex && hasIllusion && (
              <div className="score-illusion-delta">
                <ShieldAlert size={13} strokeWidth={1.8} />
                <span>
                  {isSimple ? 'Homepage alone:' : 'Edge-only grade:'}{' '}
                  <strong className="mono">
                    {score.edgeGrade} ({score.edgeScore})
                  </strong>{' '}
                  → {isSimple ? 'Real full score:' : 'Full surface:'}{' '}
                  <strong className="mono">
                    {score.grade} ({score.score})
                  </strong>
                </span>
              </div>
            )}

            {hasApex && !hasIllusion && score.score >= 82 && (
              <div className="score-aligned-note">
                <ShieldCheck size={13} strokeWidth={1.8} />
                <span>
                  {isSimple
                    ? 'Consistent quantum protection across checked web addresses'
                    : 'Formula: 40 Edge TLS · 35 Subdomains · 15 Protocol · 10 Email/Apps'}
                </span>
              </div>
            )}
          </div>
        </div>

        <div className="score-factors-col">
          <div className="score-factors-head">
            <span className="mono">
              {isSimple ? 'HOW THIS SCORE IS CALCULATED' : 'TRANSPARENT SCORE BREAKDOWN (100 PTS)'}
            </span>
            {streaming && <span className="mono">Updating live…</span>}
          </div>
          <div className="score-factors-grid">
            {score.factors.map((f) => {
              const pct = Math.round((f.points / f.maxPoints) * 100);
              const barTone =
                !hasApex
                  ? 'var(--border-strong)'
                  : pct >= 85
                    ? 'var(--status-cnsa2-fg)'
                    : pct >= 55
                      ? 'var(--status-interim-fg)'
                      : 'var(--status-exposed-fg)';
              return (
                <div key={f.label} className="score-factor-item">
                  <div className="score-factor-top">
                    <span className="score-factor-label">
                      {isSimple ? f.simpleLabel : f.label}
                    </span>
                    <span className="score-factor-pts mono">
                      {hasApex ? `${f.points} / ${f.maxPoints}` : `— / ${f.maxPoints}`}
                    </span>
                  </div>
                  <div className="score-bar-track" aria-hidden="true">
                    <div
                      className="score-bar-fill"
                      style={{ width: hasApex ? `${pct}%` : '0%', background: barTone }}
                    />
                  </div>
                  <div className="score-factor-detail">{f.detail}</div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Benchmark Comparison Strip — how this site stacks up against top live sites */}
      {hasApex && (
        <div className="score-benchmark-strip">
          <div className="benchmark-left">
            <div className="benchmark-head">
              <span className="benchmark-kicker mono">
                {isSimple ? 'HOW THIS COMPARES TO TOP SITES' : 'TOP-SITE BENCHMARK SCALE (0–100)'}
              </span>
              <span className="benchmark-delta mono">
                {normalizedDomain === 'google.com'
                  ? 'Top benchmark leader (MLKEM1024)'
                  : diffFromGoogle >= 0
                    ? `Matches or beats Google (${googleBench.score})`
                    : `${Math.abs(diffFromGoogle)} pts behind Google (${googleBench.score} · ${googleBench.grade})`}
              </span>
            </div>

            <div className="benchmark-ruler" role="img" aria-label={`${domain} scored ${score.score} out of 100 compared to top websites`}>
              <div className="benchmark-track">
                <div
                  className="benchmark-fill"
                  style={{ width: `${Math.max(4, score.score)}%`, background: ringColor }}
                />
                {rulerLandmarks.map((mark) => (
                  <span
                    key={mark.domain}
                    className="benchmark-tick"
                    style={{ left: `${mark.score}%` }}
                    title={`${mark.label} (${mark.domain}): ${mark.score}/100 · ${mark.grade} · ${mark.group}`}
                  />
                ))}
                <span
                  className="benchmark-pin"
                  style={{ left: `${score.score}%`, borderColor: ringColor, color: ringColor }}
                  title={`${domain}: ${score.score}/100 (${score.grade})`}
                />
              </div>

              <div className="benchmark-legend mono">
                {rulerLandmarks.map((mark) => (
                  <span key={mark.domain} className="benchmark-legend-item">
                    {mark.label} {mark.score} ({mark.grade})
                  </span>
                ))}
                <span className="benchmark-legend-self" style={{ color: ringColor }}>
                  ● {domain} {score.score} ({score.grade})
                </span>
              </div>
            </div>
          </div>

          {onCompareWith && (
            <div className="benchmark-actions no-print">
              <span className="benchmark-actions-label">
                <Columns2 size={12} strokeWidth={1.7} />
                <span>{isSimple ? 'Compare live side-by-side:' : 'Head-to-head live compare:'}</span>
              </span>
              <div className="benchmark-chips">
                {comparePeers.map((peer) => (
                  <button
                    key={peer.domain}
                    type="button"
                    className="benchmark-compare-btn"
                    onClick={() => onCompareWith(peer.domain)}
                  >
                    <span>vs</span>
                    <strong className="mono">{peer.domain}</strong>
                    <span className="benchmark-peer-grade mono">{peer.grade}</span>
                    <ArrowRight size={11} strokeWidth={1.8} />
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
