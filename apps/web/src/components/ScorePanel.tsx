import { useState } from 'react';
import { ArrowRight, Check, Columns2, Copy, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAudience } from '../lib/audience';
import { copyToClipboard } from '../lib/exporters';
import { TOP_BENCHMARKS, type QuantumScoreResult } from '../lib/verdict';

interface ScorePanelProps {
  domain: string;
  score: QuantumScoreResult;
  hasIllusion: boolean;
  streaming: boolean;
  hasApex: boolean;
  onCompareWith?: (benchmarkDomain: string) => void;
}

const GRADE_SCALE: readonly QuantumScoreResult['grade'][] = ['F', 'D', 'C', 'B', 'A', 'A+'];

export function ScorePanel({
  domain,
  score,
  hasIllusion,
  streaming,
  hasApex,
  onCompareWith,
}: ScorePanelProps) {
  const { isSimple } = useAudience();
  const [copied, setCopied] = useState(false);

  const radius = 56;
  const circumference = 2 * Math.PI * radius;
  const displayScore = hasApex ? score.score : 0;
  const dashOffset = circumference - (displayScore / 100) * circumference;

  const normalizedDomain = domain.trim().toLowerCase();
  const comparePeers = TOP_BENCHMARKS.filter(
    (b) => b.domain !== normalizedDomain,
  ).slice(0, 3);

  const rulerLandmarks = [
    TOP_BENCHMARKS.find((b) => b.domain === 'github.com')!,
    TOP_BENCHMARKS.find((b) => b.domain === 'cloudflare.com')!,
    TOP_BENCHMARKS.find((b) => b.domain === 'google.com')!,
  ].filter(Boolean);

  const googleBench = TOP_BENCHMARKS[0]!;
  const diffFromGoogle = score.score - googleBench.score;

  const handleCopyScore = async () => {
    const algo = score.factors[0]?.detail ?? '';
    const origin =
      typeof window !== 'undefined' && window.location.origin
        ? window.location.origin
        : 'https://www.quantafeed.com';
    const text = `${domain} — Quantum Safety Score: ${score.score}/100 (Grade ${score.grade}) · ${algo} · ${origin}/?domain=${encodeURIComponent(domain)}`;
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <section
      className="score-panel"
      data-tone={hasApex ? score.tone : 'inconclusive'}
      aria-label={`Quantum Readiness Score for ${domain}`}
    >
      <div className="score-panel-main">
        {/* Highlighted Grade & Score Spotlight */}
        <div className="score-spotlight">
          <div className="score-ring-wrap">
            <svg width="138" height="138" viewBox="0 0 138 138" className="score-ring-svg">
              <circle
                cx="69"
                cy="69"
                r={radius}
                fill="none"
                stroke="var(--score-track)"
                strokeWidth="10"
              />
              <circle
                cx="69"
                cy="69"
                r={radius}
                fill="none"
                stroke="var(--score-fg)"
                strokeWidth="10"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                transform="rotate(-90 69 69)"
                className="score-ring-progress"
              />
            </svg>
            <div className="score-ring-center">
              {!hasApex && streaming ? (
                <span className="spinner" />
              ) : (
                <>
                  <span className="score-grade">{score.grade}</span>
                  <span className="score-number mono">
                    <strong>{score.score}</strong> / 100
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="score-meta">
            <div className="score-meta-top">
              <div className="score-kicker">
                {isSimple ? 'QUANTUM SAFETY SCORE' : 'QUANTUM READINESS SCORE'}
              </div>
              {hasApex && (
                <button
                  type="button"
                  className="score-copy-btn no-print"
                  onClick={() => void handleCopyScore()}
                  title="Copy shareable score summary"
                >
                  {copied ? <Check size={11} strokeWidth={2} /> : <Copy size={11} strokeWidth={1.7} />}
                  <span>{copied ? 'Copied' : 'Share Score'}</span>
                </button>
              )}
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

            {/* 6-step visual grade ladder so the grade meaning is instant */}
            {hasApex && (
              <div className="grade-ladder" aria-label={`Grade ${score.grade} on F to A+ scale`}>
                {GRADE_SCALE.map((g) => (
                  <span
                    key={g}
                    className={`grade-step mono${g === score.grade ? ' active' : ''}`}
                  >
                    {g}
                  </span>
                ))}
              </div>
            )}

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

        {/* Transparent 4-Factor Breakdown */}
        <div className="score-factors-col">
          <div className="score-factors-head">
            <span className="mono">
              {isSimple ? 'HOW THIS SCORE IS CALCULATED' : 'TRANSPARENT SCORE BREAKDOWN (100 PTS)'}
            </span>
            {streaming ? (
              <span className="mono">Updating live…</span>
            ) : (
              hasApex && (
                <span className="score-total-pill mono">
                  {score.score} / 100 PTS
                </span>
              )
            )}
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
                      {hasApex ? (
                        <>
                          <strong>{f.points}</strong> / {f.maxPoints}
                        </>
                      ) : (
                        `— / ${f.maxPoints}`
                      )}
                    </span>
                  </div>
                  <div className="score-bar-track score-bar-lg" aria-hidden="true">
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
                  style={{ width: `${Math.max(4, score.score)}%`, background: 'var(--score-fg)' }}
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
                  style={{ left: `${score.score}%` }}
                  title={`${domain}: ${score.score}/100 (${score.grade})`}
                />
              </div>

              <div className="benchmark-legend mono">
                {rulerLandmarks.map((mark) => (
                  <span key={mark.domain} className="benchmark-legend-item">
                    {mark.label} {mark.score} ({mark.grade})
                  </span>
                ))}
                <span className="benchmark-legend-self">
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
