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
  subdomainsChecked: number;
  hasEmailDns: boolean;
  vendorsChecked: number;
  partial?: boolean;
  onCompareWith?: (benchmarkDomain: string) => void;
  onJumpToFix?: () => void;
  /** Render only the factor breakdown and benchmark (the grade lives in ReportOverview). */
  breakdownOnly?: boolean;
}

const GRADE_SCALE: readonly QuantumScoreResult['grade'][] = ['F', 'D', 'C', 'B', 'A', 'A+'];

export function ScorePanel({
  domain,
  score,
  hasIllusion,
  streaming,
  hasApex,
  subdomainsChecked,
  hasEmailDns,
  vendorsChecked,
  partial = false,
  onCompareWith,
  onJumpToFix,
  breakdownOnly = false,
}: ScorePanelProps) {
  const { isSimple } = useAudience();
  const [copied, setCopied] = useState(false);

  // Hold the final score & grade until the full scan stream finishes so the score
  // never bounces up and down as subdomains, DNS, and SaaS vendors stream in.
  const isFinal = !streaming && hasApex;
  const showScore = isFinal && score.verified;

  const radius = 48;
  const circumference = 2 * Math.PI * radius;
  const displayScore = showScore ? score.score : 0;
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
      className={`score-panel${breakdownOnly ? ' breakdown-only' : ''}`}
      data-tone={showScore ? score.tone : 'inconclusive'}
      aria-label={`Quantum Readiness Score for ${domain}`}
    >
      <div className="score-panel-main">
        {/* Highlighted Grade & Score Spotlight */}
        {!breakdownOnly && (
        <div className="score-spotlight">
          <div className="score-ring-wrap">
            <svg width="116" height="116" viewBox="0 0 116 116" className="score-ring-svg">
              <circle
                cx="58"
                cy="58"
                r={radius}
                fill="none"
                stroke="var(--score-track)"
                strokeWidth="8"
              />
              <circle
                cx="58"
                cy="58"
                r={radius}
                fill="none"
                stroke="var(--score-fg)"
                strokeWidth="8"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                transform="rotate(-90 58 58)"
                className="score-ring-progress"
              />
            </svg>
            <div className="score-ring-center">
              {streaming ? (
                <>
                  <span className="spinner" />
                  <span className="score-ring-status mono">SCORING</span>
                </>
              ) : showScore ? (
                <>
                  <span className="score-grade">{score.grade}</span>
                  <span className="score-number mono">
                    <strong>{score.score}</strong>/100
                  </span>
                </>
              ) : (
                <>
                  <span className="score-grade">—</span>
                  <span className="score-number mono">Unverified</span>
                </>
              )}
            </div>
          </div>

          <div className="score-meta">
            <div className="score-meta-top">
              <div className="score-summary-line">
                {streaming
                  ? isSimple
                    ? `Scanning ${domain}'s front door, subdomains, email & apps…`
                    : `Auditing all 4 pillars for ${domain} — grade locks once probes complete…`
                  : showScore
                    ? isSimple
                      ? score.simpleLine
                      : score.verdictLine
                    : isSimple
                      ? `Could not verify ${domain}'s main website encryption automatically.`
                      : `Apex TLS handshake inconclusive for ${domain} — refusing to assign a passing grade.`}
              </div>
              {showScore && (
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', flexShrink: 0 }}>
                  {onJumpToFix && score.score < 88 && (
                    <button
                      type="button"
                      className="score-fix-btn no-print"
                      onClick={onJumpToFix}
                      title="Jump to step-by-step fix configs and AI agent instructions"
                    >
                      <span>{isSimple ? 'How to Fix' : 'Fix Playbook'}</span>
                      <ArrowRight size={11} strokeWidth={2} />
                    </button>
                  )}
                  <button
                    type="button"
                    className="score-copy-btn no-print"
                    onClick={() => void handleCopyScore()}
                    title="Copy shareable score summary"
                  >
                    {copied ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.7} />}
                    <span>{copied ? 'Copied' : 'Share'}</span>
                  </button>
                </div>
              )}
            </div>

            {/* Live pillar progress indicators while streaming (no bouncing score!) */}
            {streaming && (
              <div className="score-live-pills mono">
                <span className={`score-live-pill${hasApex ? ' done' : ''}`}>
                  {hasApex ? '✓' : '◌'} Front Door
                </span>
                <span className="score-live-pill">
                  ◌ Subdomains ({subdomainsChecked})
                </span>
                <span className={`score-live-pill${hasEmailDns ? ' done' : ''}`}>
                  {hasEmailDns ? '✓' : '◌'} Email &amp; DNS
                </span>
                <span className="score-live-pill">
                  ◌ Apps ({vendorsChecked})
                </span>
              </div>
            )}

            {/* 6-step visual grade ladder once final score is verified */}
            {showScore && (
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

            {showScore && hasIllusion && (
              <div className="score-illusion-delta">
                <ShieldAlert size={13} strokeWidth={1.9} />
                <span>
                  {isSimple ? 'Homepage alone:' : 'Edge-only:'}{' '}
                  <strong className="mono">
                    {score.edgeGrade} ({score.edgeScore})
                  </strong>{' '}
                  → {isSimple ? 'Full company:' : 'Real surface:'}{' '}
                  <strong className="mono">
                    {score.grade} ({score.score})
                  </strong>
                </span>
              </div>
            )}

            {showScore && partial && (
              <div className="score-illusion-delta">
                <ShieldAlert size={13} strokeWidth={1.9} />
                <span>
                  Partial scan (14s budget hit) — some probes were still pending; re-scan for full coverage.
                </span>
              </div>
            )}

            {showScore && !hasIllusion && !partial && score.score >= 82 && (
              <div className="score-aligned-note">
                <ShieldCheck size={13} strokeWidth={1.9} />
                <span>
                  {isSimple
                    ? 'Consistent quantum protection across checked web addresses'
                    : '40 Edge TLS · 35 Subdomains · 15 Protocol · 10 Email/Apps'}
                </span>
              </div>
            )}
          </div>
        </div>
        )}

        {/* Transparent 4-Factor Breakdown */}
        <div className="score-factors-col">
          <div className="score-factors-head">
            <span className="mono">
              {isSimple ? 'Score breakdown' : 'Score breakdown (100 pts)'}
            </span>
            {streaming ? (
              <span className="mono">Probing live…</span>
            ) : (
              showScore && (
                <span className="score-total-pill mono">
                  {score.score} / 100 PTS
                </span>
              )
            )}
          </div>
          <div className="score-factors-grid">
            {score.factors.map((f, idx) => {
              // Pillars 0 (Front Door TLS) and 2 (Transport Hardening) depend strictly on
              // the apex handshake, so they lock in once apex arrives without ever jumping.
              // Pillars 1 (Subdomains) and 3 (Email & Vendors) hold until streaming finishes.
              const isApexOnlyPillar = idx === 0 || idx === 2;
              const pillarReady = isApexOnlyPillar
                ? hasApex && (streaming || score.verified)
                : showScore;
              const pct = Math.round((f.points / f.maxPoints) * 100);
              const barTone = !pillarReady
                ? 'var(--border-strong)'
                : pct >= 85
                  ? 'var(--status-cnsa2-fg)'
                  : pct >= 55
                    ? 'var(--status-interim-fg)'
                    : 'var(--status-exposed-fg)';
              const pendingDetail =
                idx === 1
                  ? subdomainsChecked > 0
                    ? `Checking subdomains… (${subdomainsChecked} probed)`
                    : 'Discovering live subdomains…'
                  : idx === 3
                    ? hasEmailDns
                      ? `Email checked · probing apps (${vendorsChecked})…`
                      : 'Checking DNSSEC, MTA-STS & apps…'
                    : 'Connecting TLS 1.3 handshake…';

              return (
                <div key={f.label} className="score-factor-item">
                  <div className="score-factor-top">
                    <span className="score-factor-label">
                      {isSimple ? f.simpleLabel : f.label}
                    </span>
                    <span className="score-factor-pts mono">
                      {pillarReady ? (
                        <>
                          <strong>{f.points}</strong>/{f.maxPoints}
                        </>
                      ) : (
                        `—/${f.maxPoints}`
                      )}
                    </span>
                  </div>
                  <div className="score-bar-track score-bar-lg" aria-hidden="true">
                    <div
                      className="score-bar-fill"
                      style={{ width: pillarReady ? `${pct}%` : '0%', background: barTone }}
                    />
                  </div>
                  <div className="score-factor-detail">
                    {pillarReady ? f.detail : streaming ? pendingDetail : 'Unverified'}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Benchmark Comparison Strip — shown once final verified score is locked in */}
      {showScore && (
        <div className="score-benchmark-strip">
          <div className="benchmark-left">
            <div className="benchmark-head">
              <span className="benchmark-label">
                {isSimple ? 'Compared to top sites' : 'Top-site benchmark (0–100)'}
              </span>
              <span className="benchmark-delta mono">
                {normalizedDomain === 'google.com'
                  ? 'Top benchmark leader (MLKEM1024)'
                  : diffFromGoogle >= 0
                    ? `Matches or beats Google (${googleBench.score})`
                    : `${Math.abs(diffFromGoogle)} pts behind Google (${googleBench.score} · ${googleBench.grade})`}
              </span>
            </div>

            <div
              className="benchmark-ruler"
              role="img"
              aria-label={`${domain} scored ${score.score} out of 100 compared to top websites`}
            >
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
                <Columns2 size={13} strokeWidth={1.7} />
                <span>{isSimple ? 'Compare live:' : 'Head-to-head compare:'}</span>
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
