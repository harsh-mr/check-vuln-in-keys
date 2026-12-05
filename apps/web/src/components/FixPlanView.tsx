import { Fragment, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Terminal,
} from 'lucide-react';
import type {
  EmailDnsAudit,
  ExposureReport,
  LocalAndRepoAudit,
  SaasVendorFinding,
  TlsEndpointResult,
} from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import {
  buildAgentFixPrompt,
  buildSingleFindingAgentPrompt,
  copyToClipboard,
  downloadMarkdown,
} from '../lib/exporters';
import type { QuantumScoreResult } from '../lib/verdict';
import {
  formatMinutes,
  gradeToneFromScore,
  letterGradeFromScore,
  type FixChecklistItem,
} from '../lib/scan-model';
import { matchFixSlugForFinding } from '../lib/seo-pages';
import { FixPlaybookPanel } from './FixPlaybookPanel';
import { CopyButton } from './VerdictBadge';

interface FixPlanViewProps {
  domain: string;
  report: ExposureReport | null;
  score: QuantumScoreResult;
  apex?: TlsEndpointResult;
  subdomains: TlsEndpointResult[];
  emailDns?: EmailDnsAudit;
  saasVendors: SaasVendorFinding[];
  localAudit: LocalAndRepoAudit | null;
  checklist: FixChecklistItem[];
  streaming: boolean;
  onOpenFixGuide?: (path: string) => void;
}

export function FixPlanView({
  domain,
  report,
  score,
  apex,
  subdomains,
  emailDns,
  saasVendors,
  localAudit,
  checklist,
  streaming,
  onOpenFixGuide,
}: FixPlanViewProps) {
  const { isSimple } = useAudience();
  const [checkedIds, setCheckedIds] = useState<Set<string>>(() => new Set());
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [agentCopied, setAgentCopied] = useState(false);

  const agentPrompt = useMemo(
    () => (report ? buildAgentFixPrompt(report, score, localAudit) : ''),
    [report, score, localAudit],
  );

  const toggleChecked = (id: string) => {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  // Compute step-by-step score trajectory
  const baseScore = score.verified ? score.score : 0;
  const totalPossibleGain = checklist.reduce((s, item) => s + item.points, 0);
  const targetScore = Math.min(100, baseScore + totalPossibleGain);
  const targetGrade = letterGradeFromScore(targetScore);

  const earnedPoints = checklist.reduce(
    (s, item) => (checkedIds.has(item.id) ? s + item.points : s),
    0,
  );
  const currentScore = Math.min(100, baseScore + earnedPoints);
  const currentGrade = letterGradeFromScore(currentScore);
  const currentTone = gradeToneFromScore(currentScore);

  const doneCount = checklist.filter((i) => checkedIds.has(i.id)).length;
  const minutesLeft = checklist.reduce(
    (s, item) => (checkedIds.has(item.id) ? s : s + item.minutes),
    0,
  );

  const maxPts = Math.max(1, ...checklist.map((i) => i.points));

  // Build SVG points for the trajectory chart
  const chartPoints = useMemo(() => {
    const x0 = 42;
    const x1 = 520;
    const yTop = 26; // 100
    const yBot = 166; // 40 (or minScore floor)
    const minVal = Math.min(40, Math.floor(baseScore / 10) * 10);
    const span = Math.max(20, 100 - minVal);
    const mapY = (val: number) => yBot - ((Math.max(minVal, Math.min(100, val)) - minVal) / span) * (yBot - yTop);

    const steps = checklist.length;
    const pts: { x: number; y: number; val: number }[] = [{ x: x0, y: mapY(baseScore), val: baseScore }];
    let acc = baseScore;
    for (let i = 0; i < steps; i++) {
      acc = Math.min(100, acc + checklist[i]!.points);
      const frac = (i + 1) / Math.max(1, steps);
      pts.push({ x: x0 + frac * (x1 - x0), y: mapY(acc), val: acc });
    }
    if (steps === 0) {
      pts.push({ x: x1, y: mapY(baseScore), val: baseScore });
    }

    const doneFrac = steps > 0 ? doneCount / steps : 0;
    const activeX = x0 + doneFrac * (x1 - x0);
    const activeY = mapY(currentScore);

    return { pts, minVal, mapY, activeX, activeY, x0, x1 };
  }, [baseScore, checklist, doneCount, currentScore]);

  const pathD = chartPoints.pts
    .map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(' ');

  const handleCopyPrompt = async () => {
    if (!agentPrompt) return;
    if (await copyToClipboard(agentPrompt)) {
      setAgentCopied(true);
      window.setTimeout(() => setAgentCopied(false), 1900);
    }
  };

  const handleCopyRow = async (item: FixChecklistItem) => {
    if (await copyToClipboard(item.patchText)) {
      setCopiedId(item.id);
      window.setTimeout(() => setCopiedId((cur) => (cur === item.id ? null : cur)), 1700);
    }
  };

  return (
    <div className="fix-plan-stack">
      {/* Page Header */}
      <div className="page-header-row">
        <div>
          <h1 className="page-h1">Fix plan</h1>
          <p className="page-sub">
            {checklist.length > 0
              ? targetGrade !== score.grade
                ? `${checklist.length} ${checklist.length === 1 ? 'fix takes' : 'fixes take'} ${domain} from ${score.grade} to ${targetGrade}.`
                : `${checklist.length} ${checklist.length === 1 ? 'item' : 'items'} to strengthen ${domain}${totalPossibleGain > 0 ? ` (+${totalPossibleGain} pts)` : ''}.`
              : streaming
                ? `Checking ${domain} for fixes…`
                : `All checked web addresses on ${domain} are already quantum-safe.`}
          </p>
        </div>

        <div className="page-header-actions no-print">
          <button
            type="button"
            className="qf-btn-white"
            disabled={!agentPrompt || streaming}
            onClick={() => void handleCopyPrompt()}
          >
            {agentCopied ? <Check size={13} strokeWidth={2.2} /> : null}
            <span>{agentCopied ? 'Copied AI prompt' : 'Copy AI prompt'}</span>
          </button>
          <button
            type="button"
            className="qf-pill-btn"
            disabled={!agentPrompt || streaming}
            onClick={() => agentPrompt && downloadMarkdown(`FIX_QUANTUM_${domain}.md`, agentPrompt)}
          >
            <Download size={13} strokeWidth={1.7} />
            <span>Download plan</span>
          </button>
        </div>
      </div>

      {/* 1. SCORE AS YOU FIX TRAJECTORY CARD */}
      <section className="fix-hero-card" aria-label="Projected score trajectory">
        <div className="fix-chart-pane">
          <div className="area-summary-head">
            <h2 className="area-summary-title">Score as you fix</h2>
            <p className="area-summary-sub">
              {isSimple
                ? 'Tick off items below to see your score climb.'
                : 'Each step is one fix, in this order.'}
            </p>
          </div>

          <svg className="fix-trajectory-svg" viewBox="0 0 560 190" aria-hidden="true">
            {[100, Math.round((100 + chartPoints.minVal) / 2), chartPoints.minVal].map((val) => {
              const y = chartPoints.mapY(val);
              return (
                <g key={val}>
                  <text x={28} y={y + 4} textAnchor="end" className="chart-axis-lbl mono">
                    {val}
                  </text>
                  <line x1={38} y1={y} x2={540} y2={y} className="chart-grid-line" />
                </g>
              );
            })}

            {/* Projected full dashed curve */}
            <path d={pathD} fill="none" className="chart-projected-line" />

            {/* Completed emerald progress line */}
            {doneCount > 0 && (
              <line
                x1={chartPoints.x0}
                y1={chartPoints.mapY(baseScore)}
                x2={chartPoints.activeX}
                y2={chartPoints.activeY}
                className="chart-done-line"
              />
            )}

            {/* Target end label */}
            {checklist.length > 0 && totalPossibleGain > 0 && (
              <text
                x={chartPoints.x1 - 4}
                y={Math.max(18, chartPoints.mapY(targetScore) - 10)}
                textAnchor="end"
                className="chart-target-lbl mono"
              >
                {targetGrade} · {targetScore}
              </text>
            )}

            {/* Current active marker dot */}
            <circle cx={chartPoints.activeX} cy={chartPoints.activeY} r={10} className="chart-dot-halo" />
            <circle cx={chartPoints.activeX} cy={chartPoints.activeY} r={5} className="chart-dot-core" />
          </svg>
        </div>

        <div className="fix-kpi-pane">
          <div className="fix-kpi-block">
            <span className="fix-kpi-label">Done</span>
            <div className="fix-kpi-val tabular">
              <strong>{doneCount}</strong>
              <span className="fix-kpi-muted">/{checklist.length}</span>
            </div>
          </div>

          <div className="fix-kpi-block">
            <span className="fix-kpi-label">Score</span>
            <div className={`fix-kpi-score tone-${currentTone} tabular`}>
              {score.verified ? `${currentGrade} · ${currentScore}` : '—'}
            </div>
          </div>

          <div className="fix-kpi-block">
            <span className="fix-kpi-label">Time left</span>
            <div className="fix-kpi-val tabular">
              <strong>{formatMinutes(minutesLeft)}</strong>
            </div>
          </div>
        </div>
      </section>

      {/* 2. INTERACTIVE CHECKLIST TABLE */}
      {checklist.length === 0 ? (
        <div className="qf-card-panel">
          <div className="clean-empty-state">
            <CheckCircle2 size={18} strokeWidth={1.8} className="is-good-ink" />
            <span>
              {streaming
                ? `Probing ${domain} for actionable fixes…`
                : `No priority fixes found for ${domain}. Add \`npx quantafeed-pqc-scan domain ${domain} --ci\` to catch future regressions.`}
            </span>
          </div>
        </div>
      ) : (
        <section className="qf-card-panel" aria-label="Prioritized fix checklist">
          <div className="fix-checklist-list">
            {checklist.map((item, idx) => {
              const checked = checkedIds.has(item.id);
              const expanded = expandedId === item.id;
              const primary = item.items[0]!;
              const barWidth = item.points > 0 ? Math.max(14, Math.round((item.points / maxPts) * 100)) : 0;
              const beforeLines = primary.before ? primary.before.split('\n') : [];
              const afterLines = primary.after ? primary.after.split('\n') : [];
              const cmdLines = primary.command ? primary.command.split('\n') : [];
              const hasCode = beforeLines.length > 0 || afterLines.length > 0 || cmdLines.length > 0;

              return (
                <Fragment key={item.id}>
                  <div className={`fix-check-row${checked ? ' is-done' : ''}`}>
                    <label className="fix-checkbox-wrap" aria-label={`Mark ${item.target} done`}>
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleChecked(item.id)}
                      />
                      <span className="fix-checkbox-box" aria-hidden="true">
                        {checked && <Check size={12} strokeWidth={2.5} />}
                      </span>
                    </label>

                    <span className="fix-idx mono tabular">
                      {String(idx + 1).padStart(2, '0')}
                    </span>

                    <button
                      type="button"
                      className="fix-main-btn"
                      onClick={() => setExpandedId(expanded ? null : item.id)}
                      aria-expanded={expanded}
                    >
                      <div className={`fix-row-title${isSimple ? '' : ' mono'}`}>
                        {isSimple ? item.simpleTitle : item.target}
                      </div>

                      {isSimple ? (
                        <div className="fix-row-sub-simple">
                          {item.simpleTargets.slice(0, 4).map((t) => (
                            <span key={t} className="fix-mini-chip mono">
                              {t}
                            </span>
                          ))}
                          {item.simpleTargets.length > 4 && (
                            <span className="fix-mini-chip mono">+{item.simpleTargets.length - 4}</span>
                          )}
                          {item.simpleTargets.length === 0 && (
                            <span className="fix-row-plain-note">{item.simpleNow} → {item.simpleChangeTo}</span>
                          )}
                        </div>
                      ) : (
                        <div className="fix-row-transition mono">
                          <span className={`is-trans-${item.tone}`}>{item.now}</span>
                          <span className="fix-first-arrow" aria-hidden="true">→</span>
                          <span className="is-good-ink">{item.changeTo}</span>
                        </div>
                      )}

                      {item.watchOutFor && (
                        <div className="fix-row-watchout">
                          <AlertTriangle size={11} strokeWidth={2} aria-hidden="true" />
                          <span>
                            <strong>Watch out for:</strong> {item.watchOutFor}
                          </span>
                        </div>
                      )}
                    </button>

                    <span className="fix-area-col">{item.area}</span>

                    <div className="fix-gain-col">
                      {item.points > 0 ? (
                        <>
                          <span className="fix-gain-bar-track" aria-hidden="true">
                            <span className="fix-gain-bar-fill" style={{ width: `${barWidth}%` }} />
                          </span>
                          <span className="fix-gain-pts mono tabular">+{item.points}</span>
                        </>
                      ) : item.unscored ? (
                        <span
                          className={`fix-gain-optional is-trans-${item.tone}`}
                          title="Login-token keys are not part of the quantum score yet, so this fix shows no points."
                        >
                          {item.tone === 'bad'
                            ? isSimple ? 'Fix now' : 'Not scored · fix now'
                            : isSimple ? 'Plan ahead' : 'Not scored'}
                        </span>
                      ) : (
                        <span className="fix-gain-optional">
                          {isSimple ? 'Optional' : 'Hardening'}
                        </span>
                      )}
                    </div>

                    <span className="fix-time-col mono tabular">{item.minutes} min</span>

                    <div className="fix-row-actions no-print">
                      <button
                        type="button"
                        className="qf-pill-btn sm"
                        onClick={() => void handleCopyRow(item)}
                      >
                        {copiedId === item.id ? <Check size={12} strokeWidth={2} /> : null}
                        <span>{copiedId === item.id ? 'Copied' : 'Copy fix'}</span>
                      </button>
                      <button
                        type="button"
                        className="fix-expand-btn"
                        aria-expanded={expanded}
                        aria-label={expanded ? 'Hide diff details' : 'Show diff details'}
                        onClick={() => setExpandedId(expanded ? null : item.id)}
                      >
                        {expanded ? <ChevronDown size={14} strokeWidth={1.8} /> : <ChevronRight size={14} strokeWidth={1.8} />}
                      </button>
                    </div>
                  </div>

                  {expanded && (
                    <div className="fix-row-drawer">
                      <p className="fix-drawer-summary">
                        {item.summary}{' '}
                        {(() => {
                          const fixPath = `/fix/${matchFixSlugForFinding(`${item.target} ${primary.stack} ${primary.title}`)}`;
                          return (
                            <a
                              href={fixPath}
                              className="qf-inline-link no-print"
                              onClick={(e) => {
                                if (onOpenFixGuide) {
                                  e.preventDefault();
                                  onOpenFixGuide(fixPath);
                                }
                              }}
                            >
                              Full fix guide →
                            </a>
                          );
                        })()}
                      </p>
                      {item.watchOutFor && (
                        <div className="watch-out-strip">
                          <AlertTriangle size={14} strokeWidth={1.9} aria-hidden="true" />
                          <span>
                            <strong>Watch out for:</strong> {item.watchOutFor}
                          </span>
                        </div>
                      )}
                      {hasCode && (
                        <div className="diff-frame">
                          <div className="diff-frame-bar no-print">
                            <span className="diff-frame-label mono">
                              <Terminal size={12} strokeWidth={1.7} />
                              <span>{primary.stack}</span>
                            </span>
                            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                              <CopyButton
                                text={buildSingleFindingAgentPrompt(domain, primary, item.items, item.simpleTargets)}
                                label="Copy for Agent"
                                className="btn btn-xs diff-copy-btn"
                              />
                              <CopyButton
                                text={item.patchText}
                                label="Copy Patch"
                                className="btn btn-xs diff-copy-btn"
                              />
                            </div>
                          </div>
                          <div className="diff-container">
                            {beforeLines.map((line, i) => (
                              <div key={`b-${i}`} className="diff-line del">
                                <span className="diff-sigil" aria-hidden="true">−</span>
                                <span>{line}</span>
                              </div>
                            ))}
                            {afterLines.map((line, i) => (
                              <div key={`a-${i}`} className="diff-line add">
                                <span className="diff-sigil" aria-hidden="true">+</span>
                                <span>{line}</span>
                              </div>
                            ))}
                            {cmdLines.map((line, i) => (
                              <div key={`c-${i}`} className="diff-line cmd">
                                <span className="diff-sigil" aria-hidden="true">$</span>
                                <span>{line}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </Fragment>
              );
            })}
          </div>
        </section>
      )}

      {/* 3. SELF-SERVE STACK RECIPES (Cloudflare, Nginx, AWS ALB, Caddy, Envoy, HAProxy, Go, DNS) */}
      {report && apex && !streaming && (
        <details className="qf-details-box no-print" open={!isSimple && checklist.length === 0}>
          <summary className="qf-details-summary">
            <ChevronRight size={14} strokeWidth={1.8} className="qf-details-caret" aria-hidden="true" />
            <span>
              {isSimple
                ? 'Developer setup recipes (Cloudflare, Nginx, AWS, Caddy, Go, DNS)'
                : 'Self-serve server & cloud config recipes + live verification commands'}
            </span>
          </summary>
          <div className="qf-details-body">
            <FixPlaybookPanel
              report={report}
              score={score}
              apex={apex}
              subdomains={subdomains}
              emailDns={emailDns}
              saasVendors={saasVendors}
              localAudit={localAudit}
              streaming={streaming}
            />
          </div>
        </details>
      )}
    </div>
  );
}
