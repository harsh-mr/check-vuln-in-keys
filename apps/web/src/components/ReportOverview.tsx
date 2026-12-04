import { useMemo, useState } from 'react';
import { ArrowRight, Check, ChevronRight, Copy } from 'lucide-react';
import { useAudience } from '../lib/audience';
import { copyToClipboard } from '../lib/exporters';
import type { ReportSummary } from '../lib/report-summary';
import type { QuantumScoreResult } from '../lib/verdict';
import {
  gradeToneFromScore,
  type ConstellationNode,
  type FixChecklistItem,
  type ScanModel,
} from '../lib/scan-model';
import { AreaSummaryCard, type SummaryTone } from './AreaSummaryCard';
import { ScorePanel } from './ScorePanel';
import type { ScanTab } from './Sidebar';

interface ReportOverviewProps {
  domain: string;
  summary: ReportSummary;
  score: QuantumScoreResult;
  model: ScanModel;
  topFixes: FixChecklistItem[];
  totalFixCount: number;
  hasApex: boolean;
  hasIllusion: boolean;
  streaming: boolean;
  latestTelemetry: string | null;
  subdomainsChecked: number;
  hasEmailDns: boolean;
  vendorsChecked: number;
  partial?: boolean;
  onSelectTab: (tab: ScanTab) => void;
  onCompareWith?: (benchmarkDomain: string) => void;
}

interface PositionedNode {
  node: ConstellationNode;
  x: number;
  y: number;
  hubX: number;
  hubY: number;
}

const HUBS: Record<
  ConstellationNode['cluster'],
  { x: number; y: number; label: string; tab: ScanTab; startAngle: number; sweep: number }
> = {
  website: { x: 248, y: 98, label: 'Website', tab: 'tls', startAngle: 145, sweep: 230 },
  email: { x: 642, y: 102, label: 'Email', tab: 'email', startAngle: -65, sweep: 220 },
  apps: { x: 262, y: 252, label: 'Apps', tab: 'saas', startAngle: 120, sweep: 220 },
  code: { x: 636, y: 246, label: 'Code & keys', tab: 'local', startAngle: -70, sweep: 220 },
  // Below the score and domain label: keys sit in a row either side of the hub
  // (see layoutClusterNodes), so they never reach up into the label at y=256.
  login: { x: 440, y: 314, label: 'Logins', tab: 'login', startAngle: 180, sweep: 180 },
};

const LOGIN_ROW_MAX = 8;
const LOGIN_ROW_SPACING = 34;
/** The Logins spoke starts under the domain label (drawn at y=256) instead of crossing it. */
const LOGIN_SPOKE_START_Y = 268;

function layoutClusterNodes(nodes: ConstellationNode[]): PositionedNode[] {
  const byCluster: Record<ConstellationNode['cluster'], ConstellationNode[]> = {
    website: [],
    email: [],
    login: [],
    apps: [],
    code: [],
  };
  for (const n of nodes) {
    if (byCluster[n.cluster].length < 10) {
      byCluster[n.cluster].push(n);
    }
  }

  const out: PositionedNode[] = [];
  (Object.keys(HUBS) as ConstellationNode['cluster'][]).forEach((cluster) => {
    const list = byCluster[cluster];
    const hub = HUBS[cluster];
    const count = list.length;
    if (count === 0) return;

    if (cluster === 'login') {
      // Alternate left/right of the hub: 34px apart, at most 8 (x 304–576).
      list.slice(0, LOGIN_ROW_MAX).forEach((node, idx) => {
        const step = Math.floor(idx / 2) + 1;
        const x = hub.x + (idx % 2 === 0 ? -1 : 1) * step * LOGIN_ROW_SPACING;
        out.push({ node, x, y: hub.y, hubX: hub.x, hubY: hub.y });
      });
      return;
    }

    const baseRadius = count <= 4 ? 54 : count <= 7 ? 62 : 68;
    list.forEach((node, idx) => {
      const frac = count === 1 ? 0.5 : idx / (count - 1);
      const deg = hub.startAngle + frac * hub.sweep;
      const rad = (deg * Math.PI) / 180;
      const r = idx % 2 === 0 ? baseRadius : baseRadius - 8;
      const x = Math.max(46, Math.min(834, hub.x + Math.cos(rad) * r));
      const y = Math.max(36, Math.min(314, hub.y + Math.sin(rad) * r));
      out.push({ node, x, y, hubX: hub.x, hubY: hub.y });
    });
  });

  return out;
}

const TONE_COLOR_HEX: Record<SummaryTone, string> = {
  bad: 'var(--status-exposed-fg)',
  warn: 'var(--status-interim-fg)',
  good: 'var(--status-cnsa2-fg)',
  unknown: 'var(--status-inconclusive-fg)',
};

export function ReportOverview({
  domain,
  summary,
  score,
  model,
  topFixes,
  totalFixCount,
  hasApex,
  hasIllusion,
  streaming,
  latestTelemetry,
  subdomainsChecked,
  hasEmailDns,
  vendorsChecked,
  partial = false,
  onSelectTab,
  onCompareWith,
}: ReportOverviewProps) {
  const { isSimple } = useAudience();
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [copiedFixId, setCopiedFixId] = useState<string | null>(null);
  const [shareCopied, setShareCopied] = useState(false);

  const graded = !streaming && hasApex && score.verified && summary.apexMeasured;
  const unmeasured = !streaming && hasApex && !summary.apexMeasured;

  const positioned = useMemo(() => layoutClusterNodes(model.nodes), [model.nodes]);

  const activeNode = useMemo(() => {
    if (hoveredId) {
      const hit = positioned.find((p) => p.node.id === hoveredId);
      if (hit) return hit.node;
    }
    return (
      positioned.find((p) => p.node.tone === 'bad')?.node ??
      positioned.find((p) => p.node.tone === 'warn')?.node ??
      positioned[0]?.node ??
      null
    );
  }, [hoveredId, positioned]);

  const scoreTone = graded ? gradeToneFromScore(score.score) : 'unknown';
  const ringRadius = 44;
  const ringCirc = 2 * Math.PI * ringRadius;
  const ringOffset = ringCirc - ((graded ? score.score : 0) / 100) * ringCirc;

  // Ordered unit tones for the At-a-glance lock icon matrix (exposed first, then stopgap, then safe/other)
  const lockUnits: SummaryTone[] = [
    ...Array<SummaryTone>(model.counts.outdated).fill('bad'),
    ...Array<SummaryTone>(model.counts.stopgap).fill('warn'),
    ...Array<SummaryTone>(model.counts.safe + model.counts.unchecked).fill('good'),
  ];

  const areaBars = [
    {
      key: 'tls',
      label: 'Website',
      pct: model.areaStats.website.pct,
      tone: (model.areaStats.website.exposed > 0 ? 'bad' : 'good') as SummaryTone,
    },
    {
      key: 'email',
      label: 'Email',
      pct: model.areaStats.email.pct,
      tone: (model.areaStats.email.exposed > 0 ? 'bad' : 'good') as SummaryTone,
    },
    ...(model.areaStats.login.total > 0
      ? [
          {
            key: 'login',
            label: 'Logins',
            pct: model.areaStats.login.pct,
            tone: (model.areaStats.login.exposed > 0 ? 'bad' : 'good') as SummaryTone,
          },
        ]
      : []),
    {
      key: 'saas',
      label: 'Apps',
      pct: model.areaStats.apps.pct,
      tone: (model.areaStats.apps.exposed > 0 ? 'bad' : 'good') as SummaryTone,
    },
    ...(model.areaStats.code.total > 0
      ? [
          {
            key: 'local',
            label: 'Code & keys',
            pct: model.areaStats.code.pct,
            tone: (model.areaStats.code.exposed > 0 ? 'bad' : 'good') as SummaryTone,
          },
        ]
      : []),
  ];

  const handleCopyFix = async (fix: FixChecklistItem) => {
    if (await copyToClipboard(fix.patchText)) {
      setCopiedFixId(fix.id);
      window.setTimeout(() => setCopiedFixId((cur) => (cur === fix.id ? null : cur)), 1700);
    }
  };

  const handleShare = async () => {
    const text = `${domain}: Quantum Safety Score ${score.score}/100 (Grade ${score.grade}) · ${window.location.origin}/?domain=${encodeURIComponent(domain)}`;
    if (await copyToClipboard(text)) {
      setShareCopied(true);
      window.setTimeout(() => setShareCopied(false), 1800);
    }
  };

  const activeClusters = new Set(positioned.map((p) => p.node.cluster));

  return (
    <div className="overview-stack">
      {/* 1. RADIAL EXPOSURE CONSTELLATION + HIGHLIGHTED SCORE HERO */}
      <section className="constellation-card" aria-label={`Exposure map and score for ${domain}`}>
        {/* Top-center Callout Pill */}
        {activeNode && !streaming && (
          <button
            type="button"
            className={`constellation-callout tone-${activeNode.tone}`}
            onClick={() => onSelectTab(activeNode.tab)}
            title="Click to inspect this area"
          >
            <span className="constellation-callout-host mono">
              {isSimple ? activeNode.simpleLabel : activeNode.label}
            </span>
            <span className="constellation-callout-meta mono">
              {isSimple ? activeNode.simpleMeta : activeNode.techMeta}
            </span>
          </button>
        )}

        {streaming && latestTelemetry && (
          <div className="constellation-callout tone-unknown" aria-live="polite">
            <span className="constellation-callout-host">Scanning {domain}…</span>
            <span className="constellation-callout-meta mono">{latestTelemetry}</span>
          </div>
        )}

        {/* Interactive Constellation SVG */}
        <svg
          className="constellation-svg"
          viewBox="0 0 880 356"
          role="img"
          aria-label={
            graded
              ? `${domain} score ${score.score} out of 100, Grade ${score.grade}. ${model.counts.outdated} exposed, ${model.counts.safe} quantum-safe.`
              : `Scanning ${domain}`
          }
        >
          {/* Center-to-Hub Spokes */}
          {(Object.keys(HUBS) as ConstellationNode['cluster'][]).map((clusterKey) => {
            const hub = HUBS[clusterKey];
            const populated = activeClusters.has(clusterKey);
            return (
              <line
                key={`spoke-${clusterKey}`}
                x1={440}
                y1={clusterKey === 'login' ? LOGIN_SPOKE_START_Y : 182}
                x2={hub.x}
                y2={hub.y}
                className={`constellation-spoke${populated ? '' : ' is-empty'}`}
              />
            );
          })}

          {/* Hub-to-Leaf Lines */}
          {positioned.map((p) => (
            <line
              key={`edge-${p.node.id}`}
              x1={p.hubX}
              y1={p.hubY}
              x2={p.x}
              y2={p.y}
              className="constellation-branch"
            />
          ))}

          {/* Cluster Hubs */}
          {(Object.keys(HUBS) as ConstellationNode['cluster'][]).map((clusterKey) => {
            const hub = HUBS[clusterKey];
            const populated = activeClusters.has(clusterKey);
            return (
              <g
                key={`hub-${clusterKey}`}
                className="constellation-hub-group"
                onClick={() => onSelectTab(hub.tab)}
                style={{ cursor: 'pointer' }}
              >
                <circle
                  cx={hub.x}
                  cy={hub.y}
                  r={populated ? 4.5 : 4}
                  className={`constellation-hub-dot${populated ? '' : ' is-empty'}`}
                />
                {!populated && (
                  <text
                    x={hub.x}
                    y={hub.y + 18}
                    textAnchor="middle"
                    className="constellation-empty-lbl"
                  >
                    + {hub.label}
                  </text>
                )}
              </g>
            );
          })}

          {/* Leaf Nodes */}
          {positioned.map((p) => {
            const isSelected = activeNode?.id === p.node.id;
            const isUnchecked = p.node.tone === 'unknown';
            const fill = TONE_COLOR_HEX[p.node.tone];
            return (
              <g
                key={p.node.id}
                className={`constellation-node${isSelected ? ' is-selected' : ''}`}
                style={{ cursor: 'pointer' }}
                onMouseEnter={() => setHoveredId(p.node.id)}
                onFocus={() => setHoveredId(p.node.id)}
                onClick={() => onSelectTab(p.node.tab)}
                tabIndex={0}
                role="button"
                aria-label={`${isSimple ? p.node.simpleLabel : p.node.label}: ${isSimple ? p.node.simpleMeta : p.node.techMeta}`}
              >
                {!isUnchecked && (
                  <circle
                    cx={p.x}
                    cy={p.y}
                    r={isSelected ? 17 : 13}
                    fill={fill}
                    opacity={p.node.tone === 'bad' ? 0.2 : 0.14}
                  />
                )}
                <circle
                  cx={p.x}
                  cy={p.y}
                  r={isSelected ? 6.2 : 4.8}
                  fill={isUnchecked ? 'var(--bg-surface)' : fill}
                  stroke={isUnchecked ? 'var(--ink-muted)' : 'none'}
                  strokeWidth={isUnchecked ? 1.5 : 0}
                />
              </g>
            );
          })}

          {/* CENTER FOCAL SCORE GAUGE — HIGHLIGHTED & UNMISTAKABLE */}
          <g className="constellation-center">
            <circle cx={440} cy={182} r={54} className="constellation-center-bg" />
            <circle cx={440} cy={182} r={ringRadius} className="constellation-ring-track" />
            <circle
              cx={440}
              cy={182}
              r={ringRadius}
              fill="none"
              stroke={
                scoreTone === 'good'
                  ? 'var(--status-cnsa2-fg)'
                  : scoreTone === 'warn'
                    ? 'var(--status-interim-fg)'
                    : scoreTone === 'bad'
                      ? 'var(--status-exposed-fg)'
                      : 'var(--border-strong)'
              }
              strokeWidth="5.5"
              strokeLinecap="round"
              strokeDasharray={ringCirc}
              strokeDashoffset={ringOffset}
              transform="rotate(-90 440 182)"
              className="score-ring-progress"
            />
            {graded ? (
              <>
                <text
                  x={440}
                  y={179}
                  textAnchor="middle"
                  className={`constellation-score-num tone-${scoreTone}`}
                >
                  {score.score}
                </text>
                <text x={440} y={197} textAnchor="middle" className="constellation-score-sub">
                  GRADE {score.grade}
                </text>
              </>
            ) : unmeasured ? (
              <>
                <text x={440} y={184} textAnchor="middle" className="constellation-score-num tone-unknown">
                  ?
                </text>
                <text x={440} y={200} textAnchor="middle" className="constellation-score-sub">
                  UNVERIFIED
                </text>
              </>
            ) : (
              <text x={440} y={186} textAnchor="middle" className="constellation-score-sub">
                SCANNING
              </text>
            )}
            <text x={440} y={256} textAnchor="middle" className="constellation-domain-lbl mono">
              {domain}
            </text>
          </g>
        </svg>

        {/* Bottom-left Floating Exposure Legend */}
        <div className="constellation-legend" aria-label="Exposure counts">
          <div className="constellation-legend-title">Exposure</div>
          <div className="constellation-legend-row">
            <span className="legend-dot is-bad" aria-hidden="true" />
            <span>{isSimple ? 'Needs upgrade' : 'Outdated'}</span>
            <strong className="mono tabular">{model.counts.outdated}</strong>
          </div>
          <div className="constellation-legend-row">
            <span className="legend-dot is-warn" aria-hidden="true" />
            <span>{isSimple ? 'Halfway' : 'Stopgap'}</span>
            <strong className="mono tabular">{model.counts.stopgap}</strong>
          </div>
          <div className="constellation-legend-row">
            <span className="legend-dot is-good" aria-hidden="true" />
            <span>{isSimple ? 'Future-proof' : 'Quantum-safe'}</span>
            <strong className="mono tabular">{model.counts.safe}</strong>
          </div>
          <div className="constellation-legend-row">
            <span className="legend-dot is-unknown" aria-hidden="true" />
            <span>Not checked</span>
            <strong className="mono tabular">{model.counts.unchecked}</strong>
          </div>
        </div>

        {/* Bottom-right Action CTA */}
        <div className="constellation-actions no-print">
          {graded && (
            <button type="button" className="qf-pill-btn" onClick={() => void handleShare()}>
              {shareCopied ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.7} />}
              <span>{shareCopied ? 'Copied score' : 'Share score'}</span>
            </button>
          )}
          <button type="button" className="qf-pill-btn strong" onClick={() => onSelectTab('fix_plan')}>
            <span>{isSimple ? 'See fix plan' : 'See fix plan'}</span>
            <ArrowRight size={13} strokeWidth={2} />
          </button>
        </div>
      </section>

      {/* Honest short status banner if apex could not be measured or partial */}
      {unmeasured && summary.apexProblem && (
        <div className="inline-notice">
          <strong>{summary.apexProblem.short}:</strong> {summary.apexProblem.long}
        </div>
      )}
      {partial && (
        <div className="inline-notice">
          {isSimple
            ? 'Partial scan — some pages took too long to answer. Re-scan to check again.'
            : 'Partial result: scan time budget reached before every probe finished.'}
        </div>
      )}

      {/* 2. AT A GLANCE (Shared AreaSummaryCard) */}
      <div className="section-block">
        <div className="section-head">
          <h2 className="section-title">At a glance</h2>
          {graded && (
            <span className={`score-headline-pill tone-${scoreTone} tabular`}>
              <strong>{score.score} / 100</strong>
              <span>· Grade {score.grade}</span>
              {hasIllusion && (
                <span className="score-illusion-note">
                  ({isSimple ? 'Homepage alone' : 'Edge-only'}: {score.edgeScore})
                </span>
              )}
            </span>
          )}
        </div>

        <AreaSummaryCard
          leftTitle={isSimple ? 'Items to upgrade' : 'Quantum-exposed'}
          leftSubtitle={
            isSimple
              ? 'Things still using older encryption locks.'
              : 'Things that will need new crypto.'
          }
          metricNum={model.counts.outdated}
          metricTotal={model.counts.total}
          iconKind="lock"
          unitTones={lockUnits}
          rightTitle={isSimple ? 'Needs upgrade by area' : 'Exposed by area'}
          rightSubtitle={
            isSimple
              ? 'Share of each area still using older locks.'
              : 'Share of each area still on old crypto.'
          }
          bars={areaBars}
          onBarClick={(key) => onSelectTab(key as ScanTab)}
        />
      </div>

      {/* 3. FIX FIRST 3-COLUMN TOP WINS STRIP */}
      {topFixes.length > 0 && (
        <div className="section-block">
          <div className="section-head">
            <h2 className="section-title">Fix first</h2>
            <button
              type="button"
              className="qf-link-btn"
              onClick={() => onSelectTab('fix_plan')}
            >
              <span>
                All {totalFixCount} {totalFixCount === 1 ? 'fix' : 'fixes'}
              </span>
              <ArrowRight size={13} strokeWidth={2} />
            </button>
          </div>

          <div className="fix-first-grid">
            {topFixes.slice(0, 3).map((fix) => {
              const copied = copiedFixId === fix.id;
              return (
                <article key={fix.id} className="fix-first-cell">
                  <div className="fix-first-top">
                    <span className="fix-first-area">
                      {isSimple ? fix.area : fix.areaBadge}
                    </span>
                    {fix.points > 0 && (
                      <span className="fix-first-pts mono tabular">+{fix.points}</span>
                    )}
                  </div>

                  <div className={`fix-first-target${isSimple ? '' : ' mono'}`}>
                    {isSimple ? fix.simpleTitle : fix.target}
                  </div>

                  <div className="fix-first-transition mono">
                    <span className={`is-trans-${fix.tone}`}>
                      {isSimple ? fix.simpleNow : fix.now}
                    </span>
                    <span className="fix-first-arrow" aria-hidden="true">
                      →
                    </span>
                    <span className="is-good-ink">
                      {isSimple ? fix.simpleChangeTo : fix.changeTo}
                    </span>
                  </div>

                  <button
                    type="button"
                    className="qf-pill-btn sm no-print"
                    onClick={() => void handleCopyFix(fix)}
                  >
                    {copied ? <Check size={12} strokeWidth={2} /> : null}
                    <span>{copied ? 'Copied' : 'Copy fix'}</span>
                  </button>
                </article>
              );
            })}
          </div>
        </div>
      )}

      {/* 4. COLLAPSIBLE SCORE FORMULA BREAKDOWN (Preserves full transparency without clutter) */}
      {graded && (
        <details className="qf-details-box no-print">
          <summary className="qf-details-summary">
            <ChevronRight size={14} strokeWidth={1.8} className="qf-details-caret" aria-hidden="true" />
            <span>
              {isSimple
                ? 'How this score is calculated and how it compares'
                : 'Score weighting breakdown (40/35/15/10) & benchmark comparison'}
            </span>
          </summary>
          <div className="qf-details-body">
            <ScorePanel
              domain={domain}
              score={score}
              hasIllusion={hasIllusion}
              streaming={streaming}
              hasApex={hasApex}
              subdomainsChecked={subdomainsChecked}
              hasEmailDns={hasEmailDns}
              vendorsChecked={vendorsChecked}
              partial={partial}
              onCompareWith={onCompareWith}
              breakdownOnly
            />
          </div>
        </details>
      )}
    </div>
  );
}
