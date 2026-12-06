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
import { OverviewNetworkCard } from './OverviewNetworkCard';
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
  onOpenNetwork?: () => void;
}

interface PositionedNode {
  node: ConstellationNode;
  x: number;
  y: number;
  hubX: number;
  hubY: number;
}

interface HubConfig {
  x: number;
  y: number;
  label: string;
  tab: ScanTab;
  startAngle: number;
  sweep: number;
}

const HUBS: Record<ConstellationNode['cluster'], HubConfig> = {
  website: { x: 248, y: 98, label: 'Website', tab: 'tls', startAngle: 145, sweep: 230 },
  email: { x: 642, y: 102, label: 'Email', tab: 'email', startAngle: -65, sweep: 220 },
  apps: { x: 262, y: 252, label: 'Apps', tab: 'saas', startAngle: 120, sweep: 220 },
  code: { x: 636, y: 246, label: 'Code & keys', tab: 'local', startAngle: -70, sweep: 220 },
  // Below the enlarged score medallion and domain label (drawn at y=268): keys sit in a row either side of the hub.
  login: { x: 440, y: 320, label: 'Logins', tab: 'login', startAngle: 180, sweep: 180 },
};

const LOGIN_ROW_MAX = 8;
/** The Logins spoke starts under the domain label (drawn at y=268) instead of crossing it. */
const LOGIN_SPOKE_START_Y = 278;
/** Mobile Logins spoke starts under the mobile domain label (drawn at y=238). */
const MOBILE_LOGIN_SPOKE_START_Y = 250;

const MOBILE_HUBS: Record<
  ConstellationNode['cluster'],
  HubConfig & { labelX: number; labelY: number; labelAnchor: 'start' | 'middle' | 'end' }
> = {
  website: {
    x: 102,
    y: 84,
    label: 'Website',
    tab: 'tls',
    startAngle: 134,
    sweep: 170,
    labelX: 16,
    labelY: 22,
    labelAnchor: 'start',
  },
  email: {
    x: 318,
    y: 84,
    label: 'Email',
    tab: 'email',
    startAngle: -124,
    sweep: 170,
    labelX: 404,
    labelY: 22,
    labelAnchor: 'end',
  },
  apps: {
    x: 102,
    y: 242,
    label: 'Apps',
    tab: 'saas',
    startAngle: 56,
    sweep: 170,
    labelX: 16,
    labelY: 312,
    labelAnchor: 'start',
  },
  code: {
    x: 318,
    y: 242,
    label: 'Code & keys',
    tab: 'local',
    startAngle: -46,
    sweep: 170,
    labelX: 404,
    labelY: 312,
    labelAnchor: 'end',
  },
  login: {
    x: 210,
    y: 332,
    label: 'Logins',
    tab: 'login',
    startAngle: 180,
    sweep: 180,
    labelX: 210,
    labelY: 368,
    labelAnchor: 'middle',
  },
};

function layoutClusterNodes(
  nodes: ConstellationNode[],
  hubs: Record<ConstellationNode['cluster'], HubConfig>,
  opts: {
    rSmall: number;
    rMed: number;
    rLarge: number;
    stagger: number;
    loginSpacing: number;
    minX: number;
    maxX: number;
    minY: number;
    maxY: number;
  },
): PositionedNode[] {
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
  (Object.keys(hubs) as ConstellationNode['cluster'][]).forEach((cluster) => {
    const list = byCluster[cluster];
    const hub = hubs[cluster];
    const count = list.length;
    if (count === 0) return;

    if (cluster === 'login') {
      // Alternate left/right of the hub in a clean horizontal row below the domain label.
      list.slice(0, LOGIN_ROW_MAX).forEach((node, idx) => {
        const step = Math.floor(idx / 2) + 1;
        const x = hub.x + (idx % 2 === 0 ? -1 : 1) * step * opts.loginSpacing;
        out.push({ node, x, y: hub.y, hubX: hub.x, hubY: hub.y });
      });
      return;
    }

    const baseRadius = count <= 4 ? opts.rSmall : count <= 7 ? opts.rMed : opts.rLarge;
    list.forEach((node, idx) => {
      const frac = count === 1 ? 0.5 : idx / (count - 1);
      const deg = hub.startAngle + frac * hub.sweep;
      const rad = (deg * Math.PI) / 180;
      const r = idx % 2 === 0 ? baseRadius : baseRadius - opts.stagger;
      const x = Math.max(opts.minX, Math.min(opts.maxX, hub.x + Math.cos(rad) * r));
      const y = Math.max(opts.minY, Math.min(opts.maxY, hub.y + Math.sin(rad) * r));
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
  onOpenNetwork,
}: ReportOverviewProps) {
  const { isSimple } = useAudience();
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [copiedFixId, setCopiedFixId] = useState<string | null>(null);
  const [shareCopied, setShareCopied] = useState(false);

  const graded = !streaming && hasApex && score.verified && summary.apexMeasured;
  const unmeasured = !streaming && hasApex && !summary.apexMeasured;

  const positioned = useMemo(
    () =>
      layoutClusterNodes(model.nodes, HUBS, {
        rSmall: 54,
        rMed: 62,
        rLarge: 68,
        stagger: 8,
        loginSpacing: 34,
        minX: 46,
        maxX: 834,
        minY: 36,
        maxY: 314,
      }),
    [model.nodes],
  );

  const mobilePositioned = useMemo(
    () =>
      layoutClusterNodes(model.nodes, MOBILE_HUBS, {
        rSmall: 40,
        rMed: 46,
        rLarge: 50,
        stagger: 9,
        loginSpacing: 28,
        minX: 30,
        maxX: 390,
        minY: 38,
        maxY: 290,
      }),
    [model.nodes],
  );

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
  const ringRadius = 54;
  const ringCirc = 2 * Math.PI * ringRadius;
  const ringOffset = ringCirc - ((graded ? score.score : 0) / 100) * ringCirc;

  const mobRingRadius = 46;
  const mobRingCirc = 2 * Math.PI * mobRingRadius;
  const mobRingOffset = mobRingCirc - ((graded ? score.score : 0) / 100) * mobRingCirc;

  const scoreStatusWord = !graded
    ? streaming
      ? 'Checking…'
      : 'Unverified'
    : scoreTone === 'good'
      ? isSimple
        ? 'Quantum-safe'
        : 'Strong'
      : scoreTone === 'warn'
        ? isSimple
          ? 'Partial protection'
          : 'Mixed / Interim'
        : isSimple
          ? 'Needs upgrade'
          : 'Exposed';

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
      {/* 1. UNIFIED HERO: PROMINENT SCORE SPOTLIGHT + EXPOSURE MAP */}
      <section
        className={`overview-hero-card tone-${scoreTone}`}
        aria-label={`Score and exposure map for ${domain}`}
      >
        {/* TOP: HIGH-IMPACT SCORE SPOTLIGHT (BOTH DESKTOP & MOBILE) */}
        <div className={`score-spotlight tone-${scoreTone}`}>
          <div className="score-spotlight-metric">
            <div className="score-spotlight-kicker">
              {isSimple ? 'Quantum Safety Score' : 'QUANTUM SAFETY SCORE'}
            </div>
            <div className="score-spotlight-numrow tabular">
              {graded ? (
                <>
                  <span className={`score-spotlight-big tone-${scoreTone}`}>{score.score}</span>
                  <span className="score-spotlight-max">/ 100</span>
                  <span className={`score-spotlight-grade tone-${scoreTone}`}>
                    Grade {score.grade}
                  </span>
                </>
              ) : unmeasured ? (
                <>
                  <span className="score-spotlight-big tone-unknown">?</span>
                  <span className="score-spotlight-grade tone-unknown">Unverified</span>
                </>
              ) : (
                <>
                  <span className="spinner" />
                  <span className="score-spotlight-scanning">Scoring…</span>
                </>
              )}
            </div>
          </div>

          <div className="score-spotlight-mid">
            <div className="score-spotlight-verdict">
              <span className={`score-spotlight-status tone-${scoreTone}`}>{scoreStatusWord}</span>
              <span className="score-spotlight-headline">
                {streaming && latestTelemetry ? latestTelemetry : summary.headline}
              </span>
            </div>
            <div className="score-spotlight-track" aria-hidden="true">
              <div
                className={`score-spotlight-fill is-${scoreTone}`}
                style={{ width: graded ? `${Math.max(4, score.score)}%` : '0%' }}
              />
            </div>
            {graded && hasIllusion && (
              <div className="score-spotlight-illusion">
                {isSimple ? 'Homepage alone scores' : 'Edge-only score'}{' '}
                <strong className="mono">{score.edgeScore}/100</strong> — hidden pages lower the
                real score.
              </div>
            )}
          </div>

          <div className="score-spotlight-actions no-print">
            <button
              type="button"
              className="qf-btn-white"
              onClick={() => onSelectTab('fix_plan')}
            >
              <span>See fix plan</span>
              <ArrowRight size={13} strokeWidth={2.2} />
            </button>
            {graded && (
              <button type="button" className="qf-pill-btn" onClick={() => void handleShare()}>
                {shareCopied ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.7} />}
                <span>{shareCopied ? 'Copied' : 'Share score'}</span>
              </button>
            )}
          </div>
        </div>

        {/* BOTTOM (DESKTOP): INTERACTIVE RADIAL EXPOSURE CONSTELLATION */}
        <div className="constellation-stage desktop-constellation">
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

          <svg
            className="constellation-svg"
            viewBox="0 0 880 364"
            role="img"
            aria-label={
              graded
                ? `${domain} score ${score.score} out of 100, Grade ${score.grade}. ${model.counts.outdated} exposed, ${model.counts.safe} quantum-safe.`
                : `Scanning ${domain}`
            }
          >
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

            {/* ENLARGED CENTER SCORE MEDALLION */}
            <g className="constellation-center">
              <circle cx={440} cy={182} r={65} className="constellation-center-bg" />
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
                strokeWidth="6.5"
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
                    y={185}
                    textAnchor="middle"
                    className={`constellation-score-num tone-${scoreTone}`}
                  >
                    {score.score}
                  </text>
                  <text x={440} y={206} textAnchor="middle" className="constellation-score-sub">
                    GRADE {score.grade}
                  </text>
                </>
              ) : unmeasured ? (
                <>
                  <text x={440} y={185} textAnchor="middle" className="constellation-score-num tone-unknown">
                    ?
                  </text>
                  <text x={440} y={206} textAnchor="middle" className="constellation-score-sub">
                    UNVERIFIED
                  </text>
                </>
              ) : (
                <text x={440} y={186} textAnchor="middle" className="constellation-score-sub">
                  SCANNING
                </text>
              )}
              <text x={440} y={268} textAnchor="middle" className="constellation-domain-lbl mono">
                {domain}
              </text>
            </g>
          </svg>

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
        </div>

        {/* BOTTOM (MOBILE): FULL RADIAL EXPOSURE CONSTELLATION TUNED FOR NARROW SCREENS */}
        <div className="mobile-constellation-stage">
          {activeNode && !streaming && (
            <button
              type="button"
              className={`mob-constellation-callout tone-${activeNode.tone}`}
              onClick={() => onSelectTab(activeNode.tab)}
            >
              <span className={`legend-dot is-${activeNode.tone}`} aria-hidden="true" />
              <span className="mob-callout-host mono">
                {isSimple ? activeNode.simpleLabel : activeNode.label}
              </span>
              <span className="mob-callout-sep" aria-hidden="true">·</span>
              <span className={`mob-callout-meta mono tone-${activeNode.tone}`}>
                {isSimple ? activeNode.simpleMeta : activeNode.techMeta}
              </span>
              <ChevronRight size={14} strokeWidth={2} className="mob-callout-chev" aria-hidden="true" />
            </button>
          )}

          <svg
            className="mobile-constellation-svg"
            viewBox="0 0 420 384"
            role="img"
            aria-label={
              graded
                ? `${domain} score ${score.score} out of 100, Grade ${score.grade}. ${model.counts.outdated} exposed, ${model.counts.safe} quantum-safe.`
                : `Scanning ${domain}`
            }
          >
            {(Object.keys(MOBILE_HUBS) as ConstellationNode['cluster'][]).map((clusterKey) => {
              const hub = MOBILE_HUBS[clusterKey];
              const populated = activeClusters.has(clusterKey);
              return (
                <line
                  key={`mob-spoke-${clusterKey}`}
                  x1={210}
                  y1={clusterKey === 'login' ? MOBILE_LOGIN_SPOKE_START_Y : 166}
                  x2={hub.x}
                  y2={hub.y}
                  className={`constellation-spoke${populated ? '' : ' is-empty'}`}
                />
              );
            })}

            {mobilePositioned.map((p) => (
              <line
                key={`mob-edge-${p.node.id}`}
                x1={p.hubX}
                y1={p.hubY}
                x2={p.x}
                y2={p.y}
                className="constellation-branch"
              />
            ))}

            {(Object.keys(MOBILE_HUBS) as ConstellationNode['cluster'][]).map((clusterKey) => {
              const hub = MOBILE_HUBS[clusterKey];
              const populated = activeClusters.has(clusterKey);
              return (
                <g
                  key={`mob-hub-${clusterKey}`}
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
                  <text
                    x={hub.labelX}
                    y={hub.labelY}
                    textAnchor={hub.labelAnchor}
                    className={`mob-cluster-lbl${populated ? '' : ' is-empty'}`}
                  >
                    {populated ? hub.label : `+ ${hub.label}`}
                  </text>
                </g>
              );
            })}

            {mobilePositioned.map((p) => {
              const isSelected = activeNode?.id === p.node.id;
              const isUnchecked = p.node.tone === 'unknown';
              const fill = TONE_COLOR_HEX[p.node.tone];
              return (
                <g
                  key={`mob-${p.node.id}`}
                  className={`constellation-node${isSelected ? ' is-selected' : ''}`}
                  style={{ cursor: 'pointer' }}
                  onClick={() => {
                    if (isSelected) {
                      onSelectTab(p.node.tab);
                    } else {
                      setHoveredId(p.node.id);
                    }
                  }}
                  tabIndex={0}
                  role="button"
                  aria-label={`${isSimple ? p.node.simpleLabel : p.node.label}: ${isSimple ? p.node.simpleMeta : p.node.techMeta}`}
                >
                  {/* Invisible larger touch target for effortless finger taps */}
                  <circle cx={p.x} cy={p.y} r={18} fill="transparent" />
                  {!isUnchecked && (
                    <circle
                      cx={p.x}
                      cy={p.y}
                      r={isSelected ? 15.5 : 11.5}
                      fill={fill}
                      opacity={p.node.tone === 'bad' ? 0.24 : 0.16}
                    />
                  )}
                  <circle
                    cx={p.x}
                    cy={p.y}
                    r={isSelected ? 6.5 : 5}
                    fill={isUnchecked ? 'var(--bg-surface)' : fill}
                    stroke={isSelected ? 'var(--ink-primary)' : isUnchecked ? 'var(--ink-muted)' : 'none'}
                    strokeWidth={isSelected ? 1.5 : isUnchecked ? 1.5 : 0}
                  />
                </g>
              );
            })}

            {/* BIG CRISP MOBILE CENTER SCORE MEDALLION */}
            <g className="constellation-center">
              <circle cx={210} cy={166} r={56} className="constellation-center-bg" />
              <circle cx={210} cy={166} r={mobRingRadius} className="constellation-ring-track" />
              <circle
                cx={210}
                cy={166}
                r={mobRingRadius}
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
                strokeWidth="6"
                strokeLinecap="round"
                strokeDasharray={mobRingCirc}
                strokeDashoffset={mobRingOffset}
                transform="rotate(-90 210 166)"
                className="score-ring-progress"
              />
              {graded ? (
                <>
                  <text
                    x={210}
                    y={169}
                    textAnchor="middle"
                    className={`mob-constellation-score-num tone-${scoreTone}`}
                  >
                    {score.score}
                  </text>
                  <text x={210} y={189} textAnchor="middle" className="constellation-score-sub">
                    GRADE {score.grade}
                  </text>
                </>
              ) : unmeasured ? (
                <>
                  <text
                    x={210}
                    y={169}
                    textAnchor="middle"
                    className="mob-constellation-score-num tone-unknown"
                  >
                    ?
                  </text>
                  <text x={210} y={189} textAnchor="middle" className="constellation-score-sub">
                    UNVERIFIED
                  </text>
                </>
              ) : (
                <text x={210} y={170} textAnchor="middle" className="constellation-score-sub">
                  SCANNING
                </text>
              )}
              <text x={210} y={238} textAnchor="middle" className="mob-constellation-domain mono">
                {domain}
              </text>
            </g>
          </svg>

          <div className="mobile-exposure-pills" aria-label="Exposure totals">
            <span className="mob-exp-pill is-bad tabular">
              <span className="legend-dot is-bad" aria-hidden="true" />
              <strong>{model.counts.outdated}</strong> {isSimple ? 'need upgrade' : 'outdated'}
            </span>
            {model.counts.stopgap > 0 && (
              <span className="mob-exp-pill is-warn tabular">
                <span className="legend-dot is-warn" aria-hidden="true" />
                <strong>{model.counts.stopgap}</strong> {isSimple ? 'halfway' : 'stopgap'}
              </span>
            )}
            <span className="mob-exp-pill is-good tabular">
              <span className="legend-dot is-good" aria-hidden="true" />
              <strong>{model.counts.safe}</strong> {isSimple ? 'safe' : 'quantum-safe'}
            </span>
            {model.counts.unchecked > 0 && (
              <span className="mob-exp-pill is-unknown tabular">
                <span className="legend-dot is-unknown" aria-hidden="true" />
                <strong>{model.counts.unchecked}</strong> unchecked
              </span>
            )}
          </div>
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

      {/* 5. LAZY CLIENT-SIDE "YOUR NETWORK" CARD (Runs on scroll into view) */}
      <OverviewNetworkCard onOpenNetwork={onOpenNetwork} />
    </div>
  );
}
