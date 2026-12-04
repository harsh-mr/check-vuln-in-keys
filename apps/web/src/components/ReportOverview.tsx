import { useState } from 'react';
import { ArrowRight, Check, ChevronRight, Copy, Laptop, LayoutGrid, Mail } from 'lucide-react';
import { useAudience } from '../lib/audience';
import { copyToClipboard } from '../lib/exporters';
import type { AreaTab, ReportSummary } from '../lib/report-summary';
import type { QuantumScoreResult } from '../lib/verdict';
import { DoorMap, SegmentStrip } from './DoorMap';
import { ScorePanel } from './ScorePanel';

interface ReportOverviewProps {
  domain: string;
  summary: ReportSummary;
  score: QuantumScoreResult;
  hasApex: boolean;
  hasIllusion: boolean;
  streaming: boolean;
  latestTelemetry: string | null;
  daysRemaining: number;
  subdomainsChecked: number;
  hasEmailDns: boolean;
  vendorsChecked: number;
  partial?: boolean;
  onOpenTab: (tab: AreaTab) => void;
  onJumpToFix?: () => void;
  onCompareWith?: (benchmarkDomain: string) => void;
}

export function ReportOverview({
  domain,
  summary,
  score,
  hasApex,
  hasIllusion,
  streaming,
  latestTelemetry,
  daysRemaining,
  subdomainsChecked,
  hasEmailDns,
  vendorsChecked,
  partial = false,
  onOpenTab,
  onJumpToFix,
  onCompareWith,
}: ReportOverviewProps) {
  const { isSimple } = useAudience();
  const [copied, setCopied] = useState(false);
  const [breakdownExpanded, setBreakdownExpanded] = useState<boolean | null>(null);
  const showBreakdown = breakdownExpanded ?? !isSimple;

  // Same rule as ScorePanel: hold the grade until the scan finishes (no bouncing
  // score) and only show it once the main website was actually measured.
  const graded = !streaming && hasApex && score.verified && summary.apexMeasured;
  const unmeasured = !streaming && hasApex && !summary.apexMeasured;
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const shownScore = graded ? score.score : 0;
  const dashOffset = circumference - (shownScore / 100) * circumference;

  const handleShare = async () => {
    const text = `${domain}: Quantum Safety Score ${score.score}/100 (grade ${score.grade}) · ${window.location.origin}/?domain=${encodeURIComponent(domain)}`;
    if (await copyToClipboard(text)) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <section
      className="report-overview"
      data-tone={graded ? score.tone : 'inconclusive'}
      aria-label={`Summary for ${domain}`}
    >
      <div className="overview-hero">
        <div
          className="overview-ring"
          aria-label={graded ? `Grade ${score.grade}, ${score.score} out of 100` : unmeasured ? 'No grade' : 'Score pending'}
        >
          <svg width="96" height="96" viewBox="0 0 96 96" aria-hidden="true">
            <circle cx="48" cy="48" r={radius} fill="none" stroke="var(--score-track)" strokeWidth="8" />
            <circle
              cx="48"
              cy="48"
              r={radius}
              fill="none"
              stroke="var(--score-fg)"
              strokeWidth="8"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              transform="rotate(-90 48 48)"
              className="score-ring-progress"
            />
          </svg>
          <div className="overview-ring-center">
            {graded ? (
              <>
                <span className="overview-grade">{score.grade}</span>
                <span className="overview-points mono">{score.score}/100</span>
              </>
            ) : unmeasured ? (
              <>
                <span className="overview-grade">?</span>
                <span className="overview-points">no grade</span>
              </>
            ) : (
              <span className="spinner" />
            )}
          </div>
        </div>

        <div className="overview-copy">
          <h3 className="overview-headline">{summary.headline}</h3>
          {streaming && latestTelemetry ? (
            <p className="overview-sub" aria-live="polite">
              {latestTelemetry}
            </p>
          ) : (
            hasApex &&
            (unmeasured ? (
              <p className="overview-sub">
                {isSimple
                  ? summary.apexProblem?.long
                  : `Apex probe inconclusive${summary.apexProblem ? ` (${summary.apexProblem.short.toLowerCase()})` : ''}. Re-scan, or verify with the openssl command in the TLS tab.`}
              </p>
            ) : (
              <p className="overview-sub">
                {isSimple
                  ? summary.anythingOutdated
                    ? 'Nothing is broken today. These are upgrades to schedule.'
                    : 'Protected against "record now, decrypt later".'
                  : `${score.verdictLine}, ${daysRemaining} days to CNSA 2.0`}
                {partial &&
                  (isSimple
                    ? ' Some checks ran out of time, so this result is partial.'
                    : ' Partial result: scan budget reached before every probe finished.')}
              </p>
            ))
          )}
          {graded && (
            <div className="overview-meta no-print">
              {onJumpToFix && score.score < 88 && (
                <button
                  type="button"
                  className="score-fix-btn"
                  onClick={onJumpToFix}
                  title="Jump to step-by-step fix configs and AI agent instructions"
                >
                  <span>{isSimple ? 'How to fix' : 'Fix Playbook'}</span>
                  <ArrowRight size={11} strokeWidth={2} />
                </button>
              )}
              {hasIllusion && (
                <span className="overview-chip" title="What a homepage-only checker would report">
                  {isSimple ? 'Homepage alone would score' : 'Edge-only grade'}{' '}
                  <strong className="mono">
                    {score.edgeGrade} ({score.edgeScore})
                  </strong>
                </span>
              )}
              <button type="button" className="btn btn-xs" onClick={() => void handleShare()}>
                {copied ? <Check size={12} strokeWidth={1.8} /> : <Copy size={12} strokeWidth={1.6} />}
                <span>{copied ? 'Copied' : 'Share score'}</span>
              </button>
            </div>
          )}
        </div>
      </div>

      <DoorMap
        front={summary.front}
        rooms={summary.rooms}
        discovering={streaming && summary.rooms.length === 0}
        emptyRooms={isSimple ? 'No other addresses found' : 'No subdomains discovered (CT + common prefixes)'}
        onOpen={() => onOpenTab('tls')}
      />

      <ul className="strip-list" aria-label="Email, apps and code">
        {summary.strips.map((row) => (
          <li key={row.key}>
            <button type="button" className="strip-row" data-tone={row.tone} onClick={() => onOpenTab(row.tab)}>
              <span className="strip-icon" aria-hidden="true">
                {row.key === 'email' ? (
                  <Mail size={16} strokeWidth={1.8} />
                ) : row.key === 'apps' ? (
                  <LayoutGrid size={16} strokeWidth={1.8} />
                ) : (
                  <Laptop size={16} strokeWidth={1.8} />
                )}
              </span>
              <span className="strip-label">{row.label}</span>
              <SegmentStrip segments={row.segments} empty={row.empty} label={row.label} />
              <span className="strip-count">{row.count}</span>
              <ChevronRight size={15} strokeWidth={1.7} className="area-chevron" aria-hidden="true" />
            </button>
          </li>
        ))}
      </ul>

      <p className="door-legend" aria-hidden="true">
        {(
          isSimple
            ? ([
                ['good', 'future-proof'],
                ['warn', 'halfway'],
                ['bad', 'needs upgrade'],
                ['unknown', 'not checked'],
              ] as const)
            : ([
                ['good', 'quantum-safe'],
                ['warn', 'stopgap'],
                ['bad', 'outdated'],
                ['unknown', 'not checked'],
              ] as const)
        ).map(([tone, text]) => (
          <span key={tone} className="legend-item">
            <span className="legend-swatch" data-tone={tone} />
            {text}
          </span>
        ))}
      </p>

      {graded && (
        <details
          className="overview-breakdown"
          open={showBreakdown}
          onToggle={(e) => setBreakdownExpanded(e.currentTarget.open)}
        >
          <summary>
            <ChevronRight size={14} strokeWidth={1.8} className="overview-breakdown-caret" aria-hidden="true" />
            <span>How this score is calculated and how it compares</span>
          </summary>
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
        </details>
      )}
    </section>
  );
}
