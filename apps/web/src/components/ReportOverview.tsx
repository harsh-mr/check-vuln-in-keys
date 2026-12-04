import { useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronRight,
  CircleDashed,
  Copy,
  HelpCircle,
} from 'lucide-react';
import { useAudience } from '../lib/audience';
import { copyToClipboard } from '../lib/exporters';
import type { AreaRow, AreaTab, AreaTone, ReportSummary } from '../lib/report-summary';
import type { QuantumScoreResult } from '../lib/verdict';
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
  onCompareWith?: (benchmarkDomain: string) => void;
}

const TONE_ICON: Record<AreaTone, typeof CheckCircle2> = {
  good: CheckCircle2,
  warn: AlertCircle,
  bad: AlertTriangle,
  unknown: HelpCircle,
  pending: CircleDashed,
};

function AreaRowButton({ area, onOpen }: { area: AreaRow; onOpen: () => void }) {
  const Icon = TONE_ICON[area.tone];
  return (
    <button type="button" className="area-row" data-tone={area.tone} onClick={onOpen}>
      <span className="area-icon" aria-hidden="true">
        {area.tone === 'pending' ? <span className="spinner" /> : <Icon size={16} strokeWidth={1.9} />}
      </span>
      <span className="area-text">
        <span className="area-label">{area.label}</span>
        <span className="area-detail">{area.detail}</span>
      </span>
      <span className="area-status">{area.status}</span>
      <ChevronRight size={15} strokeWidth={1.7} className="area-chevron" aria-hidden="true" />
    </button>
  );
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
  onCompareWith,
}: ReportOverviewProps) {
  const { isSimple } = useAudience();
  const [copied, setCopied] = useState(false);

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
          <div className="overview-kicker">
            {unmeasured ? 'Quantum safety score unavailable' : 'Quantum safety score'}
          </div>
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
                    ? "Nothing is broken today. Older encryption means traffic recorded now could be decrypted later, so it's worth scheduling the upgrades below."
                    : 'Traffic to these addresses is protected against "record now, decrypt later" attacks.'
                  : `${score.verdictLine} · ${daysRemaining} days to CNSA 2.0 (Jan 1, 2027)`}
                {partial &&
                  (isSimple
                    ? ' Some checks ran out of time, so this result is partial.'
                    : ' Partial result: scan budget reached before every probe finished.')}
              </p>
            ))
          )}
          {graded && (
            <div className="overview-meta no-print">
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

      <div className="area-list" role="list" aria-label="Results by area">
        {summary.areas.map((area) => (
          <div role="listitem" key={area.key}>
            <AreaRowButton area={area} onOpen={() => onOpenTab(area.tab)} />
          </div>
        ))}
      </div>

      {graded && (
        <details className="overview-breakdown" open={!isSimple}>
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
