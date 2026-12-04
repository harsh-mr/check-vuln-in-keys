import { Code2, Globe, LayoutGrid, Lock, Mail, Shield } from 'lucide-react';

export type SummaryTone = 'bad' | 'warn' | 'good' | 'unknown';
export type UnitIconKind = 'lock' | 'globe' | 'mail' | 'apps' | 'code' | 'shield';

export interface SummaryBarRow {
  key: string;
  label: string;
  pct: number;
  tone: SummaryTone;
  mono?: boolean;
}

interface AreaSummaryCardProps {
  leftTitle: string;
  leftSubtitle: string;
  metricNum: number;
  metricTotal: number;
  iconKind: UnitIconKind;
  /** Ordered tones for each unit icon; e.g. 4 'bad' followed by 2 'unknown' */
  unitTones: SummaryTone[];
  /** When true (e.g. Leaderboard "Fully quantum-safe"), 'good' icons light up emerald instead of 'bad' lighting coral */
  highlightGood?: boolean;
  rightTitle: string;
  rightSubtitle: string;
  bars: SummaryBarRow[];
  onBarClick?: (key: string) => void;
}

function UnitIcon({ kind, tone, highlightGood }: { kind: UnitIconKind; tone: SummaryTone; highlightGood?: boolean }) {
  const activeTone = highlightGood
    ? tone === 'good'
      ? 'good'
      : 'dim'
    : tone === 'bad'
      ? 'bad'
      : tone === 'warn'
        ? 'warn'
        : 'dim';

  if (kind === 'lock') {
    const filled = activeTone === 'bad' || activeTone === 'warn';
    return (
      <span className={`unit-icon is-${activeTone}`} aria-hidden="true">
        <svg width="16" height="19" viewBox="0 0 16 19" fill="none">
          <path
            d="M4.2 7.6V5.5C4.2 3.4 5.9 1.7 8 1.7C10.1 1.7 11.8 3.4 11.8 5.5V7.6"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
          <rect
            x="2.2"
            y="7.6"
            width="11.6"
            height="9.4"
            rx="2.3"
            fill={filled ? 'currentColor' : 'none'}
            stroke="currentColor"
            strokeWidth="1.5"
          />
        </svg>
      </span>
    );
  }

  if (kind === 'shield') {
    const filled = activeTone === 'good';
    return (
      <span className={`unit-icon is-${activeTone}`} aria-hidden="true">
        <Shield
          size={16}
          strokeWidth={1.7}
          fill={filled ? 'currentColor' : 'none'}
        />
      </span>
    );
  }

  const Icon =
    kind === 'globe'
      ? Globe
      : kind === 'mail'
        ? Mail
        : kind === 'apps'
          ? LayoutGrid
          : kind === 'code'
            ? Code2
            : Lock;

  return (
    <span className={`unit-icon is-${activeTone}`} aria-hidden="true">
      <Icon size={17} strokeWidth={1.7} />
    </span>
  );
}

export function AreaSummaryCard({
  leftTitle,
  leftSubtitle,
  metricNum,
  metricTotal,
  iconKind,
  unitTones,
  highlightGood = false,
  rightTitle,
  rightSubtitle,
  bars,
  onBarClick,
}: AreaSummaryCardProps) {
  const maxUnits = 24;
  const shownUnits = unitTones.slice(0, maxUnits);
  const extraUnits = Math.max(0, unitTones.length - maxUnits);

  return (
    <section className="area-summary-card">
      <div className="area-summary-left">
        <div className="area-summary-head">
          <h2 className="area-summary-title">{leftTitle}</h2>
          <p className="area-summary-sub">{leftSubtitle}</p>
        </div>

        <div className="area-big-ratio tabular">
          <span className="area-big-num">{metricNum}</span>
          <span className="area-big-of">in {metricTotal}</span>
        </div>

        {shownUnits.length > 0 && (
          <div className="unit-icon-grid" aria-hidden="true">
            {shownUnits.map((t, i) => (
              <UnitIcon key={i} kind={iconKind} tone={t} highlightGood={highlightGood} />
            ))}
            {extraUnits > 0 && <span className="unit-icon-more mono">+{extraUnits}</span>}
          </div>
        )}
      </div>

      <div className="area-summary-right">
        <div className="area-summary-head">
          <h2 className="area-summary-title">{rightTitle}</h2>
          <p className="area-summary-sub">{rightSubtitle}</p>
        </div>

        {bars.length > 0 ? (
          <div className="area-bars-list">
            {bars.map((bar) => {
              const width = bar.pct > 0 ? Math.max(4, Math.min(100, bar.pct)) : 0;
              const content = (
                <>
                  <span className={`area-bar-label${bar.mono ? ' mono' : ''}`}>{bar.label}</span>
                  <div className="area-bar-track" aria-hidden="true">
                    {width > 0 && (
                      <div
                        className={`area-bar-fill is-${bar.tone}`}
                        style={{ width: `${width}%` }}
                      />
                    )}
                  </div>
                  <span className="area-bar-pct mono tabular">{bar.pct}%</span>
                </>
              );

              if (onBarClick) {
                return (
                  <button
                    key={bar.key}
                    type="button"
                    className="area-bar-row clickable"
                    onClick={() => onBarClick(bar.key)}
                  >
                    {content}
                  </button>
                );
              }

              return (
                <div key={bar.key} className="area-bar-row">
                  {content}
                </div>
              );
            })}
          </div>
        ) : (
          <div className="area-bars-empty">Waiting for checks…</div>
        )}
      </div>
    </section>
  );
}
