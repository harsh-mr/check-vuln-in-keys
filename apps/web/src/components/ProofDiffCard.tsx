import { useState } from 'react';
import {
  ArrowRight,
  Check,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Link2,
  RefreshCw,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  buildProofDiffMarkdown,
  type BaselineSnapshot,
  type ScanProofDiff,
} from '@quantafeed/core/browser';
import { buildShareableBaselineUrl } from '../lib/baseline-store';
import { copyToClipboard } from '../lib/exporters';

interface ProofDiffCardProps {
  baseline: BaselineSnapshot;
  diff: ScanProofDiff;
  fromUrlToken: boolean;
  streaming: boolean;
  onRescan: () => void;
  onUpdateBaseline: () => void;
  onClearBaseline: () => void;
}

export function ProofDiffCard({
  baseline,
  diff,
  fromUrlToken,
  streaming,
  onRescan,
  onUpdateBaseline,
  onClearBaseline,
}: ProofDiffCardProps) {
  const [copiedMd, setCopiedMd] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  const deltaSign = diff.scoreDelta > 0 ? `+${diff.scoreDelta}` : `${diff.scoreDelta}`;
  const outcomeTone =
    diff.outcome === 'improved'
      ? 'pass'
      : diff.outcome === 'regressed'
        ? 'fail'
        : 'neutral';

  const handleCopyMarkdown = async () => {
    const md = buildProofDiffMarkdown(diff, window.location.origin);
    if (await copyToClipboard(md)) {
      setCopiedMd(true);
      window.setTimeout(() => setCopiedMd(false), 1800);
    }
  };

  const handleCopyLink = async () => {
    const url = buildShareableBaselineUrl(baseline, window.location.origin);
    if (await copyToClipboard(url)) {
      setCopiedLink(true);
      window.setTimeout(() => setCopiedLink(false), 1800);
    }
  };

  return (
    <section
      className={`qf-proof-card tone-${outcomeTone} no-print`}
      aria-label="Before and after upgrade verification proof"
    >
      <div className="qf-proof-head">
        <div className="qf-proof-title-col">
          <div className="qf-proof-eyebrow mono">
            BEFORE → AFTER VERIFICATION PROOF
            {fromUrlToken ? ' · SHARED BASELINE' : ''}
          </div>
          <div className="qf-proof-score-row">
            <span className="qf-proof-score mono tabular">
              {diff.beforeScore} <span className="qf-proof-grade">({diff.beforeGrade})</span>
            </span>
            <ArrowRight size={15} strokeWidth={2} className="qf-proof-arrow" aria-hidden="true" />
            <span className="qf-proof-score strong mono tabular">
              {diff.afterScore} <span className="qf-proof-grade">({diff.afterGrade})</span>
            </span>
            <span className={`qf-proof-pill tone-${outcomeTone} mono tabular`}>
              {diff.outcome === 'improved'
                ? `${deltaSign} pts · Upgraded`
                : diff.outcome === 'regressed'
                  ? `${deltaSign} pts · Regressed`
                  : '0 pts · Baseline saved'}
            </span>
          </div>
          <p className="qf-proof-summary">{diff.summary}</p>
        </div>

        <div className="qf-proof-actions">
          <button
            type="button"
            className="qf-pill-btn"
            onClick={onRescan}
            disabled={streaming}
            title="Re-scan live and refresh Before → After diff"
          >
            <RefreshCw size={12} strokeWidth={1.8} />
            <span>{streaming ? 'Scanning…' : 'Re-scan'}</span>
          </button>
          <button
            type="button"
            className="qf-pill-btn"
            onClick={() => void handleCopyMarkdown()}
            title="Copy Markdown Before → After receipt for PRs, Jira, or compliance"
          >
            {copiedMd ? <Check size={12} strokeWidth={2} /> : <Copy size={12} strokeWidth={1.8} />}
            <span>{copiedMd ? 'Copied PR proof' : 'Copy PR proof'}</span>
          </button>
          <button
            type="button"
            className="qf-pill-btn"
            onClick={() => void handleCopyLink()}
            title="Copy stateless shareable baseline URL (no account or database needed)"
          >
            {copiedLink ? <Check size={12} strokeWidth={2} /> : <Link2 size={12} strokeWidth={1.8} />}
            <span>{copiedLink ? 'Link copied' : 'Share baseline'}</span>
          </button>
          <button
            type="button"
            className="qf-pill-btn"
            onClick={onUpdateBaseline}
            disabled={streaming}
            title="Replace baseline with the current scan"
          >
            <span>Set current as baseline</span>
          </button>
          <button
            type="button"
            className="qf-icon-btn"
            onClick={onClearBaseline}
            title="Remove saved baseline for this domain"
            aria-label="Remove saved baseline"
          >
            <Trash2 size={13} strokeWidth={1.7} />
          </button>
        </div>
      </div>

      {(diff.improved.length > 0 || diff.regressed.length > 0) && (
        <div className="qf-proof-changes">
          {diff.improved.map((item, idx) => (
            <div key={`imp-${idx}`} className="qf-proof-change-row improved">
              <CheckCircle2 size={13} strokeWidth={2} className="qf-proof-ic-pass" aria-hidden="true" />
              <span className="qf-proof-area mono">{item.area}</span>
              <span className="qf-proof-target mono">{item.target}</span>
              <span className="qf-proof-delta mono">
                {item.before} → <strong>{item.after}</strong>
              </span>
            </div>
          ))}
          {diff.regressed.map((item, idx) => (
            <div key={`reg-${idx}`} className="qf-proof-change-row regressed">
              <XCircle size={13} strokeWidth={2} className="qf-proof-ic-fail" aria-hidden="true" />
              <span className="qf-proof-area mono">{item.area}</span>
              <span className="qf-proof-target mono">{item.target}</span>
              <span className="qf-proof-delta mono">
                {item.before} → <strong>{item.after}</strong>
              </span>
            </div>
          ))}
        </div>
      )}

      {diff.safetyChecks.length > 0 && (
        <div className="qf-proof-safety">
          <div className="qf-proof-safety-label mono">POST-UPGRADE BREAKAGE CHECKS</div>
          <div className="qf-proof-safety-grid">
            {diff.safetyChecks.map((check) => (
              <div key={check.id} className={`qf-proof-safety-item status-${check.status}`}>
                <span className="qf-proof-safety-head">
                  {check.status === 'pass' ? (
                    <CheckCircle2 size={12} strokeWidth={2} className="qf-proof-ic-pass" />
                  ) : check.status === 'warn' ? (
                    <AlertTriangle size={12} strokeWidth={2} className="qf-proof-ic-warn" />
                  ) : (
                    <XCircle size={12} strokeWidth={2} className="qf-proof-ic-fail" />
                  )}
                  <strong>{check.label}</strong>
                </span>
                <span className="qf-proof-safety-detail">{check.detail}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="qf-proof-foot mono">
        Baseline captured {baseline.scannedAt.slice(0, 19).replace('T', ' ')} UTC · Stored locally in
        your browser (public scan metadata only, zero tracking).
      </div>
    </section>
  );
}
