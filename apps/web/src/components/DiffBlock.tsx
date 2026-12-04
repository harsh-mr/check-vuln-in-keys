import { useState } from 'react';
import { ChevronDown, ChevronRight, ExternalLink, Terminal } from 'lucide-react';
import type { RemediationDiff } from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { buildSingleFindingAgentPrompt } from '../lib/exporters';
import { ClockBadge, CopyButton, VerdictBadge } from './VerdictBadge';

export function DiffBlock({
  item,
  domain = 'your-site.com',
}: {
  item: RemediationDiff;
  domain?: string;
}) {
  const patchToCopy = item.after ?? item.command ?? item.summary;
  const copyLabel = item.after ? 'Copy Patch' : item.command ? 'Copy Command' : 'Copy Fix';
  const agentPrompt = buildSingleFindingAgentPrompt(domain, item);

  const beforeLines = item.before ? item.before.split('\n') : [];
  const afterLines = item.after ? item.after.split('\n') : [];
  const commandLines = item.command ? item.command.split('\n') : [];
  const hasCode = beforeLines.length > 0 || afterLines.length > 0 || commandLines.length > 0;

  // Simple mode: plain title + summary + priority first; the config change is one click away.
  const { isSimple } = useAudience();
  const [expanded, setExpanded] = useState<boolean | null>(null);
  const showCode = hasCode && (expanded ?? !isSimple);

  return (
    <article className={`remediation-card${isSimple ? ' simple' : ''}`}>
      <div className="remediation-head">
        <div className="remediation-head-main">
          <div className="remediation-title-row">
            <VerdictBadge verdict={item.verdict} />
            <h3 className="remediation-title">{item.title}</h3>
          </div>
          <p className="remediation-summary">{item.summary}</p>
          <div className="remediation-meta">
            <ClockBadge clock={item.clock} />
            <span className="remediation-meta-sep" aria-hidden="true">·</span>
            <span className="remediation-meta-text mono">{item.stack}</span>
            {!isSimple && (
              <>
                <span className="remediation-meta-sep" aria-hidden="true">·</span>
                <span className="remediation-meta-text mono">{item.nsaClause}</span>
              </>
            )}
            {hasCode && isSimple && (
              <button
                type="button"
                className="remediation-toggle no-print"
                aria-expanded={showCode}
                onClick={() => setExpanded(!showCode)}
              >
                {showCode ? <ChevronDown size={13} strokeWidth={1.8} /> : <ChevronRight size={13} strokeWidth={1.8} />}
                <span>{showCode ? 'Hide the fix' : 'Show the fix'}</span>
              </button>
            )}
            {item.docsUrl && !isSimple && (
              <>
                <span className="remediation-meta-sep" aria-hidden="true">·</span>
                <a
                  href={item.docsUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="remediation-ref-link mono"
                >
                  <span>Docs</span>
                  <ExternalLink size={11} strokeWidth={1.7} />
                </a>
              </>
            )}
          </div>
        </div>
        {!hasCode && (
          <div className="no-print" style={{ display: 'flex', flexWrap: 'wrap', gap: 6, flexShrink: 0 }}>
            <CopyButton text={agentPrompt} label="Copy for Agent" className="btn btn-xs" />
            <CopyButton text={patchToCopy} label={copyLabel} className="btn btn-sm" />
          </div>
        )}
      </div>

      {showCode && (
        <div className="diff-frame" role="region" aria-label={`Remediation diff for ${item.title}`}>
          <div className="diff-frame-bar no-print">
            <span className="diff-frame-label mono">
              <Terminal size={12} strokeWidth={1.7} />
              <span>{item.stack}</span>
            </span>
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <CopyButton text={agentPrompt} label="Copy for Agent" className="btn btn-xs diff-copy-btn" />
              <CopyButton text={patchToCopy} label={copyLabel} className="btn btn-xs diff-copy-btn" />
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
            {commandLines.map((line, i) => (
              <div key={`c-${i}`} className="diff-line cmd">
                <span className="diff-sigil" aria-hidden="true">$</span>
                <span>{line}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </article>
  );
}
