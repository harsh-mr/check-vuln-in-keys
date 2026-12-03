import { ExternalLink } from 'lucide-react';
import type { RemediationDiff } from '@quantafeed/core/browser';
import { ClockBadge, CopyButton, VerdictBadge } from './VerdictBadge';

export function DiffBlock({ item }: { item: RemediationDiff }) {
  const patchToCopy = item.after ?? item.command ?? item.summary;
  const copyLabel = item.after ? 'Copy Patch' : item.command ? 'Copy Command' : 'Copy Fix';

  const beforeLines = item.before ? item.before.split('\n') : [];
  const afterLines = item.after ? item.after.split('\n') : [];
  const commandLines = item.command ? item.command.split('\n') : [];

  return (
    <article className="remediation-card">
      <div className="remediation-head">
        <div>
          <div className="remediation-title-row">
            <VerdictBadge verdict={item.verdict} />
            <span className="meta-pill">{item.stack}</span>
            <h3 className="remediation-title">{item.title}</h3>
          </div>
          <p className="remediation-summary">{item.summary}</p>
          <div className="remediation-meta">
            <ClockBadge clock={item.clock} />
            <span className="meta-pill">{item.nsaClause}</span>
            {item.docsUrl && (
              <a
                href={item.docsUrl}
                target="_blank"
                rel="noreferrer"
                className="meta-pill"
                style={{ color: 'var(--accent)' }}
              >
                <span>Reference</span>
                <ExternalLink size={11} strokeWidth={1.6} />
              </a>
            )}
          </div>
        </div>
        <div className="no-print">
          <CopyButton text={patchToCopy} label={copyLabel} className="btn btn-sm" />
        </div>
      </div>

      {(beforeLines.length > 0 || afterLines.length > 0 || commandLines.length > 0) && (
        <div className="diff-container" role="region" aria-label={`Remediation diff for ${item.title}`}>
          {beforeLines.map((line, i) => (
            <div key={`b-${i}`} className="diff-line del">
              {`- ${line}`}
            </div>
          ))}
          {afterLines.map((line, i) => (
            <div key={`a-${i}`} className="diff-line add">
              {`+ ${line}`}
            </div>
          ))}
          {commandLines.map((line, i) => (
            <div key={`c-${i}`} className="diff-line cmd">
              {`$ ${line}`}
            </div>
          ))}
        </div>
      )}
    </article>
  );
}
