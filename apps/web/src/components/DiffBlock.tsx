import { useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Cloud,
  Code2,
  ExternalLink,
  Globe,
  KeyRound,
  Mail,
  Network,
  Terminal,
  Wrench,
  type LucideIcon,
} from 'lucide-react';
import type { RemediationDiff, ThreatClock } from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { buildSingleFindingAgentPrompt } from '../lib/exporters';
import { ClockBadge, CopyButton, VerdictBadge } from './VerdictBadge';

/** Which part of the company a fix touches, guessed from its stack label. */
function areaFor(item: RemediationDiff): { icon: LucideIcon; label: string } {
  const stack = `${item.stack} ${item.title}`.toLowerCase();
  if (/dkim|dmarc|mta-sts|email|dnssec|dns|mx\b/.test(stack)) return { icon: Mail, label: 'Email and DNS' };
  if (/wireguard|vpn|ipsec/.test(stack)) return { icon: Network, label: 'VPN' };
  if (/ssh|key|cert|pki|x\.509/.test(stack)) return { icon: KeyRound, label: 'Keys and certificates' };
  if (/terraform|aws|alb|cloudfront|azure|gcp|kubernetes|k8s/.test(stack)) return { icon: Cloud, label: 'Cloud' };
  if (/jwt|node|go\b|python|java|rust|code|library/.test(stack)) return { icon: Code2, label: 'App code' };
  if (/nginx|caddy|haproxy|envoy|cloudflare|tls|https|web|cdn/.test(stack)) return { icon: Globe, label: 'Website' };
  return { icon: Wrench, label: 'Configuration' };
}

const SIMPLE_PRIORITY: Record<ThreatClock, { label: string; tone: 'bad' | 'warn' | 'unknown' | 'good' }> = {
  immediate_ecc256: { label: 'Fix first', tone: 'bad' },
  hndl_kex: { label: 'Fix soon', tone: 'warn' },
  cnsa2_2027: { label: 'Before 2027', tone: 'warn' },
  pki_staged: { label: 'Plan later', tone: 'unknown' },
  none: { label: 'Done', tone: 'good' },
};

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

  const codeFrame = showCode ? (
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
  ) : null;

  // Simple mode: one glanceable row (area icon, priority dot, title) — details one click away.
  if (isSimple) {
    const area = areaFor(item);
    const AreaIcon = area.icon;
    const priority = SIMPLE_PRIORITY[item.clock];
    return (
      <article className="fix-card" data-tone={priority.tone}>
        <div className="fix-row">
          <span className="fix-icon" aria-hidden="true" title={area.label}>
            <AreaIcon size={18} strokeWidth={1.8} />
          </span>
          <div className="fix-main">
            <h3 className="fix-title">{item.title}</h3>
            <p className="fix-summary" title={item.summary}>
              {item.summary}
            </p>
          </div>
          <span className="fix-priority">
            <span className="fix-priority-dot" aria-hidden="true" />
            {priority.label}
          </span>
          {hasCode ? (
            <button
              type="button"
              className="fix-toggle no-print"
              aria-expanded={showCode}
              onClick={() => setExpanded(!showCode)}
            >
              <span>{showCode ? 'Hide fix' : 'Show fix'}</span>
              {showCode ? <ChevronDown size={14} strokeWidth={1.8} /> : <ChevronRight size={14} strokeWidth={1.8} />}
            </button>
          ) : (
            <div className="no-print">
              <CopyButton text={patchToCopy} label={copyLabel} className="btn btn-xs" />
            </div>
          )}
        </div>
        {codeFrame}
      </article>
    );
  }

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

      {codeFrame}
    </article>
  );
}
