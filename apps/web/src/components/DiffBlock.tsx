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
function areaFor(item: RemediationDiff, isSimple: boolean): { icon: LucideIcon; label: string } {
  const stack = `${item.stack} ${item.title}`.toLowerCase();
  if (/dkim|dmarc|mta-sts|email|dnssec|dns|mx\b/.test(stack)) {
    return { icon: Mail, label: isSimple ? 'Email & settings' : 'Email and DNS' };
  }
  if (/wireguard|vpn|ipsec/.test(stack)) {
    return { icon: Network, label: isSimple ? 'Team access' : 'VPN' };
  }
  if (/ssh|key|cert|pki|x\.509/.test(stack)) {
    return { icon: KeyRound, label: isSimple ? 'Security keys' : 'Keys and certificates' };
  }
  if (/terraform|aws|alb|cloudfront|azure|gcp|kubernetes|k8s/.test(stack)) {
    return { icon: Cloud, label: 'Cloud settings' };
  }
  if (/jwt|node|go\b|python|java|rust|code|library/.test(stack)) {
    return { icon: Code2, label: 'App code' };
  }
  if (/nginx|caddy|haproxy|envoy|cloudflare|tls|https|web|cdn/.test(stack)) {
    return { icon: Globe, label: 'Website' };
  }
  return { icon: Wrench, label: 'Server settings' };
}

/** Extract a host like auth.acme.example if present in a remediation title. */
function extractHost(text: string): string | null {
  const m = text.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/i);
  if (!m) return null;
  const candidate = m[1]!;
  if (/\.(ts|js|py|go|rs|conf|cfg|tf|yaml|yml|json|md|pem|pub|sh)$/i.test(candidate)) return null;
  if (/^\d+\.\d+/.test(candidate)) return null;
  return candidate;
}

/**
 * Translates engineering remediation titles & summaries into 100% jargon-free
 * plain English for Simple mode. Clicking "Show fix" or switching to Technical
 * reveals the exact raw config diff and protocol details.
 */
function plainSimpleFinding(item: RemediationDiff): { title: string; summary: string } {
  const hay = `${item.title} ${item.summary} ${item.stack}`.toLowerCase();
  const host = extractHost(item.title) ?? extractHost(item.summary);
  const hostSuffix = host ? ` on ${host}` : '';

  if (/dkim/.test(hay)) {
    return {
      title: `Replace weak email signing key${hostSuffix}`,
      summary: 'An older email key makes it easier for attackers to forge company emails.',
    };
  }
  if (/mta-sts/.test(hay)) {
    return {
      title: `Turn on strict private email delivery${hostSuffix}`,
      summary: 'Makes sure incoming company emails always travel over encrypted connections.',
    };
  }
  if (/dnssec/.test(hay)) {
    return {
      title: `Lock down domain lookup records${hostSuffix}`,
      summary: 'Stops attackers from silently redirecting visitors or company emails.',
    };
  }
  if (/wireguard|presharedkey|vpn/.test(hay)) {
    return {
      title: `Add extra quantum-safe lock to remote team access${hostSuffix}`,
      summary: 'Remote staff connections currently rely on an older lock without a backup key.',
    };
  }
  if (/jwt|es256|rs256|hs256|token/.test(hay)) {
    return {
      title: 'Upgrade login session signing in app code',
      summary: 'Account login tokens still use an older signature lock flagged for upgrade.',
    };
  }
  if (/aws|alb|cloudfront|terraform|load balancer|listener/.test(hay)) {
    return {
      title: host
        ? `Upgrade cloud load balancer encryption on ${host}`
        : 'Update cloud load balancer template in code',
      summary: 'Switch to your cloud provider’s modern quantum-safe security setting — zero downtime.',
    };
  }
  if (/nginx|caddy|haproxy|envoy|openssl|x25519mlkem|prime256v1|secp256r1|ssl_ecdh|curve/.test(hay)) {
    return {
      title: host
        ? `Upgrade web server encryption on ${host}`
        : 'Update web server config file in code',
      summary: 'This setup still uses an older lock. A 1-line setting update protects visitors with zero downtime.',
    };
  }
  if (/ssh|authorized_keys|kexalgorithms/.test(hay)) {
    return {
      title: 'Update developer server login keys',
      summary: 'Developer access settings still prefer older encryption locks.',
    };
  }
  if (/dockerfile|base image|rustls|node-rsa|elliptic|crypto\/tls/.test(hay)) {
    return {
      title: 'Update older encryption library in app code',
      summary: 'Software packages in your repository use an older security version that should be updated.',
    };
  }
  if (/private key|committed/.test(hay)) {
    return {
      title: 'Remove exposed secret key from repository',
      summary: 'A secret key file was found in code and should be removed and replaced immediately.',
    };
  }
  if (/tls 1\.2|tls 1\.3|tlsv1|classical|p-256|x25519|ed25519|rsa-2048|rsa-1024/.test(hay)) {
    return {
      title: `Upgrade encryption lock${hostSuffix}`,
      summary: 'Still using an older lock that should be upgraded to quantum-safe protection.',
    };
  }
  return {
    title: `Upgrade older security setting${hostSuffix}`,
    summary: 'Flagged for upgrade to modern quantum-safe protection — open below to hand steps to your developer.',
  };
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

  // Simple mode: one glanceable row (area icon, priority dot, plain title) — developer diff one click away.
  if (isSimple) {
    const area = areaFor(item, true);
    const AreaIcon = area.icon;
    const priority = SIMPLE_PRIORITY[item.clock];
    const simpleCopy = plainSimpleFinding(item);
    return (
      <article className="fix-card" data-tone={priority.tone}>
        <div className="fix-row">
          <span className="fix-icon" aria-hidden="true" title={area.label}>
            <AreaIcon size={18} strokeWidth={1.8} />
          </span>
          <div className="fix-main">
            <h3 className="fix-title">{simpleCopy.title}</h3>
            <p className="fix-summary" title={simpleCopy.summary}>
              {simpleCopy.summary}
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
