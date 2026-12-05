import { useState } from 'react';
import {
  AlertTriangle,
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

function shortTargetLabel(host: string | null, domain: string): string | null {
  if (!host) return null;
  const lower = host.toLowerCase();
  const suffix = `.${domain.toLowerCase()}`;
  if (lower.endsWith(suffix)) return host.slice(0, -suffix.length);
  return host;
}

function extractDkimSelector(text: string): string | null {
  const quoted = text.match(/selector\s+"([^"]+)"/i);
  if (quoted?.[1]) return `key ${quoted[1]}`;
  const dotted = text.match(/\b([a-z0-9_-]+)\._domainkey\b/i);
  if (dotted?.[1]) return `key ${dotted[1]}`;
  return null;
}

type SimpleTone = 'bad' | 'warn' | 'unknown' | 'good';

const SIMPLE_PRIORITY: Record<ThreatClock, { label: string; tone: SimpleTone }> = {
  immediate_ecc256: { label: 'Fix first', tone: 'bad' },
  hndl_kex: { label: 'Fix soon', tone: 'warn' },
  cnsa2_2027: { label: 'Before 2027', tone: 'warn' },
  pki_staged: { label: 'Plan later', tone: 'unknown' },
  none: { label: 'Done', tone: 'good' },
};

export interface SimpleFixMeta {
  groupKey: string;
  title: string;
  pluralTitle: (count: number) => string;
  summary: string;
  target: string | null;
  priority: { label: string; tone: SimpleTone };
}

/**
 * Translates engineering remediation findings into accurate, 100% jargon-free
 * Simple-mode categories that never contradict green quantum-safe hosts and
 * collapse duplicate host findings cleanly.
 */
type LoginFixMeta = Omit<SimpleFixMeta, 'target' | 'priority'> & { priority?: SimpleFixMeta['priority'] };

function classifyLoginFinding(id: string): LoginFixMeta | null {
  switch (id) {
    case 'identity-jwks-secret-leak':
      return {
        groupKey: 'login_secret_leak',
        title: 'Take down the published secret login key',
        pluralTitle: () => 'Take down the published secret login keys',
        summary: 'The public list of login keys includes a secret one. Anyone could use it to log in as any user today.',
        priority: { label: 'Fix first', tone: 'bad' },
      };
    case 'identity-ecc256-signing':
    case 'identity-rsa-legacy-signing':
      return {
        groupKey: 'login_signing',
        title: 'Upgrade the keys that sign logins',
        pluralTitle: () => 'Upgrade the keys that sign logins',
        summary: 'The keys that vouch for each login could be copied by a future quantum computer to fake logins.',
      };
    case 'identity-classical-encryption':
      return {
        groupKey: 'login_encryption',
        title: 'Upgrade the keys that protect login tokens',
        pluralTitle: () => 'Upgrade the keys that protect login tokens',
        summary: 'Login tokens locked with these keys could be recorded now and opened later.',
      };
    case 'identity-plan-mldsa':
      return {
        groupKey: 'login_plan',
        title: 'Plan quantum-safe login signing',
        pluralTitle: () => 'Plan quantum-safe login signing',
        summary: 'Login keys are strong for now; plan the move to quantum-safe signing.',
      };
    default:
      return null;
  }
}

export function classifySimpleFinding(item: RemediationDiff, domain: string): SimpleFixMeta {
  const hay = `${item.title} ${item.summary} ${item.stack}`.toLowerCase();
  const host = extractHost(item.title) ?? extractHost(item.summary);
  const shortHost = shortTargetLabel(host, domain);
  const basePriority = SIMPLE_PRIORITY[item.clock];

  // 0. Published login-token keys (OIDC / JWKS). Matched by id so they never mix
  // with code-scan JWT findings and always stay in the Logins area.
  const login = classifyLoginFinding(item.id);
  if (login) {
    return {
      ...login,
      target: shortHost,
      priority: login.priority ?? basePriority,
    };
  }

  // 0b. Compatibility / size-limit advisories ("Will the fix break something?")
  if (item.id.startsWith('compat-')) {
    return {
      groupKey: 'compat_advisory',
      title: 'Check upgrade size or compatibility limit',
      pluralTitle: (n) => `Check ${n} upgrade size & compatibility limits`,
      summary: item.summary,
      target: shortHost,
      priority: { label: 'Watch out', tone: 'warn' },
    };
  }

  // 1. Optional government-grade upgrade on an already-protected hybrid host
  if (item.verdict === 'RFC_10024_HYBRID' || (/already protects|strict national security|ml-kem-1024/.test(hay) && item.severity === 'info')) {
    return {
      groupKey: 'cnsa2_optional',
      title: 'Optional government-grade upgrade',
      pluralTitle: () => 'Optional government-grade upgrades',
      summary: 'Already quantum-safe for normal traffic; optional step for strict federal rules.',
      target: shortHost,
      priority: { label: 'Plan later', tone: 'unknown' },
    };
  }

  // 2. Staged WebPKI leaf certificate (not urgent today — CA ecosystem rolling out)
  if (/webpki|staged for ml-dsa|leaf certificate/.test(hay) && item.severity === 'info') {
    return {
      groupKey: 'cert_staged',
      title: 'Plan future certificate update',
      pluralTitle: () => 'Plan future certificate updates',
      summary: 'Safe today; certificate providers are still rolling out quantum certificates.',
      target: shortHost,
      priority: { label: 'Plan later', tone: 'unknown' },
    };
  }

  // 3. TLS 1.2 legacy fallback (modern browsers are already safe; legacy clients fall back)
  if (/phase out tls 1\.2|tls 1\.2|legacy tls 1\.2|weak non-pfs|cbc ciphers/.test(hay)) {
    return {
      groupKey: 'tls12_fallback',
      title: 'Turn off older fallback connections',
      pluralTitle: () => 'Turn off older fallback connections',
      summary: 'Modern visitors are already safe; disable older fallback connections when legacy clients allow.',
      target: shortHost,
      priority: { label: 'Fix soon', tone: 'warn' },
    };
  }

  // 4. Email & domain settings
  if (/dkim/.test(hay)) {
    const sel = extractDkimSelector(`${item.title} ${item.summary}`);
    return {
      groupKey: 'dkim_weak',
      title: 'Replace weak email signing key',
      pluralTitle: (n) => `Replace ${n} weak email signing keys`,
      summary: 'Older email keys make it easier for attackers to spoof company emails.',
      target: sel ?? shortHost,
      priority: basePriority,
    };
  }
  if (/mta-sts/.test(hay)) {
    return {
      groupKey: 'mta_sts',
      title: 'Turn on private email delivery',
      pluralTitle: () => 'Turn on private email delivery',
      summary: 'Ensures incoming company email always travels over encrypted connections.',
      target: shortHost,
      priority: basePriority,
    };
  }
  if (/dnssec/.test(hay)) {
    return {
      groupKey: 'dnssec',
      title: 'Lock down domain lookup records',
      pluralTitle: () => 'Lock down domain lookup records',
      summary: 'Prevents attackers from silently redirecting visitors or company email.',
      target: shortHost,
      priority: basePriority,
    };
  }

  // 5. Remote access / VPN
  if (/wireguard|presharedkey|vpn/.test(hay)) {
    return {
      groupKey: 'vpn_psk',
      title: 'Add backup lock to team access',
      pluralTitle: () => 'Add backup lock to team access',
      summary: 'Remote staff connections rely on an older lock without a backup key.',
      target: shortHost,
      priority: basePriority,
    };
  }

  // 6. Login tokens / JWT found in code (published JWKS keys are handled at the top)
  if (/jwt|es256|rs256|hs256|token/.test(hay)) {
    return {
      groupKey: 'jwt_signing',
      title: 'Upgrade login session signing',
      pluralTitle: () => 'Upgrade login session signing',
      summary: 'Account login tokens still use an older signature lock.',
      target: shortHost,
      priority: basePriority,
    };
  }

  // 7. Exposed secret key
  if (/private key|committed/.test(hay)) {
    return {
      groupKey: 'private_key',
      title: 'Remove exposed secret key from code',
      pluralTitle: (n) => `Remove ${n} exposed secret keys from code`,
      summary: 'A secret key file was found in code and should be removed and replaced immediately.',
      target: shortHost,
      priority: { label: 'Fix first', tone: 'bad' },
    };
  }

  // 8. Cloud load balancer / Terraform
  const isCodeStack = /repo|terraform|file|config|\.tf|\.conf|code|local/.test(item.stack.toLowerCase());
  if (/aws|alb|cloudfront|terraform|load balancer|listener/.test(hay)) {
    return {
      groupKey: isCodeStack && !host ? 'cloud_lb_code' : 'cloud_lb_live',
      title: isCodeStack && !host ? 'Update cloud template in code' : 'Upgrade cloud load balancer lock',
      pluralTitle: () => (isCodeStack && !host ? 'Update cloud templates in code' : 'Upgrade cloud load balancer locks'),
      summary: 'Switch to your cloud provider’s modern quantum-safe security setting — zero downtime.',
      target: shortHost,
      priority: basePriority,
    };
  }

  // 9. Web server / Nginx / Caddy / HAProxy / Envoy
  if (/nginx|caddy|haproxy|envoy|openssl|x25519mlkem|prime256v1|secp256r1|ssl_ecdh|curve/.test(hay)) {
    return {
      groupKey: isCodeStack && !host ? 'web_server_code' : 'web_server_live',
      title: isCodeStack && !host ? 'Update web server config in code' : 'Upgrade web server encryption',
      pluralTitle: () => (isCodeStack && !host ? 'Update web server configs in code' : 'Upgrade web server encryption'),
      summary: 'A 1-line server setting update protects visitors with zero downtime.',
      target: shortHost,
      priority: basePriority,
    };
  }

  // 10. Developer SSH keys
  if (/ssh|authorized_keys|kexalgorithms/.test(hay)) {
    return {
      groupKey: 'ssh_keys',
      title: 'Update developer login keys',
      pluralTitle: () => 'Update developer login keys',
      summary: 'Developer server access settings still prefer older locks.',
      target: shortHost,
      priority: basePriority,
    };
  }

  // 11. Code dependencies
  if (/dockerfile|base image|rustls|node-rsa|elliptic|crypto\/tls/.test(hay)) {
    return {
      groupKey: 'code_libs',
      title: 'Update older security library in code',
      pluralTitle: (n) => `Update ${n} older security libraries in code`,
      summary: 'Software packages in your repository use an older security version.',
      target: shortHost,
      priority: basePriority,
    };
  }

  // 12. Classical web / cert fallback
  if (/certificate|x\.509/.test(hay)) {
    return {
      groupKey: 'cert_weak',
      title: 'Replace weak website certificate',
      pluralTitle: () => 'Replace weak website certificates',
      summary: 'Website certificate uses an outdated key size and should be reissued.',
      target: shortHost,
      priority: basePriority,
    };
  }

  return {
    groupKey: 'web_lock',
    title: 'Upgrade older encryption lock',
    pluralTitle: () => 'Upgrade older encryption locks',
    summary: 'Still using an older lock that should be upgraded to quantum-safe protection.',
    target: shortHost,
    priority: basePriority,
  };
}

export interface SimpleFixGroup {
  key: string;
  meta: SimpleFixMeta;
  items: RemediationDiff[];
  targets: string[];
}

const TONE_RANK: Record<SimpleTone, number> = {
  bad: 0,
  warn: 1,
  unknown: 2,
  good: 3,
};

export function groupSimpleRemediations(
  items: RemediationDiff[],
  domain: string,
): SimpleFixGroup[] {
  const byKey = new Map<string, SimpleFixGroup>();
  for (const item of items) {
    const meta = classifySimpleFinding(item, domain);
    const existing = byKey.get(meta.groupKey);
    if (!existing) {
      byKey.set(meta.groupKey, {
        key: meta.groupKey,
        meta,
        items: [item],
        targets: meta.target ? [meta.target] : [],
      });
    } else {
      existing.items.push(item);
      if (meta.target && !existing.targets.includes(meta.target)) {
        existing.targets.push(meta.target);
      }
      if (TONE_RANK[meta.priority.tone] < TONE_RANK[existing.meta.priority.tone]) {
        existing.meta = { ...existing.meta, priority: meta.priority };
      }
    }
  }
  return Array.from(byKey.values()).sort(
    (a, b) => TONE_RANK[a.meta.priority.tone] - TONE_RANK[b.meta.priority.tone],
  );
}

export function SimpleFixGroupRow({
  group,
  domain = 'this project',
}: {
  group: SimpleFixGroup;
  domain?: string;
}) {
  const [open, setOpen] = useState(false);
  const primary = group.items[0]!;
  const area = areaFor(primary, true);
  const AreaIcon = area.icon;
  const heading =
    group.items.length > 1 ? group.meta.pluralTitle(group.items.length) : group.meta.title;

  const patchToCopy = primary.after ?? primary.command ?? primary.summary;
  const copyLabel = primary.after ? 'Copy Patch' : primary.command ? 'Copy Command' : 'Copy Fix';
  const agentPrompt = buildSingleFindingAgentPrompt(domain, primary, group.items, group.targets);
  const beforeLines = primary.before ? primary.before.split('\n') : [];
  const afterLines = primary.after ? primary.after.split('\n') : [];
  const commandLines = primary.command ? primary.command.split('\n') : [];
  const hasCode = beforeLines.length > 0 || afterLines.length > 0 || commandLines.length > 0;

  const shownTargets = group.targets.slice(0, 4);
  const extraTargets = group.targets.length - shownTargets.length;

  return (
    <article className="fix-card" data-tone={group.meta.priority.tone}>
      <div className="fix-row">
        <span className="fix-icon" aria-hidden="true" title={area.label}>
          <AreaIcon size={17} strokeWidth={1.8} />
        </span>
        <div className="fix-main">
          <div className="fix-title-line">
            <h3 className="fix-title">{heading}</h3>
            {shownTargets.length > 0 && (
              <div className="fix-targets">
                {shownTargets.map((t) => (
                  <span key={t} className="fix-target-chip">
                    {t}
                  </span>
                ))}
                {extraTargets > 0 && (
                  <span className="fix-target-chip">+{extraTargets}</span>
                )}
              </div>
            )}
          </div>
        </div>
        <span className="fix-priority">
          <span className="fix-priority-dot" aria-hidden="true" />
          {group.meta.priority.label}
        </span>
        <button
          type="button"
          className="fix-toggle no-print"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
        >
          <span>{open ? 'Hide' : 'Show fix'}</span>
          {open ? <ChevronDown size={14} strokeWidth={1.8} /> : <ChevronRight size={14} strokeWidth={1.8} />}
        </button>
      </div>

      {open && (
        <div className="fix-expanded-body">
          <p className="fix-expanded-summary">{group.meta.summary}</p>
          {(primary.watchOutFor ?? group.items.find((x) => x.watchOutFor)?.watchOutFor) && (
            <div className="watch-out-strip">
              <AlertTriangle size={14} strokeWidth={1.9} aria-hidden="true" />
              <span>
                <strong>Watch out for:</strong>{' '}
                {primary.watchOutFor ?? group.items.find((x) => x.watchOutFor)?.watchOutFor}
              </span>
            </div>
          )}
          {hasCode && (
            <div className="diff-frame" role="region" aria-label={`Fix steps for ${heading}`}>
              <div className="diff-frame-bar no-print">
                <span className="diff-frame-label mono">
                  <Terminal size={12} strokeWidth={1.7} />
                  <span>{primary.stack}</span>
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
        </div>
      )}
    </article>
  );
}

export function DiffBlock({
  item,
  domain = 'this project',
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

  // Simple mode: compact single-group row via SimpleFixGroupRow (zero excess prose).
  const { isSimple } = useAudience();
  const [expanded, setExpanded] = useState<boolean | null>(null);
  const showCode = hasCode && (expanded ?? !isSimple);

  if (isSimple) {
    const meta = classifySimpleFinding(item, domain);
    return (
      <SimpleFixGroupRow
        group={{
          key: item.id,
          meta,
          items: [item],
          targets: meta.target ? [meta.target] : [],
        }}
        domain={domain}
      />
    );
  }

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

  return (
    <article className={`remediation-card${isSimple ? ' simple' : ''}`}>
      <div className="remediation-head">
        <div className="remediation-head-main">
          <div className="remediation-title-row">
            <VerdictBadge verdict={item.verdict} />
            <h3 className="remediation-title">{item.title}</h3>
          </div>
          <p className="remediation-summary">{item.summary}</p>
          {item.watchOutFor && (
            <div className="watch-out-strip">
              <AlertTriangle size={14} strokeWidth={1.9} aria-hidden="true" />
              <span>
                <strong>Watch out for:</strong> {item.watchOutFor}
              </span>
            </div>
          )}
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
