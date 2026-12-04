import { useMemo, useRef, useState } from 'react';
import {
  Bot,
  Clock,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Terminal,
  Wrench,
} from 'lucide-react';
import type {
  EmailDnsAudit,
  ExposureReport,
  LocalAndRepoAudit,
  SaasVendorFinding,
  TlsEndpointResult,
} from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import {
  buildAgentFixPrompt,
  copyToClipboard,
  downloadMarkdown,
} from '../lib/exporters';
import { isPqcProtected, type QuantumScoreResult } from '../lib/verdict';
import { CopyButton } from './VerdictBadge';

type StackId =
  | 'cloudflare'
  | 'nginx'
  | 'aws'
  | 'caddy'
  | 'envoy'
  | 'haproxy'
  | 'go'
  | 'dns_email';

interface StackRecipe {
  id: StackId;
  label: string;
  minVersion: string;
  simpleSummary: string;
  techSummary: string;
  config: (domain: string) => string;
  verify: (domain: string) => string;
}

const STACK_RECIPES: readonly StackRecipe[] = [
  {
    id: 'cloudflare',
    label: 'Cloudflare',
    minVersion: 'All Plans (Free–Enterprise)',
    simpleSummary:
      'Turn on Post-Quantum encryption for both visitor traffic and origin server connections in the Cloudflare dashboard — zero downtime.',
    techSummary:
      'Enable edge + origin X25519MLKEM768 (RFC 10024) and route exposed direct subdomains (api.*, auth.*) through proxied orange-cloud records or Cloudflare Tunnel.',
    config: (domain) => `# Cloudflare Dashboard → ${domain} → SSL/TLS
1. Edge Certificates → Minimum TLS Version: TLS 1.3 (or 1.2 if legacy clients required)
2. Edge Certificates → Post-Quantum Encryption: Enabled (default on proxied hosts)
3. Origin Server → Enable Post-Quantum Origin Connections (Cloudflare ↔ Origin)
4. DNS → Proxy (orange cloud) exposed subdomains (api.${domain}, auth.${domain}) or connect via cloudflared Tunnel

# Terraform (cloudflare_zone_settings_override)
resource "cloudflare_zone_settings_override" "pqc" {
  zone_id = var.zone_id
  settings {
    tls_1_3         = "on"
    min_tls_version = "1.2"
  }
}`,
    verify: (domain) =>
      `openssl s_client -connect ${domain}:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -iE 'Protocol|Peer Temp Key|Server Temp Key|Group'`,
  },
  {
    id: 'nginx',
    label: 'Nginx',
    minVersion: 'Nginx >= 1.27.3 + OpenSSL >= 3.5',
    simpleSummary:
      'Add one line to your Nginx server config to prefer hybrid quantum encryption while keeping older browsers working smoothly.',
    techSummary:
      'Configure ssl_ecdh_curve with X25519MLKEM768 first (plus SecP384r1MLKEM1024 for CNSA 2.0) and classical fallback X25519:secp384r1.',
    config: (domain) => `# /etc/nginx/conf.d/${domain}.conf (requires OpenSSL 3.5+)
server {
    listen 443 ssl;
    http2 on;
    server_name ${domain};

    ssl_protocols TLSv1.3;
    # Prefer RFC 10024 hybrid ML-KEM first; classical fallback prevents breakage
    ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1;
    ssl_prefer_server_ciphers off;
}

# Reload safely with zero dropped connections:
# sudo nginx -t && sudo systemctl reload nginx`,
    verify: (domain) =>
      `openssl s_client -connect ${domain}:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -iE 'Protocol|Peer Temp Key|Server Temp Key|Group'`,
  },
  {
    id: 'aws',
    label: 'AWS ALB / CloudFront',
    minVersion: 'AWS 2025–2026 PQC Policies',
    simpleSummary:
      'Switch your AWS Load Balancer or CloudFront listener security policy to a post-quantum TLS 1.3 policy — takes 2 minutes, no code changes.',
    techSummary:
      'Attach ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 (or CloudFront PQ policy) on HTTPS listeners for apex and api.*/auth.* origins.',
    config: (domain) => `# Terraform — AWS Application Load Balancer HTTPS Listener (${domain})
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.main.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

# CloudFront: Enable Post-Quantum key exchange under Distribution → Security Policy (TLSv1.3_2025+)`,
    verify: (domain) =>
      `openssl s_client -connect ${domain}:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -iE 'Protocol|Peer Temp Key|Server Temp Key|Group'`,
  },
  {
    id: 'caddy',
    label: 'Caddy',
    minVersion: 'Caddy >= 2.10 (Go >= 1.24)',
    simpleSummary:
      'Upgrading Caddy to v2.10+ enables hybrid post-quantum TLS 1.3 automatically out of the box.',
    techSummary:
      'Caddy 2.10+ built with Go 1.24+ negotiates X25519MLKEM768 by default; ensure no legacy `curves` directive overrides Go defaults.',
    config: (domain) => `# Caddyfile for ${domain} (Caddy >= 2.10 / Go >= 1.24)
${domain} {
    tls {
        protocols tls1.3
        # Remove any hardcoded classical-only 'curves x25519' override;
        # Go 1.24+ enables X25519MLKEM768 automatically.
    }
    reverse_proxy 127.0.0.1:8080
}`,
    verify: (domain) =>
      `caddy version && openssl s_client -connect ${domain}:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -iE 'Protocol|Group'`,
  },
  {
    id: 'envoy',
    label: 'Envoy / Istio',
    minVersion: 'Envoy >= 1.33 (BoringSSL PQ)',
    simpleSummary:
      'Update Envoy TLS parameters to list X25519MLKEM768 as the preferred key exchange group.',
    techSummary:
      'Configure common_tls_context.tls_params.ecdh_curves with X25519MLKEM768:X25519:P-384 and tls_minimum_protocol_version: TLSv1_3.',
    config: (domain) => `# Envoy DownstreamTlsContext for ${domain} (Envoy >= 1.33)
common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_3
    ecdh_curves:
      - X25519MLKEM768
      - X25519
      - P-384`,
    verify: (domain) =>
      `openssl s_client -connect ${domain}:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -iE 'Protocol|Peer Temp Key|Group'`,
  },
  {
    id: 'haproxy',
    label: 'HAProxy',
    minVersion: 'HAProxy >= 3.1 + OpenSSL >= 3.5',
    simpleSummary:
      'Set `ssl-default-bind-curves` in HAProxy global config to enable hybrid quantum TLS 1.3.',
    techSummary:
      'Configure ssl-default-bind-curves X25519MLKEM768:X25519:secp384r1 and ssl-min-ver TLSv1.3 on frontend bind lines.',
    config: (domain) => `# /etc/haproxy/haproxy.cfg for ${domain} (OpenSSL 3.5+)
global
    ssl-default-bind-curves X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1
    ssl-default-bind-options ssl-min-ver TLSv1.3

frontend https_in
    bind *:443 ssl crt /etc/haproxy/certs/${domain}.pem curves X25519MLKEM768:X25519:secp384r1`,
    verify: (domain) =>
      `haproxy -vv | grep -i openssl && openssl s_client -connect ${domain}:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -iE 'Protocol|Group'`,
  },
  {
    id: 'go',
    label: 'Go 1.24+',
    minVersion: 'Go >= 1.24 (stdlib crypto/tls)',
    simpleSummary:
      'Rebuild with Go 1.24+ and make sure your TLS config does not manually restrict CurvePreferences to classical-only curves.',
    techSummary:
      'Go 1.24 enables tls.X25519MLKEM768 automatically in crypto/tls unless CurvePreferences omits it or GODEBUG=tlsmlkem=0 is set.',
    config: (domain) => `// Go 1.24+ TLS server config for ${domain}
tlsCfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{
        tls.X25519MLKEM768, // RFC 10024 Hybrid PQC
        tls.X25519,
        tls.CurveP384,
    },
}
// Ensure GODEBUG does NOT include tlsmlkem=0`,
    verify: (domain) =>
      `go version && npx quantafeed-pqc-scan domain ${domain}`,
  },
  {
    id: 'dns_email',
    label: 'DNS & Email',
    minVersion: 'DNSSEC + MTA-STS + DKIM 2048+',
    simpleSummary:
      'Turn on DNSSEC at your DNS provider and publish an MTA-STS policy so incoming emails are always encrypted in transit.',
    techSummary:
      'Enable DNSSEC signing (ECDSA P-256 Alg 13 or P-384 Alg 14), publish _mta-sts TXT + policy in testing→enforce mode, and rotate DKIM keys < 2048-bit.',
    config: (domain) => `# 1. DNSSEC (Cloudflare / Route53 / Registrar)
Enable DNSSEC with ECDSA P-256 (Algorithm 13) or P-384 (Algorithm 14) and publish DS record at registrar.

# 2. MTA-STS DNS TXT record (_mta-sts.${domain})
_mta-sts.${domain}.  300  IN  TXT  "v=STSv1; id=2026120301"

# 3. Host policy at https://mta-sts.${domain}/.well-known/mta-sts.txt
version: STSv1
mode: testing
mx: *.${domain}
max_age: 86400
# After 1 week of clean TLS-RPT logs, switch mode: testing -> mode: enforce`,
    verify: (domain) =>
      `dig +dnssec DNSKEY ${domain} +short && curl -sS https://mta-sts.${domain}/.well-known/mta-sts.txt`,
  },
];

function detectInitialStack(cdnDetected?: string): StackId {
  const c = (cdnDetected ?? '').toLowerCase();
  if (c.includes('cloudflare')) return 'cloudflare';
  if (c.includes('aws') || c.includes('cloudfront')) return 'aws';
  return 'nginx';
}

interface QuickWinStep {
  num: string;
  title: string;
  detail: string;
  effort: string;
  impact: string;
  targetStack?: StackId;
}

interface FixPlaybookPanelProps {
  report: ExposureReport;
  score: QuantumScoreResult;
  apex: TlsEndpointResult;
  subdomains: TlsEndpointResult[];
  emailDns: EmailDnsAudit | undefined;
  saasVendors: SaasVendorFinding[];
  localAudit: LocalAndRepoAudit | null;
  streaming: boolean;
}

export function FixPlaybookPanel({
  report,
  score,
  apex,
  subdomains,
  emailDns,
  saasVendors,
  localAudit,
  streaming,
}: FixPlaybookPanelProps) {
  const { isSimple } = useAudience();
  const [selectedStack, setSelectedStack] = useState<StackId>(() =>
    detectInitialStack(report.cdnIllusion.cdnDetected),
  );
  const [agentCopied, setAgentCopied] = useState(false);
  const [showPromptPreview, setShowPromptPreview] = useState(false);
  // Simple mode: recipes start collapsed (they are full server configs); Technical: open.
  const [recipesOpen, setRecipesOpen] = useState<boolean | null>(null);
  const showRecipes = recipesOpen ?? !isSimple;
  const recipePanelRef = useRef<HTMLDivElement | null>(null);

  const openRecipe = (stack: StackId) => {
    setSelectedStack(stack);
    setRecipesOpen(true);
    window.requestAnimationFrame(() =>
      recipePanelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }),
    );
  };

  const agentPrompt = useMemo(
    () => buildAgentFixPrompt(report, score, localAudit),
    [report, score, localAudit],
  );

  if (streaming) return null;

  const exposedSubs = subdomains.filter((s) => s.verdict === 'PP_26_4956_EXPOSED');
  const exposedVendors = saasVendors.filter((v) => v.verdict === 'PP_26_4956_EXPOSED');
  const apexExposed = !isPqcProtected(apex.verdict);
  const needsUpgrade = score.score < 88 || apexExposed || exposedSubs.length > 0;

  // Build tailored, score-ordered Quick Win steps (no generic filler)
  const steps: QuickWinStep[] = [];
  if (apexExposed) {
    steps.push({
      num: String(steps.length + 1).padStart(2, '0'),
      title: isSimple
        ? `Turn on quantum-safe TLS 1.3 on ${report.domain}`
        : `Enable RFC 10024 X25519MLKEM768 on ${report.domain}:443`,
      detail: isSimple
        ? 'Single highest-impact step — protects visitor traffic immediately without breaking older browsers.'
        : 'Upgrading front-door TLS key exchange from classical ECC to hybrid ML-KEM immediately neutralizes HNDL exposure.',
      effort: '~15 min',
      impact: '+31–34 pts',
      targetStack: detectInitialStack(report.cdnIllusion.cdnDetected),
    });
  }
  if (exposedSubs.length > 0) {
    const sampleHosts = exposedSubs
      .slice(0, 3)
      .map((s) => s.host)
      .join(', ');
    steps.push({
      num: String(steps.length + 1).padStart(2, '0'),
      title: isSimple
        ? `Upgrade ${exposedSubs.length} other web address${exposedSubs.length === 1 ? '' : 'es'} (${sampleHosts}${exposedSubs.length > 3 ? '…' : ''})`
        : `Close origin gap on ${exposedSubs.length} classical subdomain${exposedSubs.length === 1 ? '' : 's'}`,
      detail: isSimple
        ? 'Route these through your PQC-enabled CDN/load balancer or apply the server config below.'
        : `Exposed hosts: ${sampleHosts}${exposedSubs.length > 3 ? ` (+${exposedSubs.length - 3} more)` : ''}.`,
      effort: '~25 min',
      impact: `+${Math.max(8, 35 - (score.factors[1]?.points ?? 0))} pts`,
      targetStack: 'nginx',
    });
  }
  if (emailDns && (!emailDns.dnssec.enabled || emailDns.mtaSts.mode !== 'enforce')) {
    const missing: string[] = [];
    if (!emailDns.dnssec.enabled) missing.push('DNSSEC');
    if (emailDns.mtaSts.mode !== 'enforce') missing.push('MTA-STS');
    steps.push({
      num: String(steps.length + 1).padStart(2, '0'),
      title: isSimple
        ? `Harden email & domain records (${missing.join(' + ')})`
        : `Enable ${missing.join(' & ')} for ${report.domain}`,
      detail: isSimple
        ? 'Quick DNS update at your domain registrar — start MTA-STS in testing mode first.'
        : 'Prevents DNS spoofing and SMTP STARTTLS downgrade attacks on incoming mail.',
      effort: '~15 min',
      impact: `+${Math.max(3, 8 - Math.min(8, score.factors[3]?.points ?? 0))} pts`,
      targetStack: 'dns_email',
    });
  }
  if (exposedVendors.length > 0) {
    const vendorNames = exposedVendors
      .slice(0, 3)
      .map((v) => v.name)
      .join(', ');
    steps.push({
      num: String(steps.length + 1).padStart(2, '0'),
      title: isSimple
        ? `Ask ${exposedVendors.length} third-party app${exposedVendors.length === 1 ? '' : 's'} for their upgrade date`
        : `Send PQC inquiry to ${exposedVendors.length} classical SaaS vendor${exposedVendors.length === 1 ? '' : 's'}`,
      detail: `You cannot patch ${vendorNames} yourself — use the 1-click "Draft Vendor Email" button in the Connected Apps tab.`,
      effort: '~2 min',
      impact: 'Vendor tracking',
    });
  }

  const activeRecipe = STACK_RECIPES.find((r) => r.id === selectedStack) ?? STACK_RECIPES[0]!;

  const handleCopyAgentPrompt = async () => {
    const ok = await copyToClipboard(agentPrompt);
    if (ok) {
      setAgentCopied(true);
      window.setTimeout(() => setAgentCopied(false), 2000);
    }
  };

  return (
    <section className="playbook-wrap" aria-label="Actionable Fix Playbook and AI Agent Instructions">
      {/* 1. AI CODING AGENT ACTION CARD — THE FASTEST WAY TO FIX */}
      <div className="agent-card">
        <div className="agent-card-top">
          {isSimple ? (
            <div className="agent-card-copy">
              <h3 className="agent-title">
                {needsUpgrade
                  ? 'Let an AI coding tool make these fixes'
                  : `${report.domain} is already strong. Keep it that way.`}
              </h3>
              <ol className="agent-flow" aria-label="How it works">
                <li>
                  <span className="agent-flow-icon" aria-hidden="true">
                    <Copy size={17} strokeWidth={1.8} />
                  </span>
                  <span>Copy the prompt</span>
                </li>
                <li>
                  <span className="agent-flow-icon" aria-hidden="true">
                    <Bot size={17} strokeWidth={1.8} />
                  </span>
                  <span>Paste into Claude Code, Cursor or Codex</span>
                </li>
                <li>
                  <span className="agent-flow-icon" aria-hidden="true">
                    <CheckCircle2 size={17} strokeWidth={1.8} />
                  </span>
                  <span>Run the check it gives you</span>
                </li>
              </ol>
            </div>
          ) : (
          <div className="agent-card-copy">
            <div className="agent-kicker mono">
              <Bot size={14} strokeWidth={1.8} />
              <span>
                {needsUpgrade
                  ? 'FIX WITH YOUR AI CODING AGENT · ZERO-DOWNTIME PLAYBOOK'
                  : 'ALREADY STRONG · OPTIONAL HARDENING & CI GUARD'}
              </span>
            </div>
            <h3 className="agent-title">
              {needsUpgrade
                ? isSimple
                  ? `Hand ${report.domain}'s exact fix plan to Claude Code, Cursor, Codex, or Antigravity`
                  : `Copy tailored AI agent remediation brief for ${report.domain}`
                : isSimple
                  ? `${report.domain} already has strong quantum protection — keep it locked in`
                  : `Hardening & CI regression brief for ${report.domain}`}
            </h3>
            <p className="agent-desc">
              {isSimple ? (
                <>
                  No panic and no guesswork — this prompt gives your developer or AI coding agent
                  only the real gaps found on <strong>{report.domain}</strong>, safe upgrade rules
                  that won&apos;t break older browsers, and the exact command to prove the fix worked.
                </>
              ) : (
                <>
                  Includes live negotiated groups, exposed subdomains, DNSSEC/MTA-STS status,
                  safe <span className="mono">X25519MLKEM768</span> fallback rules, private-key
                  guardrails, and post-deploy <span className="mono">openssl s_client</span>{' '}
                  verification commands.
                </>
              )}
            </p>
          </div>
          )}

          <div className="agent-actions no-print">
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => void handleCopyAgentPrompt()}
            >
              {agentCopied ? <Check size={13} strokeWidth={2} /> : <Copy size={13} strokeWidth={1.7} />}
              <span>{agentCopied ? 'Copied Agent Prompt!' : 'Copy Prompt for AI Agent'}</span>
            </button>
            <button
              type="button"
              className="btn btn-xs"
              onClick={() =>
                downloadMarkdown(`FIX_QUANTUM_${report.domain}.md`, agentPrompt)
              }
            >
              <Download size={12} strokeWidth={1.7} />
              <span>Download FIX_QUANTUM.md</span>
            </button>
            <button
              type="button"
              className="btn btn-xs"
              onClick={() => setShowPromptPreview((v) => !v)}
            >
              {showPromptPreview ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
              <span>{showPromptPreview ? 'Hide Prompt' : 'Preview Prompt'}</span>
            </button>
          </div>
        </div>

        {showPromptPreview && (
          <pre className="agent-prompt-pre">{agentPrompt}</pre>
        )}

        {/* 2. QUICKEST SCORE-GAIN STEPS (Dynamic per domain) */}
        {steps.length > 0 ? (
          <div className="quick-wins-grid">
            {steps.map((step) => (
              <div
                key={step.num}
                className={`quick-win-card${isSimple ? ' simple' : ''}`}
                title={isSimple ? step.detail : undefined}
              >
                {isSimple && (
                  <div className="quick-win-visual">
                    <span className={`quick-win-gain${step.impact.startsWith('+') ? '' : ' neutral'}`}>
                      {step.impact}
                    </span>
                    <span className="quick-win-time">
                      <Clock size={12} strokeWidth={1.8} aria-hidden="true" />
                      {step.effort.replace('~', '')}
                    </span>
                  </div>
                )}
                <div className="quick-win-top mono">
                  <span className="quick-win-num">STEP {step.num}</span>
                  <div className="quick-win-badges">
                    <span className="quick-win-effort">{step.effort}</span>
                    <span className="quick-win-impact">{step.impact}</span>
                  </div>
                </div>
                <div className="quick-win-title">{step.title}</div>
                {!isSimple && <p className="quick-win-detail">{step.detail}</p>}
                {step.targetStack && (
                  <button
                    type="button"
                    className="quick-win-jump mono"
                    onClick={() => openRecipe(step.targetStack!)}
                  >
                    Show {STACK_RECIPES.find((r) => r.id === step.targetStack)?.label} config ↓
                  </button>
                )}
              </div>
            ))}
          </div>
        ) : (
          <div className="playbook-clean-row">
            <CheckCircle2 size={15} strokeWidth={1.8} />
            <span>
              All checked web endpoints on <strong>{report.domain}</strong> already negotiate
              post-quantum TLS 1.3. Add{' '}
              <code className="mono">npx quantafeed-pqc-scan domain {report.domain} --ci</code> to CI/CD to
              catch regressions automatically.
            </span>
          </div>
        )}
      </div>

      {/* 3. INTERACTIVE COPY-PASTE STACK RECIPES */}
      <div className={`stack-recipe-panel${showRecipes ? '' : ' collapsed'}`} ref={recipePanelRef}>
        <div className="stack-recipe-head">
          <div>
            <div className="stack-recipe-kicker mono">
              <Wrench size={12} strokeWidth={1.7} />
              <span>
                {isSimple
                  ? 'DO IT YOURSELF · SETUP INSTRUCTIONS FOR YOUR SERVER OR CLOUD'
                  : 'SELF-SERVE FIX RECIPES · PICK YOUR SERVER OR CLOUD'}
              </span>
            </div>
            <div className="stack-recipe-sub">
              {isSimple ? activeRecipe.simpleSummary : activeRecipe.techSummary}
            </div>
          </div>
          {showRecipes ? (
            <span className="meta-pill">{activeRecipe.minVersion}</span>
          ) : null}
          {isSimple && (
            <button
              type="button"
              className="btn btn-xs no-print"
              aria-expanded={showRecipes}
              onClick={() => setRecipesOpen(!showRecipes)}
            >
              {showRecipes ? <ChevronUp size={12} strokeWidth={1.8} /> : <ChevronDown size={12} strokeWidth={1.8} />}
              <span>{showRecipes ? 'Hide instructions' : `Show ${activeRecipe.label} instructions`}</span>
            </button>
          )}
        </div>

        {showRecipes && (
        <>

        <div className="stack-tabs" role="tablist" aria-label="Choose infrastructure stack">
          {STACK_RECIPES.map((r) => (
            <button
              key={r.id}
              type="button"
              role="tab"
              aria-selected={selectedStack === r.id}
              className={`stack-tab-btn${selectedStack === r.id ? ' active' : ''}`}
              onClick={() => setSelectedStack(r.id)}
            >
              {r.label}
            </button>
          ))}
        </div>

        <div className="stack-code-wrap">
          <div className="stack-code-bar">
            <span className="mono" style={{ fontSize: 11, color: 'var(--diff-muted)' }}>
              {activeRecipe.label} · {report.domain}
            </span>
            <CopyButton
              text={activeRecipe.config(report.domain)}
              label="Copy Config"
              className="btn btn-xs diff-copy-btn"
            />
          </div>
          <pre className="stack-code-pre">{activeRecipe.config(report.domain)}</pre>
        </div>

        <div className="stack-verify-bar">
          <div className="stack-verify-left">
            <Terminal size={13} strokeWidth={1.7} />
            <span className="mono" style={{ fontSize: 11, fontWeight: 600 }}>
              VERIFY LIVE AFTER APPLYING:
            </span>
            <code className="mono stack-verify-cmd">{activeRecipe.verify(report.domain)}</code>
          </div>
          <CopyButton
            text={activeRecipe.verify(report.domain)}
            label="Copy Verify"
            className="btn btn-xs"
          />
        </div>
        </>
        )}
      </div>
    </section>
  );
}
