import type {
  CbomComponent,
  CbomDocument,
  ExposureReport,
  LocalAndRepoAudit,
  RemediationDiff,
  TlsEndpointResult,
} from '@quantafeed/core/browser';
import { VERDICT_META, isPqcProtected, type QuantumScoreResult } from './verdict';

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

/**
 * POSIX single-quoting for values that came from a scanned site (e.g. a JWKS URL)
 * and are pasted into a shell. Core already rejects unsafe URLs; imported reports
 * are not re-checked, so quote anyway.
 */
function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function downloadJson(filename: string, payload: unknown): void {
  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function downloadMarkdown(filename: string, content: string): void {
  const blob = new Blob([content], {
    type: 'text/markdown;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

/**
 * Generates a structured, copy-paste-ready remediation prompt for AI coding agents
 * (Claude Code, Cursor, Codex, Antigravity, Copilot) grounded in live QuantaFeed findings.
 */
export function buildAgentFixPrompt(
  report: ExposureReport,
  score: QuantumScoreResult,
  localAudit?: LocalAndRepoAudit | null,
): string {
  const allEndpoints = [report.apex, ...report.subdomains];
  const exposedEndpoints = allEndpoints.filter(
    (e) => e.verdict === 'PP_26_4956_EXPOSED' || e.verdict === 'CNSA_1_INTERIM',
  );
  const tls12FallbackHosts = allEndpoints.filter(
    (e) => isPqcProtected(e.verdict) && e.wire?.tls12Supported,
  );
  const exposedVendors = report.saasVendors.filter(
    (v) => v.verdict === 'PP_26_4956_EXPOSED',
  );
  const mergedLocal = localAudit ?? report.localAudit ?? null;

  const weakDkim = report.emailDns.dkim.filter(
    (k) => k.verdict === 'PP_26_4956_EXPOSED' || k.verdict === 'CNSA_1_INTERIM',
  );
  const dnssecExposed =
    !report.emailDns.dnssec.enabled ||
    report.emailDns.dnssec.verdict === 'PP_26_4956_EXPOSED';
  const dnssecPrimaryAlg = report.emailDns.dnssec.algorithms[0];
  const mtaStsNeedsWork = report.emailDns.mtaSts.mode !== 'enforce';
  const emailNeedsWork = dnssecExposed || mtaStsNeedsWork || weakDkim.length > 0;

  const outdatedTools =
    mergedLocal?.tools.filter(
      (t) => t.installed && (t.verdict === 'PP_26_4956_EXPOSED' || t.verdict === 'CNSA_1_INTERIM'),
    ) ?? [];
  const exposedSshKeys =
    mergedLocal?.sshKeys.filter(
      (k) =>
        k.source !== 'private_unread' &&
        (k.verdict === 'PP_26_4956_EXPOSED' || k.verdict === 'CNSA_1_INTERIM'),
    ) ?? [];

  const allWebProtected =
    allEndpoints.length > 0 && exposedEndpoints.length === 0 && isPqcProtected(report.apex.verdict);

  const lines: string[] = [
    `# Post-Quantum Cryptography ${allWebProtected ? 'Hardening' : 'Upgrade'} Task — ${report.domain}`,
    '',
  ];

  if (report.mode === 'demo') {
    lines.push(
      `> Note: Generated from the QuantaFeed offline sample report (\`${report.domain}\`). Replace \`${report.domain}\` with your real domain if using this as a template.`,
      '',
    );
  }

  lines.push(
    allWebProtected
      ? `All checked web endpoints on **${report.domain}** already negotiate post-quantum TLS 1.3 (\`X25519MLKEM768\` / \`MLKEM1024\`). You are helping close the remaining email, DNS, protocol-hardening, or local/code findings under **NSA Advisory PP-26-4956 (Dec 2, 2026)** without breaking existing users or legacy clients.`
      : `You are helping upgrade **${report.domain}** toward **IETF RFC 10024** hybrid Post-Quantum TLS 1.3 (\`X25519MLKEM768\`) and **NSA Advisory PP-26-4956 (Dec 2, 2026)** readiness without breaking existing users or legacy clients.`,
    '',
    `## Current QuantaFeed Audit Snapshot`,
    `- **Quantum Safety Score:** ${score.verified ? `${score.score}/100 (Grade ${score.grade})` : 'Unverified'}${score.verified && score.score < 90 ? ' → Target: **Grade A / A+ (90+)**' : ''}`,
    `- **Front Door (${report.apex.host}):** ${report.apex.wire?.negotiatedGroup ? `${report.apex.wire.negotiatedGroup.name} (${report.apex.wire.negotiatedGroup.hex})` : report.apex.verdict}${report.cdnIllusion.cdnDetected ? ` via ${report.cdnIllusion.cdnDetected}` : ''}`,
    `- **Web Endpoints:** ${allEndpoints.filter((e) => isPqcProtected(e.verdict)).length}/${allEndpoints.length} quantum-safe (${exposedEndpoints.length} needing upgrade)`,
    `- **TLS 1.2 Fallback:** ${report.apex.wire?.tls12Supported ? 'Allowed (keep only if legacy clients require it, otherwise plan phase-out)' : 'Disabled (TLS 1.3 enforced)'}`,
    `- **Email & DNS:** DNSSEC ${report.emailDns.dnssec.enabled ? (dnssecPrimaryAlg ? `signed (${dnssecPrimaryAlg.name}, Alg ${dnssecPrimaryAlg.id})` : 'signed') : 'unsigned'} · MTA-STS ${report.emailDns.mtaSts.mode ?? 'missing'} · ${report.emailDns.dkim.length} DKIM selector(s)${weakDkim.length > 0 ? ` (${weakDkim.length} needing rotation)` : ''}`,
    ...(report.identity ? [`- **Login Tokens (OIDC/JWKS):** ${report.identity.summary}`] : []),
    '',
  );

  if (exposedEndpoints.length > 0) {
    lines.push(`## Exposed Web Endpoints / Subdomains (${exposedEndpoints.length})`);
    for (const ep of exposedEndpoints) {
      const grp = ep.wire?.negotiatedGroup
        ? `${ep.wire.negotiatedGroup.name} (${ep.wire.negotiatedGroup.hex})`
        : ep.verdict;
      lines.push(
        `- \`${ep.host}:${ep.port}\` — currently \`${grp}\`${ep.cdnProvider ? ` (CDN: ${ep.cdnProvider})` : ' (direct/origin)'}`,
      );
    }
    lines.push('');
  } else if (tls12FallbackHosts.length > 0) {
    lines.push(`## Optional TLS 1.2 Fallback Phase-Out (${tls12FallbackHosts.length} already-PQC hosts)`);
    lines.push(
      `- Hosts still accepting TLS 1.2 alongside quantum-safe TLS 1.3: ${tls12FallbackHosts.slice(0, 8).map((e) => `\`${e.host}\``).join(', ')}`,
      '',
    );
  }

  if (emailNeedsWork) {
    lines.push(`## Email & DNS Findings`);
    for (const dk of weakDkim) {
      lines.push(
        `- **DKIM \`${dk.recordName}\`** — ${dk.keyType}${dk.keyBits ? ` ${dk.keyBits}-bit` : ''} (${dk.verdict === 'PP_26_4956_EXPOSED' ? 'rotate to RSA >= 2048-bit / 3072-bit' : 'interim — plan ML-DSA when mail providers support it'})`,
      );
    }
    if (!report.emailDns.dnssec.enabled) {
      lines.push(
        `- **DNSSEC (\`${report.domain}\`)** — unsigned; enable DNSSEC with ECDSA P-384 (Algorithm 14) or P-256 (Algorithm 13) and publish DS record at registrar.`,
      );
    } else if (report.emailDns.dnssec.verdict === 'PP_26_4956_EXPOSED') {
      lines.push(
        `- **DNSSEC (\`${report.domain}\`)** — currently signed with ${dnssecPrimaryAlg ? `${dnssecPrimaryAlg.name} (Alg ${dnssecPrimaryAlg.id})` : '256-bit ECC'}; plan rollover to ECDSA P-384 (Algorithm 14) as CNSA 1.0 interim floor.`,
      );
    }
    if (mtaStsNeedsWork) {
      lines.push(
        `- **MTA-STS (\`_mta-sts.${report.domain}\`)** — currently \`${report.emailDns.mtaSts.mode ?? 'missing'}\`; publish \`_mta-sts.${report.domain}\` TXT + \`https://mta-sts.${report.domain}/.well-known/mta-sts.txt\` in \`mode: testing\`, verify TLS-RPT, then switch to \`mode: enforce\`.`,
      );
    }
    lines.push('');
  }

  const loginIssues = (report.identity?.providers ?? []).flatMap((p) =>
    p.keys
      .filter((k) => k.leaksSecret || k.verdict === 'PP_26_4956_EXPOSED' || k.verdict === 'CNSA_1_INTERIM')
      .map((k) => ({ p, k })),
  );
  if (loginIssues.length > 0) {
    lines.push(`## Login Token Signing Keys (${loginIssues.length})`);
    for (const { p, k } of loginIssues) {
      lines.push(
        `- \`${p.jwksUri ?? p.configUrl}\` key \`${k.kid ?? '(no kid)'}\` — ${k.algorithm}${k.alg ? ` (${k.alg})` : ''}, use=${k.use}${k.leaksSecret ? ' — **PUBLISHES SECRET KEY MATERIAL: remove from JWKS and rotate now**' : ''}${p.thirdParty ? ' (third-party issuer: vendor-managed)' : ''}`,
      );
    }
    lines.push('');
  }

  if (mergedLocal && mergedLocal.codeFindings.length > 0) {
    lines.push(`## Codebase / Config Findings (${mergedLocal.codeFindings.length})`);
    for (const f of mergedLocal.codeFindings.slice(0, 15)) {
      const watchNote = f.remediation.watchOutFor ? ` — Watch out for: ${f.remediation.watchOutFor}` : '';
      lines.push(`- \`${f.file}:${f.line}\` [${f.category} / ${f.algorithm}] — ${f.message}${watchNote}`);
    }
    lines.push('');
  }

  const watchOutLines = report.priorityRemediations
    .filter((r) => Boolean(r.watchOutFor))
    .slice(0, 8)
    .map((r) => `- **${r.title}:** ${r.watchOutFor}`);
  if (watchOutLines.length > 0) {
    lines.push('## Watch Out For Before Rolling Out', ...watchOutLines, '');
  }

  if (exposedSshKeys.length > 0) {
    lines.push(`## SSH Public Keys & Config Findings (${exposedSshKeys.length})`);
    for (const k of exposedSshKeys.slice(0, 10)) {
      lines.push(
        `- \`${k.file}\` (${k.keyType}${k.bits ? ` ${k.bits}-bit` : ''}) — ${k.note}`,
      );
    }
    lines.push('');
  }

  if (outdatedTools.length > 0) {
    lines.push(`## Local / Server Toolchain Upgrades (${outdatedTools.length})`);
    for (const t of outdatedTools) {
      lines.push(
        `- \`${t.tool}\` installed \`${t.version ?? 'unknown'}\` → upgrade to \`${t.minPqcVersion}\`${t.upgradeCommand ? ` (\`${t.upgradeCommand}\`)` : ''}`,
      );
    }
    lines.push('');
  }

  if (exposedVendors.length > 0) {
    lines.push(`## Third-Party SaaS Vendors (External — Do Not Patch Locally)`);
    for (const v of exposedVendors) {
      lines.push(
        `- **${v.name}** (\`${v.operationalHost}\`) — still classical; prepare a vendor PQC roadmap inquiry instead of code changes.`,
      );
    }
    lines.push('');
  }

  // Build tailored step-by-step instructions
  const instructions: string[] = [];
  let stepNum = 1;

  if (exposedEndpoints.length > 0) {
    instructions.push(
      `${stepNum++}. **Locate infrastructure & TLS configs** in this repository (Nginx, Envoy, Caddy, HAProxy, Terraform/CloudFront/ALB, Cloudflare, Kubernetes Ingress, Dockerfiles, Go/Node TLS servers) serving ${exposedEndpoints.map((e) => `\`${e.host}\``).join(', ')}.`,
      `${stepNum++}. **Enable RFC 10024 hybrid ML-KEM key exchange (zero-downtime):**`,
      `   - Prefer \`X25519MLKEM768\` first, keeping \`X25519\` / \`secp384r1\` as fallback so older browsers and clients never break.`,
      `   - For CNSA 2.0 / government targets, also include \`SecP384r1MLKEM1024\` or \`MLKEM1024\`.`,
      `   - Verify runtime support first (OpenSSL >= 3.5, Nginx >= 1.27.3, Go >= 1.24, Caddy >= 2.10, Envoy >= 1.33, OpenSSH >= 10.0).`,
    );
  } else if (tls12FallbackHosts.length > 0) {
    instructions.push(
      `${stepNum++}. **Optional TLS 1.2 hardening:** Check client telemetry before raising minimum TLS version to \`TLS 1.3\` on ${tls12FallbackHosts.slice(0, 5).map((e) => `\`${e.host}\``).join(', ')}; if legacy clients still require TLS 1.2, restrict TLS 1.2 ciphers to ECDHE + AES-GCM / ChaCha20-Poly1305 (no CBC/RSA-KEX).`,
    );
  }

  if (mergedLocal && (mergedLocal.codeFindings.length > 0 || exposedSshKeys.length > 0)) {
    instructions.push(
      `${stepNum++}. **Patch listed code/config findings directly** in the files above (keep minimal, reviewable diffs and preserve backward compatibility where needed).`,
    );
  }

  if (emailNeedsWork) {
    instructions.push(
      `${stepNum++}. **Harden Email & DNS (IaC first, otherwise provide exact DNS/provider steps):**`,
      `   - Check if DNS/email records for \`${report.domain}\` are managed via Terraform/Cloudflare/Route53 IaC in this repo. If not managed in code, output the exact copy-paste DNS/mail-provider steps instead of searching indefinitely.`,
    );
    if (weakDkim.length > 0) {
      instructions.push(
        `   - Rotate weak DKIM selector(s): ${weakDkim.map((k) => `\`${k.recordName}\``).join(', ')} to RSA >= 2048-bit (or 3072-bit where supported by the mail provider) using dual-selector zero-downtime rollover, and verify the split TXT record reassembles cleanly.`,
      );
    }
    if (mtaStsNeedsWork) {
      instructions.push(
        `   - Roll out MTA-STS for \`${report.domain}\` (\`mode: testing\` → monitor TLS-RPT → \`mode: enforce\`).`,
      );
    }
  }

  if (loginIssues.length > 0) {
    const leaked = loginIssues.some(({ k }) => k.leaksSecret);
    const ownIssues = loginIssues.filter(({ p }) => !p.thirdParty);
    instructions.push(
      `${stepNum++}. **Rotate login-token signing keys (zero-downtime):**`,
      ...(leaked
        ? [
            `   - FIRST: remove every private/secret parameter (\`d\`, \`p\`, \`q\`, \`dp\`, \`dq\`, \`qi\`, \`k\`) from the published JWKS, rotate those keys, and revoke sessions they signed.`,
          ]
        : []),
      ...(ownIssues.length > 0
        ? [
            `   - Find where the signing keys behind ${[...new Set(ownIssues.map(({ p }) => `\`${p.jwksUri ?? p.configUrl}\``))].join(', ')} are generated or configured (identity provider settings, JWT libraries, key-rotation jobs).`,
            `   - Publish the replacement key (ES384 / PS384 with RSA >= 3072 as the CNSA 1.0 interim; JOSE ML-DSA as the end state) in the JWKS next to the old one, switch signing after relying parties refresh their key cache, then retire the old key.`,
          ]
        : []),
      ...(loginIssues.some(({ p }) => p.thirdParty)
        ? [`   - Keys on a third-party issuer are vendor-managed: draft an ML-DSA token-signing roadmap request instead of changing code.`]
        : []),
    );
  }

  instructions.push(
    `${stepNum++}. **Safety guardrails:** Never read, print, log, or commit private key files (\`id_*\` without \`.pub\`, \`*.key\`, \`-----BEGIN ... PRIVATE KEY-----\`). Keep diffs minimal and reviewable.`,
  );

  // Build exact, CDN-illusion-proof verification commands
  const verifyTargets = exposedEndpoints.length > 0 ? exposedEndpoints.slice(0, 6) : [report.apex];
  const verifyCmds: string[] = [];
  for (const ep of verifyTargets) {
    verifyCmds.push(
      `openssl s_client -connect ${ep.host}:${ep.port} -servername ${ep.host} -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -iE 'Protocol|Peer Temp Key|Server Temp Key|Group'`,
    );
  }
  if (weakDkim.length > 0) {
    verifyCmds.push(`dig TXT ${weakDkim[0]!.recordName} +short`);
  }
  if (dnssecExposed) {
    verifyCmds.push(`dig +dnssec DNSKEY ${report.domain} +short`);
  }
  if (mtaStsNeedsWork) {
    verifyCmds.push(`curl -sS https://mta-sts.${report.domain}/.well-known/mta-sts.txt`);
  }
  const jwksToVerify = [...new Set(loginIssues.map(({ p }) => p.jwksUri).filter((u): u is string => Boolean(u)))];
  for (const uri of jwksToVerify.slice(0, 2)) {
    verifyCmds.push(`curl -sS ${shellQuote(uri)} | jq '.keys[] | {kid, kty, crv, alg, use}'`);
  }
  verifyCmds.push(`npx quantafeed-pqc-scan domain ${report.domain}`);
  if (allWebProtected) {
    verifyCmds.push(`# Optional CI regression gate:\nnpx quantafeed-pqc-scan domain ${report.domain} --ci --fail-on exposed`);
  }

  instructions.push(
    `${stepNum++}. **Include live verification in your final summary** using these commands:`,
    '```bash',
    ...verifyCmds,
    '```',
  );

  lines.push(`## Instructions For You (Coding Agent)`, ...instructions);

  return lines.join('\n');
}

/**
 * Generates a tailored AI coding agent prompt for a standalone GitHub repository
 * or local machine CLI audit (Layer 2 without a paired domain scan).
 */
export function buildLocalAuditAgentPrompt(audit: LocalAndRepoAudit): string {
  const outdatedTools = audit.tools.filter(
    (t) => t.installed && (t.verdict === 'PP_26_4956_EXPOSED' || t.verdict === 'CNSA_1_INTERIM'),
  );
  const exposedSshKeys = audit.sshKeys.filter(
    (k) =>
      k.source !== 'private_unread' &&
      (k.verdict === 'PP_26_4956_EXPOSED' || k.verdict === 'CNSA_1_INTERIM'),
  );

  const lines: string[] = [
    `# Post-Quantum Cryptography Repo & Key Upgrade Task — ${audit.targetLabel}`,
    '',
    `You are upgrading **${audit.targetLabel}** for **IETF RFC 10024** hybrid Post-Quantum TLS 1.3 and **NSA Advisory PP-26-4956 (Dec 2, 2026)** readiness.`,
    `- **Files scanned:** ${audit.filesScanned} · **Code findings:** ${audit.codeFindings.length} · **SSH entries:** ${audit.sshKeys.length}`,
    '',
  ];

  if (audit.codeFindings.length > 0) {
    lines.push(`## Codebase & Config Findings (${audit.codeFindings.length})`);
    for (const f of audit.codeFindings.slice(0, 20)) {
      const watchNote = f.remediation.watchOutFor ? ` — Watch out for: ${f.remediation.watchOutFor}` : '';
      lines.push(`- \`${f.file}:${f.line}\` [${f.category} / ${f.algorithm}] — ${f.message}${watchNote}`);
    }
    lines.push('');
  }

  const hwLimits = (audit.hardware ?? []).filter((h) => h.detected && h.status === 'limited');
  if (hwLimits.length > 0) {
    lines.push(`## Hardware Compatibility Notes (${hwLimits.length})`);
    for (const h of hwLimits) {
      lines.push(`- **${h.label}:** ${h.summary}${h.watchOutFor ? ` Watch out for: ${h.watchOutFor}` : ''}`);
    }
    lines.push('');
  }

  if (exposedSshKeys.length > 0) {
    lines.push(`## SSH Public Key & Config Findings (${exposedSshKeys.length})`);
    for (const k of exposedSshKeys.slice(0, 10)) {
      lines.push(`- \`${k.file}\` (${k.keyType}${k.bits ? ` ${k.bits}-bit` : ''}) — ${k.note}`);
    }
    lines.push('');
  }

  if (outdatedTools.length > 0) {
    lines.push(`## Toolchain Upgrades (${outdatedTools.length})`);
    for (const t of outdatedTools) {
      lines.push(
        `- \`${t.tool}\` installed \`${t.version ?? 'unknown'}\` → \`${t.minPqcVersion}\`${t.upgradeCommand ? ` (\`${t.upgradeCommand}\`)` : ''}`,
      );
    }
    lines.push('');
  }

  lines.push(
    `## Instructions For You (Coding Agent)`,
    `1. Open each file listed above and apply minimal, zero-downtime post-quantum upgrades (prefer \`X25519MLKEM768\` with \`X25519:secp384r1\` fallback for TLS; \`ES384\` for interim JWT signing; \`PresharedKey\` for WireGuard peers; \`mlkem768x25519-sha256\` in SSH configs).`,
    `2. **Safety guardrails:** Never read, print, log, or commit private key files (\`id_*\` without \`.pub\`, \`*.key\`, \`-----BEGIN ... PRIVATE KEY-----\`).`,
    `3. Run tests / config validation (e.g. \`nginx -t\`, \`terraform validate\`, unit tests) and re-verify offline with:`,
    '```bash',
    `npx quantafeed-pqc-scan`,
    '```',
  );

  return lines.join('\n');
}

export function buildSingleFindingAgentPrompt(
  targetLabel: string,
  item: RemediationDiff,
  allItems?: RemediationDiff[],
  targets?: string[],
): string {
  const cleanTarget = targetLabel.trim() || 'this project';
  const hay = `${item.stack} ${item.title} ${item.summary}`.toLowerCase();
  const isDnsOrEmail = /dkim|dnssec|mta-sts|dane|dmarc|spf|dns|email/.test(hay);
  const isSsh = /ssh|authorized_keys|kexalgorithms/.test(hay);
  const itemsList = allItems && allItems.length > 1 ? allItems : [item];

  const parts: string[] = [
    `Fix this Post-Quantum Cryptography finding for **${cleanTarget}** (NSA PP-26-4956 / IETF RFC 10024):`,
    '',
    `- **Issue:** ${item.title}`,
    `- **Stack:** ${item.stack} (${item.nsaClause})`,
    `- **Details:** ${item.summary}`,
    ...(item.watchOutFor ? [`- **Watch out for:** ${item.watchOutFor}`] : []),
  ];

  if (targets && targets.length > 1) {
    parts.push(`- **Affected targets (${targets.length}):** ${targets.map((t) => `\`${t}\``).join(', ')}`);
  } else if (itemsList.length > 1) {
    parts.push(
      `- **All affected items (${itemsList.length}):**`,
      ...itemsList.slice(0, 12).map((sub) => `  - ${sub.title}`),
    );
  }

  if (item.before) {
    parts.push('', 'Current / Vulnerable pattern:', '```', item.before, '```');
  }
  if (item.after) {
    parts.push('', 'Recommended zero-downtime replacement:', '```', item.after, '```');
  }
  if (item.command) {
    parts.push('', 'Suggested command / check:', '```bash', item.command, '```');
  }

  if (isDnsOrEmail) {
    parts.push(
      '',
      'First check if DNS or email provider settings are managed as IaC (Terraform, Cloudflare, Route53, Pulumi) in this repo. If so, prepare the minimal diff; if managed externally, give me the exact step-by-step DNS/mail-provider changes (zero-downtime dual-selector rollover for DKIM, `testing` → `enforce` for MTA-STS) plus the `dig` / `curl` verification command. Never read or print private keys.',
    );
  } else if (isSsh) {
    parts.push(
      '',
      'Update the SSH config or key-generation workflow to prefer OpenSSH 10.0+ `mlkem768x25519-sha256` key exchange (and RSA-4096 / ECDSA P-384 interim keys until ML-DSA SSH keys are widely supported). Never read, print, or modify private key contents (`~/.ssh/id_*` without `.pub`). Give me the `ssh -G` or `npx quantafeed-pqc-scan` command to verify.',
    );
  } else {
    parts.push(
      '',
      'Search this repo for matching configs/code across all affected targets, apply the safest minimal fix without breaking legacy clients or touching private key files, and give me the exact verification command (`openssl s_client` on each updated host, config test, or `npx quantafeed-pqc-scan`) to confirm it worked.',
    );
  }

  return parts.join('\n');
}

export function buildBadgeMarkdown(domain: string, origin: string): string {
  const safe = encodeURIComponent(domain);
  return `[![quantafeed PQC Status](${origin}/badge/${safe}.svg)](${origin}/report/${safe})`;
}

export function buildBadgeHtml(domain: string, origin: string): string {
  const safe = encodeURIComponent(domain);
  return `<a href="${origin}/report/${safe}"><img src="${origin}/badge/${safe}.svg" alt="quantafeed PQC status for ${domain}" /></a>`;
}

export function buildSlackSummary(
  report: ExposureReport,
  localAudit?: LocalAndRepoAudit | null,
): string {
  const edgeMeta = VERDICT_META[report.cdnIllusion.edgeVerdict];
  const surfMeta = VERDICT_META[report.cdnIllusion.surfaceVerdict];
  const allSubs = [report.apex, ...report.subdomains];
  const pqcSubs = allSubs.filter((e) => isPqcProtected(e.verdict)).length;
  const pqcVendors = report.saasVendors.filter((v) => isPqcProtected(v.verdict)).length;

  const lines: string[] = [
    `*quantafeed Post-Quantum Audit — \`${report.domain}\`* (NSA PP-26-4956 · ${report.cnsa2DaysRemaining}d to CNSA 2.0 Jan 2027)`,
    `• *Front Door / Edge:* ${edgeMeta.label}${report.apex.wire?.negotiatedGroup ? ` (\`${report.apex.wire.negotiatedGroup.name}\` ${report.apex.wire.negotiatedGroup.hex})` : ''}${report.cdnIllusion.cdnDetected ? ` via ${report.cdnIllusion.cdnDetected}` : ''}`,
    `• *Full Company Surface:* ${surfMeta.label}${report.cdnIllusion.hasIllusion ? ' — *CDN Illusion Detected*' : ''}`,
    `• *Endpoints:* ${pqcSubs}/${allSubs.length} quantum-safe (${report.cdnIllusion.exposedEndpoints} exposed)`,
    `• *Email & DNSSEC:* ${VERDICT_META[report.emailDns.verdict].label} (DNSSEC ${report.emailDns.dnssec.enabled ? 'enabled' : 'disabled'}, MTA-STS ${report.emailDns.mtaSts.mode ?? 'missing'})`,
    `• *SaaS Vendors:* ${pqcVendors}/${report.saasVendors.length} quantum-safe (${report.cdnIllusion.exposedVendors} exposed)`,
    ...(report.identity && report.identity.providers.length > 0
      ? [`• *Login Tokens:* ${VERDICT_META[report.identity.verdict].label} — ${report.identity.summary}`]
      : []),
  ];

  const mergedLocal = localAudit ?? report.localAudit;
  if (mergedLocal) {
    lines.push(
      `• *Local & Repo (Layer 2):* ${VERDICT_META[mergedLocal.verdict].label} (${mergedLocal.tools.length} tools · ${mergedLocal.sshKeys.length} SSH keys · ${mergedLocal.codeFindings.length} code findings)`,
    );
  }

  if (report.priorityRemediations.length > 0) {
    lines.push('', '*Fix First:*');
    for (const rem of report.priorityRemediations.slice(0, 3)) {
      lines.push(`1. [${rem.stack}] ${rem.title} — _${rem.nsaClause}_`);
    }
  }

  return lines.join('\n');
}

function endpointToCbomComponents(ep: TlsEndpointResult, idx: number): CbomComponent[] {
  const comps: CbomComponent[] = [];
  const baseRef = `tls-${ep.role}-${idx}-${ep.host.replace(/[^a-zA-Z0-9.-]/g, '_')}`;

  comps.push({
    type: 'cryptographic-asset',
    'bom-ref': baseRef,
    name: `${ep.host}:${ep.port}`,
    description: ep.summary,
    cryptoProperties: {
      assetType: 'protocol',
      protocolProperties: {
        type: 'tls',
        version: ep.wire?.negotiatedVersion ?? 'unknown',
        cipherSuites: ep.wire?.negotiatedCipher
          ? [{ name: ep.wire.negotiatedCipher }]
          : undefined,
      },
    },
    properties: [
      { name: 'quantafeed:role', value: ep.role },
      { name: 'quantafeed:verdict', value: ep.verdict },
      ...(ep.wire?.negotiatedGroup
        ? [
            { name: 'quantafeed:tls:group', value: ep.wire.negotiatedGroup.name },
            { name: 'quantafeed:tls:groupHex', value: ep.wire.negotiatedGroup.hex },
          ]
        : []),
      ...(ep.cdnProvider ? [{ name: 'quantafeed:cdn', value: ep.cdnProvider }] : []),
    ],
  });

  if (ep.wire?.negotiatedGroup) {
    const g = ep.wire.negotiatedGroup;
    comps.push({
      type: 'cryptographic-asset',
      'bom-ref': `${baseRef}-kex`,
      name: g.name,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: g.pqc ? 'kem' : 'key-agree',
          parameterSetIdentifier: g.hex,
          nistQuantumSecurityLevel:
            g.category === 'cnsa2_pure' || g.category === 'cnsa2_hybrid'
              ? 5
              : g.pqc
                ? 3
                : 0,
        },
      },
    });
  }

  if (ep.cert?.leaf) {
    const leaf = ep.cert.leaf;
    comps.push({
      type: 'cryptographic-asset',
      'bom-ref': `${baseRef}-cert`,
      name: `X.509 Leaf (${ep.host})`,
      cryptoProperties: {
        assetType: 'certificate',
        certificateProperties: {
          subjectName: leaf.subject,
          issuerName: leaf.issuer,
          notValidBefore: leaf.validFrom,
          notValidAfter: leaf.validTo,
        },
      },
      properties: [
        { name: 'quantafeed:cert:keyAlgorithm', value: leaf.keyAlgorithm },
        { name: 'quantafeed:cert:keyBits', value: String(leaf.keyBits) },
        { name: 'quantafeed:cert:signatureAlgorithm', value: leaf.signatureAlgorithm },
        { name: 'quantafeed:verdict', value: leaf.verdict },
      ],
    });
  }

  return comps;
}

/**
 * Generates a valid CycloneDX 1.6 Cryptography Bill of Materials (CBOM)
 * 100% locally in the browser, including any merged Layer 2 findings.
 */
export function buildCycloneDxCbom(
  report: ExposureReport,
  localAudit?: LocalAndRepoAudit | null,
): CbomDocument {
  const components: CbomComponent[] = [];
  const allEndpoints = [report.apex, ...report.subdomains];
  allEndpoints.forEach((ep, i) => {
    components.push(...endpointToCbomComponents(ep, i));
  });

  report.saasVendors.forEach((vendor, i) => {
    components.push({
      type: 'service',
      'bom-ref': `saas-${vendor.id}-${i}`,
      name: `${vendor.name} (${vendor.operationalHost})`,
      description: `Detected via ${vendor.detectedVia.join(', ')}`,
      properties: [
        { name: 'quantafeed:category', value: vendor.category },
        { name: 'quantafeed:verdict', value: vendor.verdict },
        ...(vendor.tlsResult.wire?.negotiatedGroup
          ? [{ name: 'quantafeed:tls:group', value: vendor.tlsResult.wire.negotiatedGroup.name }]
          : []),
      ],
    });
  });

  report.emailDns.dkim.forEach((dk, i) => {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `dkim-${dk.selector}-${i}`,
      name: `DKIM ${dk.recordName}`,
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'public-key',
          state: 'active',
          size: dk.keyBits,
          format: 'DNS-TXT-SPKI',
        },
      },
      properties: [
        { name: 'quantafeed:keyType', value: dk.keyType },
        { name: 'quantafeed:verdict', value: dk.verdict },
      ],
    });
  });

  (report.identity?.providers ?? []).forEach((p, pi) => {
    p.keys.forEach((k, ki) => {
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': `jwks-${pi}-${ki}`,
        name: `JWKS ${k.kid ?? `key-${ki + 1}`} (${k.algorithm})`,
        description: k.note,
        cryptoProperties: {
          assetType: 'related-crypto-material',
          relatedCryptoMaterialProperties: {
            type: k.leaksSecret ? 'private-key' : 'public-key',
            state: k.leaksSecret ? 'compromised' : 'active',
            size: k.keyBits,
            format: 'JWK',
          },
        },
        properties: [
          { name: 'quantafeed:issuer', value: p.issuer },
          { name: 'quantafeed:use', value: k.use },
          { name: 'quantafeed:verdict', value: k.verdict },
        ],
      });
    });
  });

  const mergedLocal = localAudit ?? report.localAudit;
  if (mergedLocal) {
    mergedLocal.sshKeys.forEach((k, i) => {
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': `ssh-key-${i}`,
        name: `${k.file} (${k.keyType})`,
        cryptoProperties: {
          assetType: 'related-crypto-material',
          relatedCryptoMaterialProperties: {
            type: 'public-key',
            state: 'active',
            size: k.bits,
            format: 'OpenSSH',
          },
        },
        properties: [
          { name: 'quantafeed:source', value: k.source },
          { name: 'quantafeed:verdict', value: k.verdict },
        ],
      });
    });

    mergedLocal.codeFindings.forEach((cf, i) => {
      components.push({
        type: 'file',
        'bom-ref': `code-finding-${i}`,
        name: `${cf.file}:${cf.line}`,
        description: cf.message,
        properties: [
          { name: 'quantafeed:category', value: cf.category },
          { name: 'quantafeed:algorithm', value: cf.algorithm },
          { name: 'quantafeed:verdict', value: cf.verdict },
          { name: 'quantafeed:clock', value: cf.clock },
        ],
      });
    });
  }

  const serialUuid =
    typeof crypto !== 'undefined' && 'randomUUID' in crypto
      ? crypto.randomUUID()
      : `${Date.now().toString(16)}-4000-8000-000000000000`;

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'quantafeed',
            version: '0.1.0',
            description: 'Post-Quantum Cryptography & NSA PP-26-4956 Exposure Scanner',
          },
        ],
      },
      component: {
        type: 'organization',
        name: report.domain,
        'bom-ref': `org-${report.domain}`,
        description: report.cdnIllusion.headline,
      },
      properties: [
        { name: 'quantafeed:advisory', value: 'NSA PP-26-4956 (2026-12-02)' },
        { name: 'quantafeed:overallVerdict', value: report.overallVerdict },
        { name: 'quantafeed:edgeVerdict', value: report.cdnIllusion.edgeVerdict },
        { name: 'quantafeed:surfaceVerdict', value: report.cdnIllusion.surfaceVerdict },
      ],
    },
    components,
  };
}
