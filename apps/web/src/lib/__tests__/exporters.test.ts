import { describe, expect, it } from 'vitest';
import { getDemoReport } from '@quantafeed/core';
import {
  buildAgentFixPrompt,
  buildLocalAuditAgentPrompt,
  buildSingleFindingAgentPrompt,
} from '../exporters';
import { computeQuantumScore } from '../verdict';

describe('AI coding agent fix prompts', () => {
  it('builds a complete, CDN-illusion-proof prompt for an exposed full-stack report (acme.example)', () => {
    const report = getDemoReport('acme');
    const score = computeQuantumScore(
      report.apex,
      report.subdomains,
      report.emailDns,
      report.saasVendors,
      report.localAudit ?? null,
    );

    const prompt = buildAgentFixPrompt(report, score, report.localAudit ?? null);

    // Flags sample report clearly
    expect(prompt).toContain('offline sample report');
    // Lists exposed subdomains AND verifies them individually (never apex-only)
    expect(prompt).toContain('`auth.acme.example:443`');
    expect(prompt).toContain('`api.acme.example:443`');
    expect(prompt).toContain('openssl s_client -connect auth.acme.example:443 -servername auth.acme.example');
    expect(prompt).toContain('openssl s_client -connect api.acme.example:443 -servername api.acme.example');
    // Includes exact weak DKIM selector, DNSSEC P-256 rollover, and MTA-STS
    expect(prompt).toContain('s1._domainkey.acme.example');
    expect(prompt).toContain('ECDSA P-384 (Algorithm 14)');
    expect(prompt).toContain('_mta-sts.acme.example');
    // Includes Layer 2 code findings AND SSH keys
    expect(prompt).toContain('## Codebase / Config Findings');
    expect(prompt).toContain('## SSH Public Keys & Config Findings');
    // Uses valid CLI verify command
    expect(prompt).toContain('npx quantafeed-pqc-scan domain acme.example');
    expect(prompt).not.toContain('--local');
  });

  it('lists outdated login-token signing keys with a rotation step and JWKS check (acme.example)', () => {
    const report = getDemoReport('acme');
    const score = computeQuantumScore(
      report.apex,
      report.subdomains,
      report.emailDns,
      report.saasVendors,
      report.localAudit ?? null,
    );

    const prompt = buildAgentFixPrompt(report, score, report.localAudit ?? null);

    expect(prompt).toContain('- **Login Tokens (OIDC/JWKS):**');
    expect(prompt).toContain('## Login Token Signing Keys (2)');
    expect(prompt).toContain('key `acme-2026-06` — ECDSA P-256 (ES256)');
    expect(prompt).toContain('**Rotate login-token signing keys (zero-downtime):**');
    expect(prompt).toContain("curl -sS 'https://auth.acme.example/oauth2/jwks' | jq");
    // No secret leaks in the sample: the take-down step must not appear
    expect(prompt).not.toContain('remove every private/secret parameter');
  });

  it('pivots cleanly to hardening mode when all checked web endpoints are already quantum-safe', () => {
    const report = getDemoReport('cloudflare');
    const score = computeQuantumScore(
      report.apex,
      report.subdomains,
      report.emailDns,
      report.saasVendors,
      null,
    );

    const prompt = buildAgentFixPrompt(report, score, null);

    expect(prompt).toContain('Hardening Task — cloudflare.com');
    expect(prompt).toContain('All checked web endpoints on **cloudflare.com** already negotiate post-quantum TLS 1.3');
    expect(prompt).not.toContain('Enable RFC 10024 hybrid ML-KEM key exchange');
    expect(prompt).toContain('--ci --fail-on exposed');
  });

  it('builds a standalone repo/local audit prompt with code, SSH, tool findings and private-key guardrails', () => {
    const report = getDemoReport('acme');
    const audit = report.localAudit!;
    const prompt = buildLocalAuditAgentPrompt(audit);

    expect(prompt).toContain(`Upgrade Task — ${audit.targetLabel}`);
    expect(prompt).toContain('## Codebase & Config Findings');
    expect(prompt).toContain('## SSH Public Key & Config Findings');
    expect(prompt).toContain('Never read, print, log, or commit private key files');
    expect(prompt).toContain('npx quantafeed-pqc-scan');
    expect(prompt).not.toContain('--local');
  });

  it('preserves all grouped targets and adapts instructions by stack in buildSingleFindingAgentPrompt', () => {
    const dkimPrompt = buildSingleFindingAgentPrompt(
      'cloudflare.com',
      {
        id: 'dkim-k1',
        title: 'Rotate RSA-1024 DKIM selector "k1"',
        stack: 'DNS / DKIM',
        verdict: 'PP_26_4956_EXPOSED',
        severity: 'high',
        clock: 'immediate_ecc256',
        nsaClause: 'NSA PP-26-4956 Action 4',
        summary: 'DKIM selector k1 uses RSA-1024.',
      },
      undefined,
      ['key k1', 'key mandrill'],
    );

    expect(dkimPrompt).toContain('**cloudflare.com**');
    expect(dkimPrompt).toContain('`key k1`, `key mandrill`');
    expect(dkimPrompt).toContain('if managed externally');
    expect(dkimPrompt).not.toContain('your-site.com');

    const sshPrompt = buildSingleFindingAgentPrompt('@torvalds', {
      id: 'ssh-ed25519',
      title: 'Enable OpenSSH 10 ML-KEM KEX',
      stack: 'OpenSSH',
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'medium',
      clock: 'hndl_kex',
      nsaClause: 'NSA PP-26-4956 Action 5',
      summary: 'Prefer mlkem768x25519-sha256.',
    });

    expect(sshPrompt).toContain('**@torvalds**');
    expect(sshPrompt).toContain('mlkem768x25519-sha256');
    expect(sshPrompt).toContain('ssh -G');
  });
});
