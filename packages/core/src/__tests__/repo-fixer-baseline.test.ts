import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  applyRepoFixPlan,
  buildGithubActionWorkflowYaml,
  compareRepoAgainstBaseline,
  createRepoBaseline,
  fingerprintCodeFinding,
  planLocalRepoFixes,
  planRepoFixes,
  scanFileEntries,
  type FileEntry,
  type LocalAndRepoAudit,
  type RepoFixPlan,
} from '../index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CORE_SRC = path.resolve(__dirname, '..');

function makeAuditFromEntries(entries: FileEntry[]): LocalAndRepoAudit {
  const { findings, filesScanned } = scanFileEntries(entries);
  return {
    scannedAt: '2026-12-05T12:00:00.000Z',
    targetLabel: 'test-repo',
    source: 'cli_local',
    privacyGuarantee: 'Offline · Zero telemetry · Private keys NEVER read',
    tools: [],
    sshKeys: [],
    codeFindings: findings,
    filesScanned,
    verdict: findings.some((f) => f.category !== 'compatibility' && f.verdict === 'PP_26_4956_EXPOSED')
      ? 'PP_26_4956_EXPOSED'
      : 'RFC_10024_HYBRID',
  };
}

describe('Zero-Trust Browser Purity for Auto-Fix Planner & Repo Baseline', () => {
  it('contains ZERO node: imports or Buffer references in repo-fixer.ts and repo-baseline.ts', async () => {
    for (const rel of ['scanners/repo-fixer.ts', 'scanners/repo-baseline.ts', 'browser.ts']) {
      const src = await fs.readFile(path.join(CORE_SRC, rel), 'utf8');
      expect(src, `${rel} must not import node: modules`).not.toMatch(/from\s+['"]node:/);
      expect(src, `${rel} must not use Node Buffer`).not.toMatch(/\bBuffer\b/);
    }
  });
});

describe('Dependency-Aware Repo Auto-Fix Planner', () => {
  it('holds back X25519MLKEM768 when Dockerfile pins ubuntu:24.04 (OpenSSL < 3.5), while applying safe edits', () => {
    const entries: FileEntry[] = [
      {
        path: 'Dockerfile',
        content: 'FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y nginx\n',
      },
      {
        path: 'nginx.conf',
        content: [
          'server {',
          '  ssl_protocols TLSv1.2;',
          '  ssl_ecdh_curve prime256v1;',
          '  large_client_header_buffers 4 4k;',
          '}',
          '',
        ].join('\n'),
      },
    ];

    const { findings } = scanFileEntries(entries);
    const plan = planRepoFixes(entries, findings);

    expect(plan.environment.hasLegacyOpensslBase).toBe(true);
    expect(plan.environment.dockerBaseImages[0]?.supportsOpenssl35).toBe(false);

    const ecdhEdit = plan.edits.find((e) => e.findingId === 'nginx-ecdh-no-pq');
    expect(ecdhEdit?.status).toBe('held_dependency');
    expect(ecdhEdit?.dependsOn).toContain('Dockerfile');

    // nginx-legacy-tls still upgrades safely to TLSv1.3 WITHOUT injecting X25519MLKEM768
    const tlsEdit = plan.edits.find((e) => e.findingId === 'nginx-legacy-tls');
    expect(tlsEdit?.status).toBe('ready');
    expect(tlsEdit?.afterLine).toBe('  ssl_protocols TLSv1.3;');

    // Non-OpenSSL-dependent header buffer widening stays ready
    const bufEdit = plan.edits.find((e) => e.findingId === 'compat-nginx-small-header-buffer');
    expect(bufEdit?.status).toBe('ready');
    expect(bufEdit?.afterLine).toBe('  large_client_header_buffers 4 16k;');
  });

  it('unlocks nginx ML-KEM patch when legacy Dockerfile is upgraded together via --include-coordinated', () => {
    const entries: FileEntry[] = [
      {
        path: 'Dockerfile',
        content: 'FROM nginx:1.25\nCOPY nginx.conf /etc/nginx/nginx.conf\n',
      },
      {
        path: 'nginx.conf',
        content: 'server {\n  ssl_ecdh_curve prime256v1;\n}\n',
      },
    ];

    const { findings } = scanFileEntries(entries);

    // Default run: Dockerfile skipped for coordination, so nginx curve is held back
    const defaultPlan = planRepoFixes(entries, findings, { includeCoordinated: false });
    expect(defaultPlan.edits.find((e) => e.findingId === 'docker-outdated-tls-base')?.status).toBe(
      'skipped_coordination',
    );
    expect(defaultPlan.edits.find((e) => e.findingId === 'nginx-ecdh-no-pq')?.status).toBe(
      'held_dependency',
    );

    // Coordinated run: both Dockerfile and nginx.conf unlock together cleanly
    const coordinatedPlan = planRepoFixes(entries, findings, { includeCoordinated: true });
    expect(coordinatedPlan.edits.find((e) => e.findingId === 'docker-outdated-tls-base')?.status).toBe(
      'ready',
    );
    expect(coordinatedPlan.edits.find((e) => e.findingId === 'nginx-ecdh-no-pq')?.status).toBe(
      'ready',
    );
    expect(coordinatedPlan.filesToModify).toContain('Dockerfile');
    expect(coordinatedPlan.filesToModify).toContain('nginx.conf');
  });

  it('holds back sshd_config mlkem768x25519 when local OpenSSH < 9.9 unless --force-unsafe is passed', () => {
    const entries: FileEntry[] = [
      {
        path: 'sshd_config',
        content: 'Port 22\nKexAlgorithms curve25519-sha256\n',
      },
    ];
    const { findings } = scanFileEntries(entries);

    const heldPlan = planRepoFixes(entries, findings, {
      localTools: [
        {
          tool: 'ssh',
          installed: true,
          version: '8.9p1',
          minPqcVersion: '9.9',
          verdict: 'PP_26_4956_EXPOSED',
          note: 'OpenSSH 8.9p1',
        },
      ],
    });
    expect(heldPlan.edits.find((e) => e.findingId === 'ssh-config-legacy-kex')?.status).toBe(
      'held_dependency',
    );

    const forcedPlan = planRepoFixes(entries, findings, {
      forceUnsafe: true,
      localTools: [
        {
          tool: 'ssh',
          installed: true,
          version: '8.9p1',
          minPqcVersion: '9.9',
          verdict: 'PP_26_4956_EXPOSED',
          note: 'OpenSSH 8.9p1',
        },
      ],
    });
    expect(forcedPlan.edits.find((e) => e.findingId === 'ssh-config-legacy-kex')?.status).toBe(
      'ready',
    );
  });
});

describe('Filesystem Auto-Fix Applier, git apply Compatibility & Safety Guards', () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    for (const dir of tempDirs.splice(0)) {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it('produces git-apply-valid unified diffs, applies safe edits preserving indentation, and never touches private keys', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'quantafeed-fix-'));
    tempDirs.push(tmpDir);

    const fakeKeyContent = [
      '-----BEGIN PRIVATE KEY-----',
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtestkeyonly',
      '-----END PRIVATE KEY-----',
      '',
    ].join('\n');

    await fs.writeFile(path.join(tmpDir, 'Dockerfile'), 'FROM alpine:3.22\n', 'utf8');
    await fs.writeFile(
      path.join(tmpDir, 'nginx.conf'),
      [
        'server {',
        '  listen 443 ssl;',
        '  ssl_protocols TLSv1.2;',
        '  ssl_ecdh_curve prime256v1;',
        '  large_client_header_buffers 4 4k;',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );
    await fs.writeFile(
      path.join(tmpDir, 'main.tf'),
      [
        'resource "aws_lb_listener" "https" {',
        '  ssl_policy = "ELBSecurityPolicy-2016-08"',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );
    await fs.writeFile(path.join(tmpDir, 'leaked.pem'), fakeKeyContent, 'utf8');

    // Initialize git repo so `git apply --check` verifies exact unified diff validity
    execFileSync('git', ['init', '-q'], { cwd: tmpDir });

    const plan = await planLocalRepoFixes(tmpDir, { skipTools: true });
    expect(plan.readyCount).toBeGreaterThanOrEqual(4);
    expect(plan.manualCount).toBeGreaterThanOrEqual(1);
    expect(plan.unifiedDiff).toContain('--- a/nginx.conf');
    expect(plan.unifiedDiff).toContain('+++ b/nginx.conf');

    const patchPath = path.join(tmpDir, 'fix.patch');
    await fs.writeFile(patchPath, `${plan.unifiedDiff}\n`, 'utf8');
    // Must exit 0 cleanly with git apply --check!
    execFileSync('git', ['apply', '--check', patchPath], { cwd: tmpDir });

    const applied = await applyRepoFixPlan(tmpDir, plan);
    expect(applied.appliedFiles).toContain('nginx.conf');
    expect(applied.appliedFiles).toContain('main.tf');
    expect(applied.appliedFiles).not.toContain('leaked.pem');
    expect(applied.verificationHints.some((h) => h.includes('nginx -t'))).toBe(true);
    expect(applied.verificationHints.some((h) => h.includes('terraform validate'))).toBe(true);

    const updatedNginx = await fs.readFile(path.join(tmpDir, 'nginx.conf'), 'utf8');
    expect(updatedNginx).toContain('  ssl_protocols TLSv1.3;');
    expect(updatedNginx).toContain('  ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;');
    expect(updatedNginx).toContain('  large_client_header_buffers 4 16k;');
    // Ensure we did NOT emit duplicate ssl_ecdh_curve directives
    expect(updatedNginx.match(/ssl_ecdh_curve/g)?.length).toBe(1);

    // Private key file must be completely untouched byte-for-byte
    expect(await fs.readFile(path.join(tmpDir, 'leaked.pem'), 'utf8')).toBe(fakeKeyContent);
  });

  it('blocks path-traversal targets and private-key files even inside a crafted plan', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'quantafeed-guard-'));
    tempDirs.push(tmpDir);
    const outsideFile = path.join(os.tmpdir(), `quantafeed-outside-${Date.now()}.txt`);
    tempDirs.push(outsideFile);
    await fs.writeFile(outsideFile, 'original\n', 'utf8');

    const craftedPlan: RepoFixPlan = {
      plannedAt: new Date().toISOString(),
      targetLabel: 'guard',
      totalFindings: 1,
      readyCount: 1,
      heldCount: 0,
      coordinatedSkippedCount: 0,
      manualCount: 0,
      environment: {
        dockerBaseImages: [],
        hasLegacyOpensslBase: false,
        hasUpgradeableDockerBase: false,
      },
      edits: [
        {
          findingId: 'crafted',
          remediationId: 'crafted',
          file: `../${path.basename(outsideFile)}`,
          line: 1,
          category: 'nginx',
          algorithm: 'TLSv1.2',
          title: 'Crafted',
          safetyTier: 'safe',
          status: 'ready',
          beforeLine: 'original',
          afterLine: 'pwned',
        },
      ],
      filesToModify: [],
      unifiedDiff: '',
    };

    const res = await applyRepoFixPlan(tmpDir, craftedPlan);
    expect(res.appliedEdits).toBe(0);
    expect(res.appliedFiles).toEqual([]);
    expect(await fs.readFile(outsideFile, 'utf8')).toBe('original\n');
  });
});

describe('Line-Number-Independent CI Baseline & Regression Gate', () => {
  it('ignores line shifts, allows non-blocking compatibility advisories, fails on new exposed findings, and celebrates resolved debt', () => {
    const initialEntries: FileEntry[] = [
      {
        path: 'nginx.conf',
        content: 'server {\n  ssl_protocols TLSv1.2;\n}\n',
      },
      {
        path: 'main.tf',
        content: 'resource "aws_lb_listener" "h" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n',
      },
    ];
    const initialAudit = makeAuditFromEntries(initialEntries);
    const baseline = createRepoBaseline(initialAudit);
    expect(baseline.version).toBe(1);
    expect(baseline.entries.length).toBeGreaterThanOrEqual(2);

    // 1. Shift nginx.conf down by 10 lines -> fingerprints must remain identical, CI gate PASSES
    const shiftedEntries: FileEntry[] = [
      {
        path: 'nginx.conf',
        content: `${'# comment\n'.repeat(10)}server {\n  ssl_protocols TLSv1.2;\n}\n`,
      },
      initialEntries[1]!,
    ];
    const shiftedComp = compareRepoAgainstBaseline(
      makeAuditFromEntries(shiftedEntries),
      baseline,
      'exposed',
    );
    expect(shiftedComp.passesCiGate).toBe(true);
    expect(shiftedComp.newBlockingFindings).toHaveLength(0);
    expect(shiftedComp.knownDebtCount).toBe(baseline.entries.length);

    // Confirm fingerprint stability explicitly
    const fp1 = fingerprintCodeFinding(initialAudit.codeFindings[0]!);
    const fp2 = fingerprintCodeFinding({
      ...initialAudit.codeFindings[0]!,
      snippet: `   ${initialAudit.codeFindings[0]!.snippet}   `,
    });
    expect(fp1).toBe(fp2);

    // 2. Add a brand-new compatibility advisory (DB VARCHAR(255)) -> NON-BLOCKING, CI still PASSES
    const compatEntries: FileEntry[] = [
      ...shiftedEntries,
      {
        path: 'migrations/001.sql',
        content: 'CREATE TABLE certs (signature VARCHAR(255));\n',
      },
    ];
    const compatComp = compareRepoAgainstBaseline(
      makeAuditFromEntries(compatEntries),
      baseline,
      'exposed',
    );
    expect(compatComp.passesCiGate).toBe(true);
    expect(compatComp.newBlockingFindings).toHaveLength(0);
    expect(compatComp.newCompatibilityFindings.length).toBeGreaterThanOrEqual(1);

    // 3a. Add a new CNSA_1_INTERIM RS256 signer -> passes --fail-on exposed, fails --fail-on interim
    const interimEntries: FileEntry[] = [
      ...compatEntries,
      {
        path: 'src/legacy-jwt.ts',
        content: "export const token = jwt.sign(payload, key, { algorithm: 'RS256' });\n",
      },
    ];
    expect(
      compareRepoAgainstBaseline(makeAuditFromEntries(interimEntries), baseline, 'exposed')
        .passesCiGate,
    ).toBe(true);
    expect(
      compareRepoAgainstBaseline(makeAuditFromEntries(interimEntries), baseline, 'interim')
        .passesCiGate,
    ).toBe(false);

    // 3b. Add a brand-new PP_26_4956_EXPOSED ES256 JWT signer -> CI FAILS on --fail-on exposed
    const regressedEntries: FileEntry[] = [
      ...compatEntries,
      {
        path: 'src/auth.ts',
        content: "export const token = jwt.sign(payload, key, { algorithm: 'ES256' });\n",
      },
    ];
    const regressedComp = compareRepoAgainstBaseline(
      makeAuditFromEntries(regressedEntries),
      baseline,
      'exposed',
    );
    expect(regressedComp.passesCiGate).toBe(false);
    expect(regressedComp.newBlockingFindings.some((f) => f.file === 'src/auth.ts')).toBe(true);
    expect(regressedComp.markdownComment).toContain('New Quantum Regressions');

    // 4. Fix main.tf -> CI PASSES and celebrates resolved baseline debt
    const improvedEntries: FileEntry[] = [
      shiftedEntries[0]!,
      {
        path: 'main.tf',
        content: 'resource "aws_lb_listener" "h" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"\n}\n',
      },
    ];
    const improvedComp = compareRepoAgainstBaseline(
      makeAuditFromEntries(improvedEntries),
      baseline,
      'exposed',
    );
    expect(improvedComp.passesCiGate).toBe(true);
    expect(improvedComp.resolvedEntries.some((r) => r.file === 'main.tf')).toBe(true);
    expect(improvedComp.markdownComment).toContain('Baseline Debt Resolved');

    // 5. Offline GitHub Actions workflow template check
    const yaml = buildGithubActionWorkflowYaml('.quantafeed-baseline.json');
    expect(yaml).toContain('--baseline .quantafeed-baseline.json');
    expect(yaml).toContain('--ci --fail-on exposed');
    expect(yaml).toContain('--cbom -o cbom.cdx.json');
  });
});
