import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getDemoReport, type CbomDocument, type ExposureReport, type LocalAndRepoAudit } from '@quantafeed/core';
import { afterEach, describe, expect, it } from 'vitest';
import { renderBoxTable, setColorEnabled, stripAnsi } from '../ansi.js';
import { parseCliArgs } from '../args.js';
import { renderCdnIllusionBanner } from '../formatters.js';
import { runCli, startLocalUiServer } from '../index.js';

function createCaptureIo(overrides?: {
  confirm?: (prompt: string) => Promise<boolean>;
  fetchImpl?: typeof fetch;
}) {
  const stdoutLines: string[] = [];
  const stderrLines: string[] = [];
  return {
    io: {
      stdout: (line: string) => stdoutLines.push(line),
      stderr: (line: string) => stderrLines.push(line),
      confirm: overrides?.confirm,
      fetchImpl: overrides?.fetchImpl,
    },
    getStdout: () => stdoutLines.join('\n'),
    getStderr: () => stderrLines.join('\n'),
  };
}

describe('parseCliArgs', () => {
  it('parses commands and flags cleanly', () => {
    expect(parseCliArgs([]).command).toBe('scan');
    expect(parseCliArgs(['./my-app'])).toMatchObject({ command: 'scan', target: './my-app' });
    expect(parseCliArgs(['scan', './repo', '--json', '--ci'])).toMatchObject({
      command: 'scan',
      target: './repo',
      json: true,
      ci: true,
      failOn: 'exposed',
    });
    expect(parseCliArgs(['domain', 'cloudflare.com', '--cbom', '--out', 'out.json'])).toMatchObject({
      command: 'domain',
      target: 'cloudflare.com',
      cbom: true,
      out: 'out.json',
    });
    expect(parseCliArgs(['ssh', 'github.com', '--port', '2222'])).toMatchObject({
      command: 'ssh',
      target: 'github.com',
      port: 2222,
    });
    expect(parseCliArgs(['github', '@torvalds', '--fail-on', 'interim'])).toMatchObject({
      command: 'github',
      target: '@torvalds',
      failOn: 'interim',
    });
    expect(
      parseCliArgs(['--sync', 'PQ-7K9M', '--server', 'http://127.0.0.1:4000/', '--yes']),
    ).toMatchObject({
      sync: 'PQ-7K9M',
      server: 'http://127.0.0.1:4000',
      yes: true,
    });
    expect(parseCliArgs(['--ui', '--port', '3099'])).toMatchObject({
      ui: true,
      port: 3099,
    });
    const pnpmDemo = parseCliArgs(['--', '--demo', '--no-color']);
    expect(pnpmDemo).toMatchObject({
      command: 'scan',
      demo: true,
      noColor: true,
    });
    expect(pnpmDemo.target).toBeUndefined();
    expect(
      parseCliArgs(['fix', './infra', '--apply', '--include-coordinated', '--force-unsafe']),
    ).toMatchObject({
      command: 'fix',
      target: './infra',
      apply: true,
      includeCoordinated: true,
      forceUnsafe: true,
    });
    expect(
      parseCliArgs(['init-ci', '-o', '.github/workflows/quantafeed-pqc.yml']),
    ).toMatchObject({
      command: 'init-ci',
      out: '.github/workflows/quantafeed-pqc.yml',
    });
    expect(
      parseCliArgs(['scan', '.', '--baseline', '.quantafeed-baseline.json', '--ci', '--markdown']),
    ).toMatchObject({
      command: 'scan',
      target: '.',
      baseline: '.quantafeed-baseline.json',
      ci: true,
      failOn: 'exposed',
      markdown: true,
    });
    expect(parseCliArgs(['--fail-on', 'bogus']).errors.length).toBeGreaterThan(0);
  });
});

describe('ANSI box tables & CDN Illusion banner', () => {
  it('aligns box borders consistently with NO_COLOR', () => {
    setColorEnabled(false);
    const table = renderBoxTable(
      [
        { header: 'Host', maxWidth: 20 },
        { header: 'Verdict', maxWidth: 20 },
      ],
      [
        ['cloudflare.com', 'RFC 10024 HYBRID'],
        ['api.acme.example', 'PP-26-4956 EXPOSED'],
      ],
    );
    const lines = table.split('\n');
    const widths = new Set(lines.map((l) => stripAnsi(l).length));
    expect(widths.size).toBe(1);
  });

  it('renders CDN Illusion split banner with exact uniform border width', () => {
    setColorEnabled(false);
    const report = getDemoReport('acme');
    const banner = renderCdnIllusionBanner(report);
    const lines = banner.split('\n');
    const widths = new Set(lines.map((l) => stripAnsi(l).length));
    expect(widths.size).toBe(1);
    expect(banner).toContain('CDN ILLUSION DETECTED');
    expect(banner).toContain('acme.example');
  });
});

describe('runCli end-to-end (offline demo, JSON, CBOM, CI exit code, sync manifest)', () => {
  const tempFiles: string[] = [];

  afterEach(() => {
    for (const file of tempFiles.splice(0)) {
      fs.rmSync(file, { recursive: true, force: true });
    }
  });

  it('prints privacy banner, hardware capabilities, Watch out for, and local audit tables in demo mode', async () => {
    const cap = createCaptureIo();
    const code = await runCli(['--demo', '--no-color'], cap.io);
    expect(code).toBe(0);
    const out = cap.getStdout();
    expect(out).toContain(
      'quantafeed v0.1.1 · Offline by default · Zero telemetry · Private keys are NEVER read',
    );
    expect(out).toContain('Local Toolchain PQC Support');
    expect(out).toContain('Hardware & Platform Capabilities (Non-Blocking)');
    expect(out).toContain('Codebase & Infra Findings');
    expect(out).toContain('Watch out for:');

    const domCap = createCaptureIo();
    const domCode = await runCli(['domain', 'acme.example', '--demo', '--no-color'], domCap.io);
    expect(domCode).toBe(0);
    const domOut = domCap.getStdout();
    expect(domOut).toContain('TLS first-burst budget:');
    expect(domOut).toContain('DNS Size / TCP');
    expect(domOut).toContain('Watch out for:');
  });

  it('outputs clean machine JSON and writes --out file', async () => {
    const tmpFile = path.join(os.tmpdir(), `quantafeed-cli-${Date.now()}.json`);
    tempFiles.push(tmpFile);

    const cap = createCaptureIo();
    const code = await runCli(['--demo', '--json', '--out', tmpFile], cap.io);
    expect(code).toBe(0);

    const parsed = JSON.parse(cap.getStdout()) as LocalAndRepoAudit;
    expect(Array.isArray(parsed.tools)).toBe(true);
    expect(Array.isArray(parsed.sshKeys)).toBe(true);
    expect(Array.isArray(parsed.codeFindings)).toBe(true);
    expect(fs.existsSync(tmpFile)).toBe(true);
  });

  it('outputs valid CycloneDX 1.6 CBOM JSON', async () => {
    const cap = createCaptureIo();
    const code = await runCli(['domain', 'acme.example', '--demo', '--cbom'], cap.io);
    expect(code).toBe(0);

    const cbom = JSON.parse(cap.getStdout()) as CbomDocument;
    expect(cbom.bomFormat).toBe('CycloneDX');
    expect(cbom.specVersion).toBe('1.6');
    expect(Array.isArray(cbom.components)).toBe(true);
  });

  it('returns exit code 2 when --ci / --fail-on threshold is breached', async () => {
    const cap = createCaptureIo();
    const code = await runCli(
      ['domain', 'acme.example', '--demo', '--json', '--ci', '--fail-on', 'exposed'],
      cap.io,
    );
    expect(code).toBe(2);
    const report = JSON.parse(cap.getStdout()) as ExposureReport;
    expect(report.domain).toBe('acme.example');
    expect(report.overallVerdict).toBe('PP_26_4956_EXPOSED');
  });

  it('shows Pre-Upload Privacy Manifest before --sync and aborts when declined', async () => {
    let promptSeen = '';
    let fetchCalled = false;

    const capDecline = createCaptureIo({
      confirm: async (prompt) => {
        promptSeen = prompt;
        return false;
      },
      fetchImpl: (async () => {
        fetchCalled = true;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }) as typeof fetch,
    });

    const declineCode = await runCli(['--demo', '--sync', 'PQ-7K9M', '--no-color'], capDecline.io);
    expect(declineCode).toBe(1);
    expect(promptSeen).toContain('0 private keys');
    expect(promptSeen).toContain('Push metadata to session PQ-7K9M? [y/N]');
    expect(fetchCalled).toBe(false);

    // Now test confirmed upload with --yes
    let uploadedUrl = '';
    let uploadedBody = '';
    const capConfirm = createCaptureIo({
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        uploadedUrl = String(url);
        uploadedBody = String(init?.body ?? '');
        return new Response(JSON.stringify({ ok: true, code: 'PQ-7K9M' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch,
    });

    const confirmCode = await runCli(
      ['--demo', '--sync', 'PQ-7K9M', '--server', 'http://127.0.0.1:3099', '--yes', '--json'],
      capConfirm.io,
    );
    expect(confirmCode).toBe(0);
    expect(uploadedUrl).toBe('http://127.0.0.1:3099/api/sync/PQ-7K9M');
    expect(JSON.parse(uploadedBody)).toHaveProperty('tools');
    expect(capConfirm.getStderr()).toContain('0 private keys');
  });

  it('boots built-in local UI server with localPreload and locked API routes', async () => {
    const sampleAudit: LocalAndRepoAudit = {
      scannedAt: '2026-12-03T16:00:00.000Z',
      targetLabel: 'local-project',
      source: 'cli_local',
      privacyGuarantee: 'Offline by default · Private keys NEVER read',
      tools: [],
      sshKeys: [],
      codeFindings: [],
      filesScanned: 5,
      verdict: 'RFC_10024_HYBRID',
    };

    const started = await startLocalUiServer({
      port: 0,
      host: '127.0.0.1',
      localPreload: sampleAudit,
    });

    try {
      const health = await (await fetch(`${started.url}/api/health`)).json();
      expect(health).toEqual({
        ok: true,
        version: '0.1.1',
        mode: 'local-ui',
        hasLocalPreload: true,
      });

      const preload = (await (await fetch(`${started.url}/api/local-preload`)).json()) as {
        audit: LocalAndRepoAudit;
      };
      expect(preload.audit.targetLabel).toBe('local-project');

      const badgeRes = await fetch(`${started.url}/badge/acme.example.svg`);
      expect(badgeRes.status).toBe(200);
      expect(badgeRes.headers.get('content-type')).toContain('image/svg+xml');
    } finally {
      await started.close();
    }
  });

  it('runs verify tls/dkim/jwks demo checks and domain --save-baseline / --diff-baseline proof', async () => {
    const tlsCap = createCaptureIo();
    expect(await runCli(['verify', 'tls', '--demo', '--no-color'], tlsCap.io)).toBe(0);
    expect(tlsCap.getStdout()).toContain('SAFE TO SWITCH');
    expect(tlsCap.getStdout()).toContain('Classical fallback intact');

    const dkimCap = createCaptureIo();
    expect(await runCli(['verify', 'dkim', '--demo', '--markdown'], dkimCap.io)).toBe(0);
    expect(dkimCap.getStdout()).toContain('DKIM Pre-Cutover Verification');
    expect(dkimCap.getStdout()).toContain('SAFE TO SWITCH');

    const jwksCap = createCaptureIo();
    expect(await runCli(['verify', 'jwks', '--demo', '--json'], jwksCap.io)).toBe(0);
    expect(JSON.parse(jwksCap.getStdout())).toHaveProperty('dualKeyPublished', true);

    const baselinePath = path.join(os.tmpdir(), `quantafeed-baseline-${Date.now()}.json`);
    tempFiles.push(baselinePath);

    const saveCap = createCaptureIo();
    expect(
      await runCli(
        ['domain', 'acme.example', '--demo', '--save-baseline', baselinePath, '--json'],
        saveCap.io,
      ),
    ).toBe(0);
    expect(fs.existsSync(baselinePath)).toBe(true);

    const diffCap = createCaptureIo();
    expect(
      await runCli(
        ['domain', 'acme.example', '--demo', '--diff-baseline', baselinePath, '--markdown'],
        diffCap.io,
      ),
    ).toBe(0);
    expect(diffCap.getStdout()).toContain('Post-Quantum Upgrade Verification Receipt');
    expect(diffCap.getStdout()).toContain('acme.example');
  });

  it('runs init-ci, dependency-aware fix (dry-run + --apply), and scan --save-baseline / --baseline --ci gate', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantafeed-cli-fix-'));
    tempFiles.push(tmpDir);

    const nginxPath = path.join(tmpDir, 'nginx.conf');
    const dockerPath = path.join(tmpDir, 'Dockerfile');
    const originalNginx = [
      'server {',
      '  ssl_protocols TLSv1.2;',
      '  ssl_ecdh_curve prime256v1;',
      '  large_client_header_buffers 4 4k;',
      '}',
      '',
    ].join('\n');
    fs.writeFileSync(dockerPath, 'FROM ubuntu:24.04\n', 'utf8');
    fs.writeFileSync(nginxPath, originalNginx, 'utf8');

    // 1. init-ci generates workflow YAML to disk
    const workflowPath = path.join(tmpDir, '.github', 'workflows', 'quantafeed-pqc.yml');
    const initCap = createCaptureIo();
    expect(await runCli(['init-ci', '-o', workflowPath, '--no-color'], initCap.io)).toBe(0);
    expect(fs.existsSync(workflowPath)).toBe(true);
    expect(fs.readFileSync(workflowPath, 'utf8')).toContain('--baseline .quantafeed-baseline.json');

    // 2. Dry-run `fix` previews diff & holds back X25519MLKEM768 without mutating disk
    const dryCap = createCaptureIo();
    expect(await runCli(['fix', tmpDir, '--skip-tools', '--no-color'], dryCap.io)).toBe(0);
    expect(dryCap.getStdout()).toContain('HELD');
    expect(dryCap.getStdout()).toContain('DRY RUN');
    expect(fs.readFileSync(nginxPath, 'utf8')).toBe(originalNginx);

    // 3. `fix --apply` writes safe edits while keeping held ML-KEM curve untouched
    const applyCap = createCaptureIo();
    expect(await runCli(['fix', tmpDir, '--skip-tools', '--apply', '--no-color'], applyCap.io)).toBe(0);
    const patchedNginx = fs.readFileSync(nginxPath, 'utf8');
    expect(patchedNginx).toContain('  ssl_protocols TLSv1.3;');
    expect(patchedNginx).toContain('  large_client_header_buffers 4 16k;');
    expect(patchedNginx).toContain('  ssl_ecdh_curve prime256v1;');

    // 4. Save repository baseline (captures the remaining held nginx-ecdh-no-pq finding)
    const baselinePath = path.join(tmpDir, '.quantafeed-baseline.json');
    const saveCap = createCaptureIo();
    expect(
      await runCli(
        ['scan', tmpDir, '--skip-tools', '--skip-ssh', '--save-baseline', baselinePath, '--json'],
        saveCap.io,
      ),
    ).toBe(0);
    expect(fs.existsSync(baselinePath)).toBe(true);

    // 5. Baseline CI check PASSES (exit 0) when no new weak crypto was introduced
    const passCap = createCaptureIo();
    expect(
      await runCli(
        ['scan', tmpDir, '--skip-tools', '--skip-ssh', '--baseline', baselinePath, '--ci', '--markdown'],
        passCap.io,
      ),
    ).toBe(0);
    expect(passCap.getStdout()).toContain('Passed');

    // 6. Introducing a brand-new PP_26_4956_EXPOSED ES256 signer FAILS CI (exit 2) with PR Markdown comment
    fs.writeFileSync(
      path.join(tmpDir, 'auth.ts'),
      "export const t = jwt.sign(payload, secret, { algorithm: 'ES256' });\n",
      'utf8',
    );
    const failCap = createCaptureIo();
    expect(
      await runCli(
        ['scan', tmpDir, '--skip-tools', '--skip-ssh', '--baseline', baselinePath, '--ci', '--markdown'],
        failCap.io,
      ),
    ).toBe(2);
    expect(failCap.getStdout()).toContain('New Quantum Regressions');
    expect(failCap.getStdout()).toContain('auth.ts');
  });
});
