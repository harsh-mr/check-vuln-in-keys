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

  it('prints privacy banner and local audit tables in demo mode', async () => {
    const cap = createCaptureIo();
    const code = await runCli(['--demo', '--no-color'], cap.io);
    expect(code).toBe(0);
    const out = cap.getStdout();
    expect(out).toContain(
      'quantafeed v0.1.0 · Offline by default · Zero telemetry · Private keys are NEVER read',
    );
    expect(out).toContain('Local Toolchain PQC Support');
    expect(out).toContain('Codebase & Infra Findings');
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
        version: '0.1.0',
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
});
