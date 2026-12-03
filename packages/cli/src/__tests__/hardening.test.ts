import http from 'node:http';
import type { LocalAndRepoAudit } from '@quantafeed/core';
import { describe, expect, it } from 'vitest';
import { sanitizeTerminalOutput } from '../ansi.js';
import { formatSyncPrivacyManifest } from '../formatters.js';
import { EXIT_INCONCLUSIVE, runCli, startLocalUiServer } from '../index.js';

function audit(overrides: Partial<LocalAndRepoAudit> = {}): LocalAndRepoAudit {
  return {
    scannedAt: new Date().toISOString(),
    targetLabel: 'my-laptop',
    source: 'cli_local',
    privacyGuarantee: 'test',
    tools: [],
    sshKeys: [],
    codeFindings: [],
    filesScanned: 0,
    verdict: 'INCONCLUSIVE',
    ...overrides,
  };
}

function captureIo() {
  const out: string[] = [];
  const err: string[] = [];
  return {
    io: { stdout: (l: string) => out.push(l), stderr: (l: string) => err.push(l) },
    stderr: () => err.join('\n'),
  };
}

/** Raw HTTP GET so we can set Host/Origin exactly as a hostile browser would. */
function rawGet(
  port: number,
  pathname: string,
  headers: Record<string, string>,
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: pathname, headers }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

describe('local --ui server cannot be read by other websites', () => {
  it('refuses foreign origins and DNS-rebinding Host headers, allows itself', async () => {
    const started = await startLocalUiServer({ port: 0, host: '127.0.0.1', localPreload: audit() });
    const own = `127.0.0.1:${started.port}`;
    try {
      const evil = await rawGet(started.port, '/api/local-preload', {
        Host: own,
        Origin: 'https://evil.example',
      });
      expect(evil.status).toBe(403);
      expect(evil.headers['access-control-allow-origin']).toBeUndefined();
      expect(evil.body).not.toContain('my-laptop');

      const rebind = await rawGet(started.port, '/api/local-preload', {
        Host: `rebind.example:${started.port}`,
      });
      expect(rebind.status).toBe(403);
      expect(rebind.body).not.toContain('my-laptop');

      const self = await rawGet(started.port, '/api/local-preload', {
        Host: own,
        Origin: `http://${own}`,
      });
      expect(self.status).toBe(200);
      expect(self.body).toContain('my-laptop');

      const extension = await rawGet(started.port, '/api/health', {
        Host: own,
        Origin: 'chrome-extension://abcdefghijklmnop',
      });
      expect(extension.status).toBe(200);
      expect(extension.headers['access-control-allow-origin']).toBe(
        'chrome-extension://abcdefghijklmnop',
      );
    } finally {
      await started.close();
    }
  });
});

describe('CI gate fails closed for live probes', () => {
  it('exits 3 when an ssh probe cannot reach a verdict', async () => {
    const cap = captureIo();
    // Single-label host is refused by the SSRF guard before any network I/O => INCONCLUSIVE.
    const code = await runCli(['ssh', 'localhost', '--ci', '--no-color'], cap.io);
    expect(code).toBe(EXIT_INCONCLUSIVE);
    expect(cap.stderr()).toContain('INCONCLUSIVE');
  });

  it('--allow-inconclusive restores the old pass-through behaviour', async () => {
    const cap = captureIo();
    const code = await runCli(
      ['ssh', 'localhost', '--ci', '--allow-inconclusive', '--no-color'],
      cap.io,
    );
    expect(code).toBe(0);
  });
});

describe('--sync privacy manifest checks the real payload', () => {
  it('flags and blocks payloads that contain private key headers', () => {
    const leaky = audit({
      codeFindings: [
        {
          id: 'x',
          file: 'a.txt',
          line: 1,
          category: 'jwt',
          algorithm: 'x',
          snippet: '-----BEGIN RSA PRIVATE KEY-----',
          verdict: 'PP_26_4956_EXPOSED',
          severity: 'high',
          clock: 'none',
          message: 'x',
          remediation: {
            id: 'x',
            title: 'x',
            stack: 'x',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'none',
            summary: 'x',
            nsaClause: 'x',
          },
        },
      ],
    });
    expect(formatSyncPrivacyManifest(leaky, 'PQ-ABCD', 'http://x').containsPrivateKeyMaterial).toBe(
      true,
    );
    expect(formatSyncPrivacyManifest(audit(), 'PQ-ABCD', 'http://x').containsPrivateKeyMaterial).toBe(
      false,
    );
  });
});

describe('terminal output sanitising', () => {
  it('keeps our SGR colours but drops OSC/cursor/clear-screen escapes', () => {
    const out = sanitizeTerminalOutput(
      '\u001b[1;31mRED\u001b[0m banner\u001b]0;pwned\u0007\u001b[2J\u001b[H',
    );
    expect(out).toContain('\u001b[1;31mRED\u001b[0m');
    expect(out).not.toContain('\u001b]');
    expect(out).not.toContain('\u0007');
    expect(out).not.toContain('\u001b[2J');
    expect(out).not.toContain('\u001b[H');
  });
});
