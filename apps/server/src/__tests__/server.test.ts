import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { LocalAndRepoAudit } from '@quantafeed/core';
import { afterEach, describe, expect, it } from 'vitest';
import { createApp, startServer } from '../app.js';
import { TokenBucketLimiter } from '../rate-limit.js';
import { SyncStore } from '../sync-store.js';

function makeSampleAudit(label = 'test-repo'): LocalAndRepoAudit {
  return {
    scannedAt: '2026-12-03T16:00:00.000Z',
    targetLabel: label,
    source: 'cli_local',
    privacyGuarantee: 'Offline scan · Zero telemetry · Private keys are NEVER read',
    tools: [
      {
        tool: 'openssl',
        installed: true,
        version: '3.5.9',
        minPqcVersion: '3.5.0',
        verdict: 'RFC_10024_HYBRID',
        note: 'ML-KEM & ML-DSA supported',
      },
    ],
    sshKeys: [
      {
        file: 'id_ed25519.pub',
        source: 'local_pub',
        keyType: 'ssh-ed25519',
        bits: 256,
        verdict: 'PP_26_4956_EXPOSED',
        note: '256-bit ECC key',
      },
    ],
    codeFindings: [],
    filesScanned: 12,
    verdict: 'PP_26_4956_EXPOSED',
  };
}

describe('TokenBucketLimiter', () => {
  it('enforces burst limit and refills over time', () => {
    const limiter = new TokenBucketLimiter(2, 60_000);
    expect(limiter.consume('1.2.3.4', 0).allowed).toBe(true);
    expect(limiter.consume('1.2.3.4', 0).allowed).toBe(true);
    const blocked = limiter.consume('1.2.3.4', 0);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThanOrEqual(1);

    // After 31s (> half window), 1 token has refilled.
    expect(limiter.consume('1.2.3.4', 31_000).allowed).toBe(true);
  });
});

describe('SyncStore', () => {
  it('expires records after TTL and evicts oldest past max capacity', () => {
    const store = new SyncStore(1000, 2);
    store.set('CODE-1', makeSampleAudit('a'), 100);
    store.set('CODE-2', makeSampleAudit('b'), 200);
    store.set('CODE-3', makeSampleAudit('c'), 300);

    expect(store.get('CODE-1', 350)).toBeUndefined();
    expect(store.get('CODE-2', 350)?.targetLabel).toBe('b');
    expect(store.get('CODE-3', 350)?.targetLabel).toBe('c');
    expect(store.size(350)).toBe(2);

    // After TTL expiration
    expect(store.get('CODE-2', 1300)).toBeUndefined();
    expect(store.size(1400)).toBe(0);
  });
});

describe('@quantafeed/server Hono API', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('serves /api/health, /api/local-preload, and CORS headers', async () => {
    const audit = makeSampleAudit('local-dev');
    const app = createApp({ localPreload: audit, disableRateLimit: true });

    const preflight = await app.request('/api/health', { method: 'OPTIONS' });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get('access-control-allow-origin')).toBe('*');

    const healthRes = await app.request('/api/health');
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers.get('access-control-allow-origin')).toBe('*');
    expect(await healthRes.json()).toEqual({
      ok: true,
      version: '0.1.0',
      mode: 'local-ui',
      hasLocalPreload: true,
    });

    const preloadRes = await app.request('/api/local-preload');
    expect(preloadRes.status).toBe(200);
    const preloadBody = (await preloadRes.json()) as { audit: LocalAndRepoAudit };
    expect(preloadBody.audit.targetLabel).toBe('local-dev');
  });

  it('serves demo fixtures, leaderboard, and SVG badges', async () => {
    const app = createApp({ disableRateLimit: true });

    const demoRes = await app.request('/api/demo/acme');
    expect(demoRes.status).toBe(200);
    const demoJson = (await demoRes.json()) as { domain: string };
    expect(demoJson.domain).toBe('acme.example');

    const missingDemo = await app.request('/api/demo/does-not-exist');
    expect(missingDemo.status).toBe(404);

    const lbRes = await app.request('/api/leaderboard');
    expect(lbRes.status).toBe(200);
    const lbJson = (await lbRes.json()) as { entries: unknown[] };
    expect(Array.isArray(lbJson.entries)).toBe(true);
    expect(lbJson.entries.length).toBeGreaterThan(0);

    const badgeRes = await app.request('/badge/acme.example.svg');
    expect(badgeRes.status).toBe(200);
    expect(badgeRes.headers.get('content-type')).toContain('image/svg+xml');
    expect(badgeRes.headers.get('cache-control')).toContain('max-age=600');
    const svg = await badgeRes.text();
    expect(svg).toContain('<svg');
    expect(svg).toContain('acme.example');
  });

  it('streams SSE scan events for demo domain and emits graceful error for invalid host', async () => {
    const app = createApp({ disableRateLimit: true });

    const sseRes = await app.request('/api/scan/domain?domain=acme.example&demo=1');
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get('content-type')).toContain('text/event-stream');
    const sseText = await sseRes.text();
    expect(sseText).toContain('event: scan');
    expect(sseText).toContain('"type":"complete"');

    const errRes = await app.request('/api/scan/domain?domain=127.0.0.1&demo=0');
    expect(errRes.status).toBe(200);
    const errText = await errRes.text();
    expect(errText).toContain('event: scan');
    expect(errText).toContain('"type":"error"');
  });

  it('handles ephemeral sync bridge POST, GET, private-key rejection, and live SSE stream', async () => {
    const started = await startServer({ port: 0, host: '127.0.0.1', disableRateLimit: true });
    const base = `http://${started.host}:${started.port}`;

    try {
      // Invalid sync code rejected
      const badCode = await fetch(`${base}/api/sync/bad_code`, { method: 'GET' });
      expect(badCode.status).toBe(400);

      // Private key rejected
      const badSecret = await fetch(`${base}/api/sync/PQ-SAFE`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...makeSampleAudit(),
          targetLabel: '-----BEGIN OPENSSH PRIVATE KEY-----',
        }),
      });
      expect(badSecret.status).toBe(400);

      // Missing code returns found: false
      const before = await fetch(`${base}/api/sync/PQ-1234`);
      expect(await before.json()).toEqual({ found: false });

      // Open SSE stream BEFORE posting audit
      const streamRes = await fetch(`${base}/api/sync/PQ-LIVE/stream`);
      expect(streamRes.status).toBe(200);
      const reader = streamRes.body!.getReader();
      const decoder = new TextDecoder();

      // Read initial connected comment
      const firstChunk = await reader.read();
      expect(decoder.decode(firstChunk.value)).toContain(': connected');

      // Now POST audit from CLI
      const sample = makeSampleAudit('synced-workspace');
      const postRes = await fetch(`${base}/api/sync/PQ-LIVE`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(sample),
      });
      expect(postRes.status).toBe(200);
      expect(await postRes.json()).toEqual({ ok: true, code: 'PQ-LIVE' });

      // Stream should immediately receive synced event
      let streamBuf = '';
      for (let i = 0; i < 5; i += 1) {
        const next = await reader.read();
        if (next.value) streamBuf += decoder.decode(next.value);
        if (streamBuf.includes('"synced"')) break;
        if (next.done) break;
      }
      expect(streamBuf).toContain('"type":"synced"');
      expect(streamBuf).toContain('synced-workspace');
      await reader.cancel().catch(() => {});

      // Subsequent GET returns found: true
      const after = await fetch(`${base}/api/sync/PQ-LIVE`);
      const afterBody = (await after.json()) as { found: boolean; audit?: LocalAndRepoAudit };
      expect(afterBody.found).toBe(true);
      expect(afterBody.audit?.targetLabel).toBe('synced-workspace');
    } finally {
      await started.close();
    }
  });

  it('serves static web UI assets with SPA fallback and JSON 404 on unknown /api routes', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantafeed-web-dist-'));
    tempDirs.push(tmpDir);
    fs.mkdirSync(path.join(tmpDir, 'assets'));
    fs.writeFileSync(path.join(tmpDir, 'index.html'), '<!doctype html><html><body>quantafeed-spa</body></html>');
    fs.writeFileSync(path.join(tmpDir, 'assets', 'app.js'), 'console.log("quantafeed");');

    const app = createApp({ staticWebDir: tmpDir, disableRateLimit: true });

    const rootRes = await app.request('/');
    expect(rootRes.status).toBe(200);
    expect(await rootRes.text()).toContain('quantafeed-spa');

    const spaRes = await app.request('/compare');
    expect(spaRes.status).toBe(200);
    expect(await spaRes.text()).toContain('quantafeed-spa');

    const assetRes = await app.request('/assets/app.js');
    expect(assetRes.status).toBe(200);
    expect(assetRes.headers.get('content-type')).toContain('javascript');
    expect(assetRes.headers.get('cache-control')).toContain('immutable');

    const apiMissing = await app.request('/api/does-not-exist');
    expect(apiMissing.status).toBe(404);
    expect(await apiMissing.json()).toMatchObject({ error: 'Not found' });
  });

  it('validates POST /api/quick/batch input and enforces per-IP rate limiting', async () => {
    const app = createApp();

    const invalidBatch = await app.request('/api/quick/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hosts: 'not-an-array' }),
    });
    expect(invalidBatch.status).toBe(400);

    // Exhaust 25 req/min bucket on /api/compare (fast 400 validation hits still pass rate limiter)
    let hit429 = false;
    for (let i = 0; i < 28; i += 1) {
      const res = await app.request('/api/compare', {
        headers: { 'x-forwarded-for': '203.0.113.42' },
      });
      if (res.status === 429) {
        hit429 = true;
        expect(res.headers.get('retry-after')).toBeTruthy();
        const body = (await res.json()) as { code: string };
        expect(body.code).toBe('RATE_LIMITED');
        break;
      }
    }
    expect(hit429).toBe(true);
  });

  it('returns HTTP 400 (not 502) for SSRF and invalid host inputs on /api/quick and /api/compare', async () => {
    const app = createApp({ disableRateLimit: true });

    const cases = [
      '/api/quick?host=127.0.0.1',
      '/api/quick?host=::1',
      '/api/quick?host=example.com:99999',
      '/api/compare?a=127.0.0.1&b=cloudflare.com',
    ];

    for (const reqPath of cases) {
      const res = await app.request(reqPath);
      expect(res.status, `Expected 400 for ${reqPath}`).toBe(400);
      const body = (await res.json()) as { error?: string };
      expect(typeof body.error).toBe('string');
      expect(body.error!.length).toBeGreaterThan(0);
    }
  });
});
