import type { LocalAndRepoAudit } from '@quantafeed/core';
import { describe, expect, it } from 'vitest';
import { createApp } from '../app.js';

function sampleAudit(): LocalAndRepoAudit {
  return {
    scannedAt: new Date().toISOString(),
    targetLabel: 'secret-laptop',
    source: 'cli_local',
    privacyGuarantee: 'test',
    tools: [],
    sshKeys: [],
    codeFindings: [],
    filesScanned: 0,
    verdict: 'INCONCLUSIVE',
  };
}

async function hitUntil429(
  send: (i: number) => Response | Promise<Response>,
  maxRequests: number,
): Promise<number | null> {
  for (let i = 0; i < maxRequests; i += 1) {
    const res = await send(i);
    if (res.status === 429) return i + 1;
  }
  return null;
}

describe('private routes are not readable cross-origin', () => {
  it('refuses /api/local-preload to other web origins and sends no CORS grant', async () => {
    const app = createApp({ localPreload: sampleAudit(), disableRateLimit: true });

    const evil = await app.request('/api/local-preload', {
      headers: { Origin: 'https://evil.example', Host: '127.0.0.1:3001' },
    });
    expect(evil.status).toBe(403);
    expect(evil.headers.get('access-control-allow-origin')).toBeNull();

    const sameOrigin = await app.request('http://127.0.0.1:3001/api/local-preload', {
      headers: { Host: '127.0.0.1:3001' },
    });
    expect(sameOrigin.status).toBe(200);
    expect(sameOrigin.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('refuses /api/local-preload on a non-loopback Host header (DNS rebinding)', async () => {
    const app = createApp({ localPreload: sampleAudit(), disableRateLimit: true });
    const res = await app.request('http://rebind.example:3001/api/local-preload', {
      headers: { Host: 'rebind.example:3001' },
    });
    expect(res.status).toBe(403);
  });

  it('refuses cross-origin writes to the sync bridge', async () => {
    const app = createApp({ disableRateLimit: true });
    const res = await app.request('/api/sync/PQ-ABCD-EF', {
      method: 'POST',
      headers: { Origin: 'https://evil.example', 'Content-Type': 'text/plain' },
      body: JSON.stringify(sampleAudit()),
    });
    expect(res.status).toBe(403);
  });

  it('keeps public scan endpoints open to any origin', async () => {
    const app = createApp({ disableRateLimit: true });
    const res = await app.request('/api/health', { headers: { Origin: 'https://any.example' } });
    expect(res.headers.get('access-control-allow-origin')).toBe('*');
  });
});

describe('rate limiting cannot be bypassed', () => {
  it('ignores client-supplied X-Forwarded-For when no proxy is trusted', async () => {
    const app = createApp({ trustedProxyHops: 0 });
    const hit = await hitUntil429(
      (i) => app.request('/api/compare', { headers: { 'x-forwarded-for': `203.0.113.${i}` } }),
      40,
    );
    expect(hit).not.toBeNull();
  });

  it('with one trusted proxy, keys on the right-most X-Forwarded-For entry', async () => {
    const app = createApp({ trustedProxyHops: 1 });
    const hit = await hitUntil429(
      (i) =>
        app.request('/api/compare', {
          // Left part is attacker-controlled; right-most entry is appended by the proxy.
          headers: { 'x-forwarded-for': `10.0.0.${i}, 198.51.100.7` },
        }),
      40,
    );
    expect(hit).not.toBeNull();
  });

  it('demo=1 does not exempt non-demo scan routes', async () => {
    const app = createApp();
    const hit = await hitUntil429(() => app.request('/api/scan/github-repo?demo=1'), 40);
    expect(hit).not.toBeNull();
  });

  it('still exempts the offline demo domain scan', async () => {
    const app = createApp();
    // Drain the shared scan bucket, then confirm the offline demo still works.
    expect(await hitUntil429(() => app.request('/api/scan/github-repo'), 40)).not.toBeNull();
    const demo = await app.request('/api/scan/domain?demo=1&format=json&domain=acme.example');
    expect(demo.status).toBe(200);
  });

  it('charges batch probes one token per host', async () => {
    const app = createApp();
    // 15 distinct (invalid, so no network) hosts per request => 120 / 15 = 8 allowed.
    const hosts = Array.from({ length: 15 }, (_, i) => `bad-host-${i}`);
    const hit = await hitUntil429(
      () =>
        app.request('/api/quick/batch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ hosts }),
        }),
      20,
    );
    expect(hit).toBe(9);
  });
});
