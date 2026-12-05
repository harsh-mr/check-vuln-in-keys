import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createApp } from '../app.js';
import {
  NETTEST_K_ANONYMITY,
  NettestAggregatorStore,
  validateNettestSubmission,
} from '../nettest-store.js';

describe('Anonymous nettest aggregator (/api/nettest & /api/nettest/summary)', () => {
  const tempFiles: string[] = [];

  afterEach(() => {
    for (const f of tempFiles.splice(0)) {
      fs.rmSync(f, { recursive: true, force: true });
    }
  });

  const validBody = {
    browserFamily: 'chrome',
    browserMajor: 134,
    results: [
      { test: 'pq_only', outcome: 'ok', latencyMs: 82 },
      { test: 'control', outcome: 'ok', latencyMs: 65 },
    ],
  };

  it('rejects malformed payloads, unknown PII fields, duplicate tests, and bodies > 4 KB', async () => {
    const app = createApp({ disableRateLimit: true, nettestStore: new NettestAggregatorStore({ snapshotPath: null }) });

    // Unknown field (e.g. accidental PII like ip or userAgent) -> 400
    const piiAttempt = await app.request('http://127.0.0.1:3001/api/nettest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...validBody, ip: '203.0.113.5', userAgent: 'Mozilla/5.0' }),
    });
    expect(piiAttempt.status).toBe(400);

    // Invalid outcome -> 400
    const badOutcome = await app.request('http://127.0.0.1:3001/api/nettest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        browserFamily: 'chrome',
        browserMajor: 134,
        results: [{ test: 'pq_only', outcome: 'hacked' }],
      }),
    });
    expect(badOutcome.status).toBe(400);

    // Duplicate test in same submission -> 400
    expect(
      validateNettestSubmission({
        browserFamily: 'firefox',
        browserMajor: 135,
        results: [
          { test: 'pq_only', outcome: 'ok' },
          { test: 'pq_only', outcome: 'ok' },
        ],
      }).ok,
    ).toBe(false);

    // Oversized > 4 KB body -> 413
    const huge = JSON.stringify({ ...validBody, pad: 'x'.repeat(5000) });
    const tooLarge = await app.request('http://127.0.0.1:3001/api/nettest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: huge,
    });
    expect(tooLarge.status).toBe(413);
  });

  it('enforces same-origin policy on POST /api/nettest', async () => {
    const app = createApp({ disableRateLimit: true, nettestStore: new NettestAggregatorStore({ snapshotPath: null }) });

    const crossOrigin = await app.request('http://127.0.0.1:3001/api/nettest', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://evil.example',
      },
      body: JSON.stringify(validBody),
    });
    expect(crossOrigin.status).toBe(403);

    const sameOrigin = await app.request('http://127.0.0.1:3001/api/nettest', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'http://127.0.0.1:3001',
      },
      body: JSON.stringify(validBody),
    });
    expect(sameOrigin.status).toBe(202);
  });

  it('never stores IP addresses, raw User-Agent strings, or sub-day timestamps, and suppresses k < 20 buckets', async () => {
    const snapPath = path.join(os.tmpdir(), `quantafeed-nettest-${Date.now()}.json`);
    tempFiles.push(snapPath);
    const fixedDate = new Date('2026-12-05T19:45:12.345Z');
    const store = new NettestAggregatorStore({ snapshotPath: snapPath, now: () => fixedDate });
    const app = createApp({ disableRateLimit: true, nettestStore: store });

    const fakeIp = '198.51.100.77';
    const fakeUa = 'Mozilla/5.0 (UniqueDevice-99999) AppleWebKit/537.36 Chrome/134.0.0.0';

    // Submit 19 identical measurements (below k = 20 threshold)
    for (let i = 0; i < NETTEST_K_ANONYMITY - 1; i++) {
      const res = await app.request('http://127.0.0.1:3001/api/nettest', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': fakeUa,
          'X-Forwarded-For': fakeIp,
          'CF-IPCountry': 'US',
        },
        body: JSON.stringify(validBody),
      });
      expect(res.status).toBe(202);
    }

    const summaryBefore = (await (
      await app.request('http://127.0.0.1:3001/api/nettest/summary')
    ).json()) as { kThreshold: number; buckets: unknown[] };
    expect(summaryBefore.kThreshold).toBe(20);
    expect(summaryBefore.buckets).toHaveLength(0);

    // 20th submission unlocks the k>=20 bucket
    const res20 = await app.request('http://127.0.0.1:3001/api/nettest', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': fakeUa,
        'X-Forwarded-For': fakeIp,
        'CF-IPCountry': 'US',
      },
      body: JSON.stringify(validBody),
    });
    expect(res20.status).toBe(202);

    const summaryAfter = (await (
      await app.request('http://127.0.0.1:3001/api/nettest/summary')
    ).json()) as { kThreshold: number; buckets: Array<{ day: string; country: string; count: number; test: string }> };
    expect(summaryAfter.buckets).toHaveLength(2);
    expect(summaryAfter.buckets.every((b) => b.count === 20 && b.day === '2026-12-05' && b.country === 'us')).toBe(
      true,
    );

    // Flush snapshot and verify ZERO IP, UA, or sub-day timestamp strings exist anywhere in raw store or JSON file
    store.flushToDisk();
    const rawStoreJson = JSON.stringify(store.exportRawCounts());
    const diskJson = fs.readFileSync(snapPath, 'utf8');
    for (const blob of [rawStoreJson, diskJson]) {
      expect(blob).not.toContain(fakeIp);
      expect(blob).not.toContain('UniqueDevice');
      expect(blob).not.toContain('Mozilla');
      expect(blob).not.toContain('19:45:12');
    }

    // Reloading a fresh store from the snapshot preserves counts
    const reloaded = new NettestAggregatorStore({ snapshotPath: snapPath, now: () => fixedDate });
    expect(reloaded.getSummary().buckets).toHaveLength(2);
    store.dispose();
    reloaded.dispose();
  });

  it('rate-limits POST /api/nettest honoring trustedProxyHops', async () => {
    const app = createApp({
      disableRateLimit: false,
      trustedProxyHops: 1,
      nettestRateLimitMax: 2,
      nettestStore: new NettestAggregatorStore({ snapshotPath: null }),
    });

    const postAs = (xff: string) =>
      app.request('http://127.0.0.1:3001/api/nettest', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Forwarded-For': xff,
        },
        body: JSON.stringify(validBody),
      });

    // Two requests from rightmost trusted proxy IP 203.0.113.10 succeed; 3rd (even with spoofed left IP) is 429
    expect((await postAs('1.1.1.1, 203.0.113.10')).status).toBe(202);
    expect((await postAs('2.2.2.2, 203.0.113.10')).status).toBe(202);
    expect((await postAs('3.3.3.3, 203.0.113.10')).status).toBe(429);

    // A different real client IP gets its own fresh bucket
    expect((await postAs('203.0.113.11')).status).toBe(202);
  });

  it('serves local dev /nettest/mock/{ok,fail,timeout} routes with required timing and CORS headers', async () => {
    const app = createApp({
      disableRateLimit: true,
      enableNettestMocks: true,
      nettestStore: new NettestAggregatorStore({ snapshotPath: null }),
    });

    const okRes = await app.request('http://127.0.0.1:3001/nettest/mock/ok');
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get('timing-allow-origin')).toBe('*');
    expect(okRes.headers.get('access-control-allow-origin')).toBe('*');
    expect(okRes.headers.get('cache-control')).toBe('no-store');

    const failRes = await app.request('http://127.0.0.1:3001/nettest/mock/fail/probe.json');
    expect(failRes.status).toBe(502);
    expect(failRes.headers.get('timing-allow-origin')).toBe('*');

    const timeoutRes = await app.request('http://127.0.0.1:3001/nettest/mock/timeout?delay=60');
    expect(timeoutRes.status).toBe(504);
  });
});
