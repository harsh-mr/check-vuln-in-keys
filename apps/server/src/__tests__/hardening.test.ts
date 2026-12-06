import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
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

describe('sync codes are write-once per active session', () => {
  it('accepts 40-bit PQ-XXXX-XXXX codes once and rejects overwrites with 409 Conflict', async () => {
    const app = createApp({ disableRateLimit: true });
    const basePayload = {
      scannedAt: new Date().toISOString(),
      targetLabel: 'original-repo',
      source: 'cli_local',
      privacyGuarantee: 'offline',
      tools: [],
      sshKeys: [],
      codeFindings: [],
      filesScanned: 3,
      verdict: 'CNSA_2_READY',
    };

    const first = await app.request('/api/sync/PQ-ABCD-EF23', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(basePayload),
    });
    expect(first.status).toBe(200);

    const overwrite = await app.request('/api/sync/PQ-ABCD-EF23', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...basePayload, targetLabel: 'spoofed-repo' }),
    });
    expect(overwrite.status).toBe(409);

    const fetched = await app.request('/api/sync/PQ-ABCD-EF23');
    const data = (await fetched.json()) as { found: boolean; audit?: { targetLabel: string } };
    expect(data.found).toBe(true);
    expect(data.audit?.targetLabel).toBe('original-repo');
  });
});

describe('SEO and AI agent discoverability', () => {
  it('serves XML/webmanifest MIME types, RFC 8288 Link headers, and Accept: text/markdown llms.txt', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantafeed-seo-'));
    try {
      fs.writeFileSync(path.join(tmpDir, 'index.html'), '<!doctype html><html><body>OK</body></html>');
      fs.writeFileSync(path.join(tmpDir, 'sitemap.xml'), '<?xml version="1.0"?><urlset></urlset>');
      fs.writeFileSync(path.join(tmpDir, 'site.webmanifest'), '{"name":"QuantaFeed"}');
      fs.writeFileSync(path.join(tmpDir, 'llms.txt'), '# QuantaFeed\n> Machine-readable docs\n');

      const app = createApp({ disableRateLimit: true, staticWebDir: tmpDir });

      const sitemapRes = await app.request('/sitemap.xml');
      expect(sitemapRes.status).toBe(200);
      expect(sitemapRes.headers.get('content-type')).toBe('application/xml; charset=utf-8');

      const manifestRes = await app.request('/site.webmanifest');
      expect(manifestRes.status).toBe(200);
      expect(manifestRes.headers.get('content-type')).toBe('application/manifest+json; charset=utf-8');

      const htmlRes = await app.request('/', { headers: { Accept: 'text/html,application/xhtml+xml' } });
      expect(htmlRes.status).toBe(200);
      expect(htmlRes.headers.get('content-type')).toBe('text/html; charset=utf-8');
      expect(htmlRes.headers.get('link')).toContain('/llms.txt');
      expect(htmlRes.headers.get('link')).toContain('/openapi.json');
      expect(htmlRes.headers.get('link')).toContain('/sitemap.xml');

      const mdRes = await app.request('/', { headers: { Accept: 'text/markdown' } });
      expect(mdRes.status).toBe(200);
      expect(mdRes.headers.get('content-type')).toBe('text/markdown; charset=utf-8');
      expect(await mdRes.text()).toContain('# QuantaFeed');

      const preloadRes = await app.request('/api/local-preload');
      expect(preloadRes.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('injects route-specific SSR SEO HTML inside #root and noindexes *.onrender.com', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantafeed-ssr-'));
    try {
      fs.writeFileSync(
        path.join(tmpDir, 'index.html'),
        `<!doctype html><html><head>
          <title>Default</title>
          <meta
            name="description"
            content="Default desc"
          />
          <link rel="canonical" href="https://www.quantafeed.com/" />
          <meta property="og:url" content="https://www.quantafeed.com/" />
          <meta property="og:title" content="Default" />
          <meta property="og:description" content="Default desc" />
          <meta property="og:image" content="https://www.quantafeed.com/og-card-v2.png" />
          <meta name="twitter:title" content="Default" />
          <meta name="twitter:description" content="Default desc" />
          <meta name="twitter:image" content="https://www.quantafeed.com/og-card-v2.png" />
        </head><body><div id="root"></div></body></html>`,
      );
      fs.writeFileSync(path.join(tmpDir, 'robots.txt'), 'User-agent: *\nAllow: /\n');

      const app = createApp({ disableRateLimit: true, staticWebDir: tmpDir });

      // Home route gets visible crawlable HTML inside #root and keeps the versioned social preview card
      const homeHtml = await (await app.request('/')).text();
      expect(homeHtml).toContain('<h1>Your homepage looks quantum-safe.');
      expect(homeHtml).toContain('https://www.quantafeed.com/');
      expect(homeHtml).toContain('https://www.quantafeed.com/og-card-v2.png');

      // Guide route (legacy query param consolidates canonical to clean path)
      const guideHtml = await (await app.request('/?view=guide')).text();
      expect(guideHtml).toContain('<title>Why Post-Quantum Encryption Matters — NSA PP-26-4956 Guide — QuantaFeed</title>');
      expect(guideHtml).toContain('<link rel="canonical" href="https://www.quantafeed.com/guides/nsa-pp-26-4956-december-2026" />');
      expect(guideHtml).toContain('NSA Advisory PP-26-4956');

      // Clean micro-tool, fix, comparison, and 2026 study routes emit rich SSR HTML + JSON-LD
      const toolHtml = await (await app.request('/tools/ssh-checker')).text();
      expect(toolHtml).toContain('<link rel="canonical" href="https://www.quantafeed.com/tools/ssh-checker" />');
      expect(toolHtml).toContain('mlkem768x25519');
      expect(toolHtml).toContain('SoftwareApplication');
      expect(toolHtml).toContain('FAQPage');

      const fixHtml = await (await app.request('/fix/enable-x25519mlkem768-nginx')).text();
      expect(fixHtml).toContain('<link rel="canonical" href="https://www.quantafeed.com/fix/enable-x25519mlkem768-nginx" />');
      expect(fixHtml).toContain('ssl_ecdh_curve X25519MLKEM768');
      expect(fixHtml).toContain('TechArticle');

      const compareHtml = await (await app.request('/compare/pqc-scanners-2026')).text();
      expect(compareHtml).toContain('<link rel="canonical" href="https://www.quantafeed.com/compare/pqc-scanners-2026" />');
      expect(compareHtml).toContain('Qualys SSL Labs');

      const reportStudyHtml = await (await app.request('/reports/state-of-the-cdn-illusion-2026')).text();
      expect(reportStudyHtml).toContain('<link rel="canonical" href="https://www.quantafeed.com/reports/state-of-the-cdn-illusion-2026" />');
      expect(reportStudyHtml).toContain('State of the CDN Illusion');

      const sizeGuideHtml = await (await app.request('/guides/pqc-size-limits-what-breaks')).text();
      expect(sizeGuideHtml).toContain('<link rel="canonical" href="https://www.quantafeed.com/guides/pqc-size-limits-what-breaks" />');
      expect(sizeGuideHtml).toContain('1,232 B');
      expect(sizeGuideHtml).toContain('TechArticle');
      expect(sizeGuideHtml).toContain('FAQPage');

      const verifyHtml = await (await app.request('/verify')).text();
      expect(verifyHtml).toContain('<link rel="canonical" href="https://www.quantafeed.com/verify" />');
      expect(verifyHtml).toContain('WebApplication');
      expect(verifyHtml).toContain('FAQPage');

      // Zero-Trust Pre-Cutover Verifier API endpoints (demo + input/SSRF validation)
      const tlsDemo = await app.request('/api/verify/tls?demo=1');
      expect(tlsDemo.status).toBe(200);
      expect(((await tlsDemo.json()) as { status: string }).status).toBe('safe_to_switch');

      const dkimDemo = await app.request('/api/verify/dkim?demo=1');
      expect(dkimDemo.status).toBe(200);
      expect(((await dkimDemo.json()) as { status: string }).status).toBe('safe_to_switch');

      const jwksDemo = await app.request('/api/verify/jwks?demo=1');
      expect(jwksDemo.status).toBe(200);
      expect(((await jwksDemo.json()) as { dualKeyPublished: boolean }).dualKeyPublished).toBe(true);

      const badTls = await app.request('/api/verify/tls?staging=127.0.0.1');
      expect(badTls.status).toBe(400);

      const missingDkim = await app.request('/api/verify/dkim?domain=example.com');
      expect(missingDkim.status).toBe(400);

      // Domain route gets clean /report/:domain canonical + dynamic /og/:domain.svg social card
      const domainHtml = await (await app.request('/?domain=google.com')).text();
      expect(domainHtml).toContain('<title>google.com Quantum Safety Report &amp; Fix Playbook — QuantaFeed</title>');
      expect(domainHtml).toContain('<link rel="canonical" href="https://www.quantafeed.com/report/google.com" />');
      expect(domainHtml).toContain('https://www.quantafeed.com/og/google.com.svg');

      // Non-curated arbitrary /report/:domain sets X-Robots-Tag: noindex, follow to protect crawl budget
      const uncuratedRes = await app.request('/report/random-unlisted-host.example');
      expect(uncuratedRes.status).toBe(200);
      expect(uncuratedRes.headers.get('x-robots-tag')).toBe('noindex, follow');

      // Dynamic 1200x630 Open Graph SVG report card endpoint
      const ogRes = await app.request('/og/acme.example.svg');
      expect(ogRes.status).toBe(200);
      expect(ogRes.headers.get('content-type')).toContain('image/svg+xml');
      const ogSvg = await ogRes.text();
      expect(ogSvg).toContain('viewBox="0 0 1200 630"');
      expect(ogSvg).toContain('acme.example');

      // Malicious domain query param is rejected safely (zero XSS)
      const xssHtml = await (await app.request('/?domain=%3Cscript%3Ealert(1)%3C/script%3E')).text();
      expect(xssHtml).not.toContain('<script>alert(1)');
      expect(xssHtml).toContain('<link rel="canonical" href="https://www.quantafeed.com/" />');

      // Duplicate Render origin gets X-Robots-Tag: noindex, nofollow and Disallow: / robots.txt
      const renderHome = await app.request('https://quantafeed.onrender.com/', {
        headers: { Host: 'quantafeed.onrender.com' },
      });
      expect(renderHome.headers.get('x-robots-tag')).toBe('noindex, nofollow');

      const renderRobots = await app.request('https://quantafeed.onrender.com/robots.txt', {
        headers: { Host: 'quantafeed.onrender.com' },
      });
      expect(renderRobots.headers.get('x-robots-tag')).toBe('noindex, nofollow');
      expect(await renderRobots.text()).toContain('Disallow: /');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});



