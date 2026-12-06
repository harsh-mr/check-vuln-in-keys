import { describe, expect, it } from 'vitest';
import { classifyDeviceClass, median } from '../device-bench';
import {
  classifyProbeAttempt,
  computeNetworkVerdict,
  detectBrowserMlkemSupport,
  extractResourceTiming,
  formatNetworkShareText,
  isPrivacyOptOutEnabled,
  isStandardizedMlkemKex,
  parseCloudflareTrace,
  runNetworkTests,
  submitAnonymousNettest,
  type NettestResourceTimingSample,
} from '../nettest';

describe('Browser ML-KEM-768 verified version thresholds', () => {
  it('classifies Chrome, Edge, Opera, Firefox (desktop & Android), and Safari/iOS accurately', () => {
    // Chrome: 131+ standardized X25519MLKEM768; 130 used pre-standard Kyber draft
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      ),
    ).toMatchObject({ family: 'chrome', major: 131, supportsMlkem: true });
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
      ),
    ).toMatchObject({ family: 'chrome', major: 130, supportsMlkem: false });

    // Edge: 131+
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.51',
      ),
    ).toMatchObject({ family: 'edge', major: 131, supportsMlkem: true });
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0',
      ),
    ).toMatchObject({ family: 'edge', major: 130, supportsMlkem: false });

    // Opera: 116+ (Chromium 131)
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/116.0.0.0',
      ),
    ).toMatchObject({ family: 'opera', major: 116, supportsMlkem: true });
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36 OPR/115.0.0.0',
      ),
    ).toMatchObject({ family: 'opera', major: 115, supportsMlkem: false });

    // Firefox Desktop 132+, Android 145+
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:132.0) Gecko/20100101 Firefox/132.0',
      ),
    ).toMatchObject({ family: 'firefox', major: 132, platform: 'desktop', supportsMlkem: true });
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:131.0) Gecko/20100101 Firefox/131.0',
      ),
    ).toMatchObject({ family: 'firefox', major: 131, platform: 'desktop', supportsMlkem: false });
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Android 15; Mobile; rv:144.0) Gecko/144.0 Firefox/144.0',
      ),
    ).toMatchObject({ family: 'firefox', major: 144, platform: 'android', supportsMlkem: false });
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Android 15; Mobile; rv:145.0) Gecko/145.0 Firefox/145.0',
      ),
    ).toMatchObject({ family: 'firefox', major: 145, platform: 'android', supportsMlkem: true });

    // Safari Desktop & iOS 26+ (including Chrome on iOS via WebKit/Network.framework)
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15',
      ),
    ).toMatchObject({ family: 'safari', major: 26, supportsMlkem: true });
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15',
      ),
    ).toMatchObject({ family: 'safari', major: 18, supportsMlkem: false });
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/135.0.0.0 Mobile/15E148 Safari/604.1',
      ),
    ).toMatchObject({ family: 'chrome', platform: 'ios', supportsMlkem: false });
    expect(
      detectBrowserMlkemSupport(
        'Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/138.0.0.0 Mobile/15E148 Safari/604.1',
      ),
    ).toMatchObject({ family: 'chrome', platform: 'ios', supportsMlkem: true });
  });
});

describe('Network probe classification, Resource Timing, verdict & GPC/DNT', () => {
  it('maps fake timings and errors to exact outcomes', () => {
    expect(
      classifyProbeAttempt({
        id: 'pq_only',
        configured: false,
        browserSupportsMlkem: true,
        ok: false,
        timedOut: false,
        elapsedMs: 0,
      }),
    ).toBe('not_configured');

    expect(
      classifyProbeAttempt({
        id: 'pq_only',
        configured: true,
        browserSupportsMlkem: false,
        ok: false,
        timedOut: false,
        elapsedMs: 50,
      }),
    ).toBe('unsupported');

    expect(
      classifyProbeAttempt({
        id: 'pq_only',
        configured: true,
        browserSupportsMlkem: true,
        ok: true,
        timedOut: false,
        elapsedMs: 85,
      }),
    ).toBe('ok');

    expect(
      classifyProbeAttempt({
        id: 'pq_only',
        configured: true,
        browserSupportsMlkem: true,
        ok: false,
        timedOut: false,
        elapsedMs: 120,
      }),
    ).toBe('failed_fast');

    expect(
      classifyProbeAttempt({
        id: 'pq_only',
        configured: true,
        browserSupportsMlkem: true,
        ok: false,
        timedOut: true,
        elapsedMs: 6000,
      }),
    ).toBe('timed_out');

    expect(
      classifyProbeAttempt({
        id: 'pq_only',
        configured: true,
        browserSupportsMlkem: true,
        ok: false,
        timedOut: false,
        elapsedMs: 1400,
      }),
    ).toBe('timed_out');
  });

  it('extracts handshakeMs, totalMs, and nextHopProtocol from PerformanceResourceTiming', () => {
    const sample: NettestResourceTimingSample = {
      secureConnectionStart: 120.4,
      connectEnd: 162.9,
      duration: 215.2,
      nextHopProtocol: 'h3',
    };
    expect(extractResourceTiming(sample)).toEqual({
      handshakeMs: 42.5,
      totalMs: 215.2,
      nextHopProtocol: 'h3',
    });
  });

  it('derives ready, partly, not_ready, and unknown verdicts cleanly via runNetworkTests', async () => {
    const modernUa =
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
    const oldUa =
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15';

    // 1. All endpoints succeed + h3 protocol confirmed -> ready
    const readyRes = await runNetworkTests({
      userAgent: modernUa,
      endpoints: {
        pq_only: 'https://pq.example',
        control: 'https://ctrl.example',
        big_chain: 'https://big.example',
        h3: 'https://h3.example',
        big_dns: 'https://dns.example',
      },
      fetchImpl: (async () => new Response('{"ok":true}', { status: 200 })) as typeof fetch,
      lookupResourceTiming: (url) => ({
        secureConnectionStart: 10,
        connectEnd: 35,
        duration: 60,
        nextHopProtocol: url.includes('h3.example') ? 'h3' : 'h2',
      }),
    });
    expect(readyRes.verdict).toBe('ready');
    expect(readyRes.tests.find((t) => t.id === 'h3')?.quicConfirmed).toBe(true);
    expect(readyRes.tests.find((t) => t.id === 'pq_only')?.handshakeMs).toBe(25);

    // 2. PQ ok, but h3 fell back to h2 -> partly
    const partlyRes = await runNetworkTests({
      userAgent: modernUa,
      endpoints: {
        pq_only: 'https://pq.example',
        control: 'https://ctrl.example',
        h3: 'https://h3.example',
      },
      fetchImpl: (async () => new Response('{"ok":true}', { status: 200 })) as typeof fetch,
      lookupResourceTiming: () => ({
        secureConnectionStart: 10,
        connectEnd: 30,
        duration: 50,
        nextHopProtocol: 'h2',
      }),
    });
    expect(partlyRes.verdict).toBe('partly');

    // 3. PQ fails fast while control succeeds -> not_ready
    const notReadyRes = await runNetworkTests({
      userAgent: modernUa,
      endpoints: {
        pq_only: 'https://pq.example',
        control: 'https://ctrl.example',
      },
      nowFn: (() => {
        let t = 0;
        return () => (t += 20);
      })(),
      fetchImpl: (async (url: string | URL | Request) => {
        if (String(url).includes('pq.example')) throw new TypeError('TLS alert');
        return new Response('{"ok":true}', { status: 200 });
      }) as typeof fetch,
      lookupResourceTiming: () => null,
    });
    expect(notReadyRes.verdict).toBe('not_ready');
    expect(notReadyRes.tests.find((t) => t.id === 'pq_only')?.outcome).toBe('failed_fast');
    expect(notReadyRes.tests.find((t) => t.id === 'control')?.outcome).toBe('ok');

    // 4. Both PQ and control fail -> unknown (general network outage, not PQ-specific)
    const outageRes = await runNetworkTests({
      userAgent: modernUa,
      endpoints: {
        pq_only: 'https://pq.example',
        control: 'https://ctrl.example',
      },
      fetchImpl: (async () => {
        throw new TypeError('offline');
      }) as typeof fetch,
      lookupResourceTiming: () => null,
    });
    expect(outageRes.verdict).toBe('unknown');

    // 5. Unsupported browser -> pq_only marked unsupported, verdict unknown
    const oldBrowserRes = await runNetworkTests({
      userAgent: oldUa,
      endpoints: {
        pq_only: 'https://pq.example',
        control: 'https://ctrl.example',
      },
      fetchImpl: (async () => new Response('{"ok":true}', { status: 200 })) as typeof fetch,
      lookupResourceTiming: () => null,
    });
    expect(oldBrowserRes.tests.find((t) => t.id === 'pq_only')?.outcome).toBe('unsupported');
    expect(oldBrowserRes.verdict).toBe('unknown');

    // 6. Unconfigured -> unknown + not_configured
    const emptyRes = await runNetworkTests({ userAgent: modernUa, endpoints: {} });
    expect(emptyRes.anyConfigured).toBe(false);
    expect(emptyRes.verdict).toBe('unknown');
    expect(computeNetworkVerdict(emptyRes.tests, emptyRes.browser).headline).toContain(
      'not configured',
    );
  });

  it('honors Global Privacy Control (GPC) and Do Not Track (DNT) and skips submission', async () => {
    expect(isPrivacyOptOutEnabled({ globalPrivacyControl: true }, {})).toBe(true);
    expect(isPrivacyOptOutEnabled({ doNotTrack: '1' }, {})).toBe(true);
    expect(isPrivacyOptOutEnabled({}, { doNotTrack: '1' })).toBe(true);
    expect(isPrivacyOptOutEnabled({ globalPrivacyControl: false, doNotTrack: '0' }, {})).toBe(false);

    let called = false;
    const optedOut = await runNetworkTests({
      userAgent: 'Mozilla/5.0 Chrome/134.0.0.0 Safari/537.36',
      endpoints: { pq_only: 'https://pq.example' },
      fetchImpl: (async () => new Response('{"ok":true}', { status: 200 })) as typeof fetch,
      lookupResourceTiming: () => null,
    });
    optedOut.privacyOptOut = true;
    const sent = await submitAnonymousNettest(optedOut, {
      fetchImpl: (async () => {
        called = true;
        return new Response('{"ok":true}', { status: 202 });
      }) as typeof fetch,
    });
    expect(sent).toBe(false);
    expect(called).toBe(false);
  });

  it('classifies device class and computes medians cleanly', () => {
    expect(classifyDeviceClass({ hardwareConcurrency: 2, deviceMemory: 2 }).tier).toBe('low');
    expect(classifyDeviceClass({ hardwareConcurrency: 6, deviceMemory: 8 }).tier).toBe('mid');
    expect(classifyDeviceClass({ hardwareConcurrency: 12, deviceMemory: 16 }).tier).toBe('high');
    expect(classifyDeviceClass({}).tier).toBe('unknown');
    expect(median([9, 1, 5])).toBe(5);
    expect(median([10, 2, 4, 8])).toBe(6);
    expect(median([])).toBeNull();
  });
});

describe('Zero-VPS Cloudflare /cdn-cgi/trace auto-detection (strictly zero-PII)', () => {
  const sampleTrace = [
    'fl=735f78',
    'h=www.quantafeed.com',
    'ip=203.0.113.42',
    'ts=1796544327.000',
    'visit_scheme=https',
    'uag=Mozilla/5.0 SecretAgent',
    'colo=ORD',
    'http=http/3',
    'loc=US',
    'tls=TLSv1.3',
    'kex=X25519MLKEM768',
  ].join('\n');

  it('extracts ONLY kex, http, and tls (strictly discards ip, uag, ts, loc, colo) and rejects HTML fallbacks', () => {
    const parsed = parseCloudflareTrace(sampleTrace);
    expect(parsed).toEqual({
      kex: 'X25519MLKEM768',
      http: 'http/3',
      tls: 'TLSv1.3',
    });
    expect(Object.keys(parsed!).sort()).toEqual(['http', 'kex', 'tls']);
    expect(JSON.stringify(parsed)).not.toContain('203.0.113.42');
    expect(JSON.stringify(parsed)).not.toContain('SecretAgent');

    expect(isStandardizedMlkemKex('X25519MLKEM768')).toBe(true);
    expect(isStandardizedMlkemKex('SecP256r1MLKEM768')).toBe(true);
    expect(isStandardizedMlkemKex('X25519')).toBe(false);
    expect(isStandardizedMlkemKex('X25519Kyber768Draft00')).toBe(false);

    // SPA HTML fallback or JSON response must never be mistaken for a Cloudflare trace
    expect(parseCloudflareTrace('<!doctype html><html><body>SPA</body></html>')).toBeNull();
    expect(parseCloudflareTrace('{"ok":true}')).toBeNull();
    expect(parseCloudflareTrace('plain text without trace keys')).toBeNull();
  });

  it('auto-detects Ready, Partly, Not ready (downgrade), Unsupported browser, and SPA fallback cleanly', async () => {
    const modernUa =
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
    const oldUa =
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15';

    // 1. Live X25519MLKEM768 + HTTP/3 -> Ready
    const readyCf = await runNetworkTests({
      userAgent: modernUa,
      endpoints: {},
      fetchImpl: (async () =>
        new Response(sampleTrace, {
          status: 200,
          headers: { 'content-type': 'text/plain; charset=utf-8' },
        })) as typeof fetch,
      lookupResourceTiming: () => null,
    });
    expect(readyCf.mode).toBe('cloudflare_trace');
    expect(readyCf.anyConfigured).toBe(true);
    expect(readyCf.verdict).toBe('ready');
    expect(readyCf.tests.find((t) => t.id === 'pq_only')?.outcome).toBe('ok');
    expect(readyCf.tests.find((t) => t.id === 'pq_only')?.negotiatedKex).toBe('X25519MLKEM768');
    expect(readyCf.tests.find((t) => t.id === 'h3')?.quicConfirmed).toBe(true);
    expect(readyCf.tests.find((t) => t.id === 'big_chain')?.outcome).toBe('not_configured');
    const shareText = formatNetworkShareText(readyCf);
    expect(shareText).toContain('X25519MLKEM768');
    expect(shareText).not.toContain('203.0.113.42');

    // 2. Live X25519MLKEM768 + HTTP/2 -> Partly (PQ TLS ready, H3 not confirmed yet)
    const h2Trace = sampleTrace.replace('http=http/3', 'http=http/2');
    const partlyCf = await runNetworkTests({
      userAgent: modernUa,
      endpoints: {},
      fetchImpl: (async () =>
        new Response(h2Trace, {
          status: 200,
          headers: { 'content-type': 'text/plain' },
        })) as typeof fetch,
      lookupResourceTiming: () => null,
    });
    expect(partlyCf.mode).toBe('cloudflare_trace');
    expect(partlyCf.verdict).toBe('partly');
    expect(partlyCf.tests.find((t) => t.id === 'h3')?.quicConfirmed).toBe(false);

    // 3. Modern browser downgraded to classical X25519 (proxy/firewall) -> Not ready
    const downgradedTrace = sampleTrace.replace('kex=X25519MLKEM768', 'kex=X25519');
    const notReadyCf = await runNetworkTests({
      userAgent: modernUa,
      endpoints: {},
      fetchImpl: (async () =>
        new Response(downgradedTrace, {
          status: 200,
          headers: { 'content-type': 'text/plain' },
        })) as typeof fetch,
      lookupResourceTiming: () => null,
    });
    expect(notReadyCf.mode).toBe('cloudflare_trace');
    expect(notReadyCf.verdict).toBe('not_ready');
    expect(notReadyCf.tests.find((t) => t.id === 'pq_only')?.outcome).toBe('failed_fast');
    expect(notReadyCf.verdictSummary).toContain('X25519');

    // 4. Old Safari 18 negotiating classical X25519 -> unsupported / Browser needs update
    const oldBrowserCf = await runNetworkTests({
      userAgent: oldUa,
      endpoints: {},
      fetchImpl: (async () =>
        new Response(downgradedTrace, {
          status: 200,
          headers: { 'content-type': 'text/plain' },
        })) as typeof fetch,
      lookupResourceTiming: () => null,
    });
    expect(oldBrowserCf.mode).toBe('cloudflare_trace');
    expect(oldBrowserCf.verdict).toBe('unknown');
    expect(oldBrowserCf.tests.find((t) => t.id === 'pq_only')?.outcome).toBe('unsupported');

    // 5. HTML SPA fallback (localhost / non-Cloudflare) -> cleanly unconfigured
    const spaFallback = await runNetworkTests({
      userAgent: modernUa,
      endpoints: {},
      fetchImpl: (async () =>
        new Response('<!doctype html><html><body>QuantaFeed</body></html>', {
          status: 200,
          headers: { 'content-type': 'text/html; charset=utf-8' },
        })) as typeof fetch,
      lookupResourceTiming: () => null,
    });
    expect(spaFallback.mode).toBe('unconfigured');
    expect(spaFallback.anyConfigured).toBe(false);
    expect(spaFallback.verdict).toBe('unknown');
  });
});
