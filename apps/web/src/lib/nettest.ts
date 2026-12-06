/**
 * Client-Side Post-Quantum Network Test Engine.
 *
 * Probes optional first-party test endpoints to determine whether the user's browser
 * and network path (firewall, proxy, ISP, resolver) handle hybrid X25519MLKEM768,
 * ~16 KB certificate flights, HTTP/3 (QUIC), and >1,232-byte signed DNS replies.
 *
 * Privacy invariants:
 * - Zero third-party trackers; only hits explicitly configured test endpoints.
 * - Anonymous aggregate submission respects `navigator.globalPrivacyControl` and
 *   `navigator.doNotTrack`, and sends ONLY (browserFamily, browserMajor, test outcomes).
 */

export type NettestId = 'pq_only' | 'control' | 'big_chain' | 'h3' | 'big_dns';

export type NettestOutcome =
  | 'ok'
  | 'failed_fast'
  | 'timed_out'
  | 'unsupported'
  | 'not_configured';

export type NetworkVerdict = 'ready' | 'partly' | 'not_ready' | 'unknown';

export type NettestMode = 'endpoints' | 'cloudflare_trace' | 'unconfigured';

export interface CloudflareTraceInfo {
  kex: string;
  http: string | null;
  tls: string | null;
}

export type NettestBrowserFamily =
  | 'chrome'
  | 'edge'
  | 'firefox'
  | 'safari'
  | 'opera'
  | 'brave'
  | 'other';

export interface NettestEndpointsConfig {
  pq_only?: string;
  control?: string;
  big_chain?: string;
  h3?: string;
  big_dns?: string;
}

export interface BrowserMlkemSupport {
  family: NettestBrowserFamily;
  major: number;
  platform: 'desktop' | 'android' | 'ios' | 'unknown';
  /** true = browser ships X25519MLKEM768 (0x11EC) by default; false = too old; null = unknown browser. */
  supportsMlkem: boolean | null;
  /** Minimum browser/OS major version required for default standardized X25519MLKEM768. */
  minSupportedMajor: number | null;
  note: string;
}

export interface NettestResourceTimingSample {
  connectEnd?: number;
  secureConnectionStart?: number;
  duration?: number;
  nextHopProtocol?: string;
}

export interface NettestSingleResult {
  id: NettestId;
  label: string;
  simpleLabel: string;
  endpointUrl: string | null;
  outcome: NettestOutcome;
  handshakeMs: number | null;
  totalMs: number | null;
  nextHopProtocol: string | null;
  /** For `h3`, true when `nextHopProtocol` or edge trace confirms HTTP/3 (QUIC). */
  quicConfirmed?: boolean;
  /** For `h3` in Cloudflare mode, true when the connection used HTTP/2 (normal on first visit before Alt-Svc caches). */
  quicPending?: boolean;
  /** Live negotiated TLS key-exchange group (e.g. `X25519MLKEM768`) when confirmed via Cloudflare edge trace. */
  negotiatedKex?: string | null;
  /** Live negotiated TLS version (e.g. `TLSv1.3`) when confirmed via Cloudflare edge trace. */
  negotiatedTls?: string | null;
  httpStatus?: number | null;
  detail: string;
}

export interface NettestRunResult {
  ranAt: string;
  mode: NettestMode;
  browser: BrowserMlkemSupport;
  verdict: NetworkVerdict;
  verdictHeadline: string;
  verdictSummary: string;
  anyConfigured: boolean;
  cloudflareTrace?: CloudflareTraceInfo | null;
  tests: NettestSingleResult[];
  privacyOptOut: boolean;
}

/**
 * Verified minimum major versions that enable standardized RFC 10024 `X25519MLKEM768`
 * (code point 0x11EC) by default.
 *
 * Primary vendor references verified Dec 2026:
 * - Chrome 131+ (Desktop & Android, BoringSSL; 124–130 used pre-standard X25519Kyber768)
 *   Ref: Cloudflare SSL/TLS PQC Support docs; Microsoft Post-Quantum Crypto Tech Blog (Dec 2026)
 * - Microsoft Edge 131+ (Desktop & Android, Chromium/BoringSSL)
 *   Ref: Cloudflare SSL/TLS PQC Support docs; Microsoft Post-Quantum Crypto Tech Blog (Dec 2026)
 * - Opera 116+ (Chromium 131)
 *   Ref: Cloudflare SSL/TLS PQC Support docs
 * - Mozilla Firefox 132+ (Desktop; HTTP/3 PQ in 135+), 145+ (Android)
 *   Ref: Mozilla Firefox 132.0 release notes; Cloudflare SSL/TLS PQC Support docs
 * - Apple Safari 26+ / iOS 26+ / iPadOS 26+ / macOS Tahoe 26+ (system URLSession / Network.framework;
 *   all iOS browsers — Safari, Chrome/CriOS, Firefox/FxiOS, Edge/EdgiOS — share the iOS TLS stack)
 *   Ref: Apple Support HT122756 ("Prepare your network for quantum-secure encryption in TLS")
 */
export const BROWSER_MLKEM_THRESHOLDS = {
  chrome: { desktop: 131, android: 131 },
  edge: { desktop: 131, android: 131 },
  opera: { desktop: 116, android: 116 },
  brave: { desktop: 131, android: 131 },
  firefox: { desktop: 132, android: 145 },
  safari: { desktop: 26, ios: 26 },
  iosNetworkStack: 26,
} as const;

export const FAST_FAILURE_THRESHOLD_MS = 300;
export const DEFAULT_NETTEST_TIMEOUT_MS = 6000;

export const NETTEST_METADATA: Record<
  NettestId,
  { label: string; simpleLabel: string; description: string }
> = {
  pq_only: {
    label: 'PQ-only TLS (X25519MLKEM768)',
    simpleLabel: 'Quantum-safe handshake',
    description: 'Server accepts only TLS 1.3 X25519MLKEM768 (~1.5 KB ClientHello).',
  },
  control: {
    label: 'Classical TLS control',
    simpleLabel: 'Standard HTTPS baseline',
    description: 'Same host with classical curves only, used to isolate PQ-specific blocks.',
  },
  big_chain: {
    label: 'Large cert flight (~16 KB)',
    simpleLabel: 'Large security certificate',
    description: 'Tests whether your network handles post-quantum-sized ~16 KB server flights.',
  },
  h3: {
    label: 'HTTP/3 (QUIC)',
    simpleLabel: 'Fast UDP / HTTP/3',
    description: 'Checks whether UDP/443 QUIC reaches the endpoint (nextHopProtocol = h3).',
  },
  big_dns: {
    label: 'Large DNSSEC (>1,232 B)',
    simpleLabel: 'Large DNS lookup',
    description: 'Hostname requiring a >1,232-byte signed DNS answer (EDNS0 / TCP-53 fallback).',
  },
};

export const NETTEST_ORDER: readonly NettestId[] = [
  'pq_only',
  'control',
  'big_chain',
  'h3',
  'big_dns',
];

/**
 * Parses a User-Agent string (with optional UA-CH Brave hint) into browser family,
 * major version, platform, and verified `X25519MLKEM768` support status.
 */
export function detectBrowserMlkemSupport(
  userAgent: string,
  options?: { isBrave?: boolean },
): BrowserMlkemSupport {
  const ua = userAgent || '';
  const isIos = /\b(?:iPhone|iPad|iPod)\b/i.test(ua);
  const isAndroid = /\bAndroid\b/i.test(ua);
  const platform: BrowserMlkemSupport['platform'] = isIos
    ? 'ios'
    : isAndroid
      ? 'android'
      : ua.length > 0
        ? 'desktop'
        : 'unknown';

  // On iOS/iPadOS, all browsers (Safari, CriOS, FxiOS, EdgiOS) use Apple's URLSession / Network.framework.
  if (isIos) {
    const versionMatch = /\bVersion\/(\d+)/i.exec(ua);
    const osMatch = /\b(?:CPU (?:iPhone )?OS|iPad; CPU OS)\s+(\d+)[._]/i.exec(ua);
    const safariMajor = versionMatch ? Number.parseInt(versionMatch[1]!, 10) : 0;
    const osMajor = osMatch ? Number.parseInt(osMatch[1]!, 10) : 0;
    const effectiveMajor = Math.max(safariMajor, osMajor);

    let family: NettestBrowserFamily = 'safari';
    if (/\bEdgiOS\//i.test(ua)) family = 'edge';
    else if (/\bCriOS\//i.test(ua)) family = 'chrome';
    else if (/\bFxiOS\//i.test(ua)) family = 'firefox';

    if (effectiveMajor === 0) {
      return {
        family,
        major: 0,
        platform: 'ios',
        supportsMlkem: null,
        minSupportedMajor: BROWSER_MLKEM_THRESHOLDS.iosNetworkStack,
        note: 'Could not determine iOS version; iOS 26+ enables X25519MLKEM768 by default.',
      };
    }

    const ok = effectiveMajor >= BROWSER_MLKEM_THRESHOLDS.iosNetworkStack;
    return {
      family,
      major: effectiveMajor,
      platform: 'ios',
      supportsMlkem: ok,
      minSupportedMajor: BROWSER_MLKEM_THRESHOLDS.iosNetworkStack,
      note: ok
        ? `iOS ${effectiveMajor} ships X25519MLKEM768 by default in Apple Network.framework.`
        : `iOS ${effectiveMajor} predates iOS 26 (Apple enabled X25519MLKEM768 by default in iOS 26).`,
    };
  }

  // Edge (must check before Chrome because Edge UA contains Chrome/)
  const edgeMatch = /\bEdg(?:A)?\/(\d+)/i.exec(ua);
  if (edgeMatch) {
    const major = Number.parseInt(edgeMatch[1]!, 10);
    const min = isAndroid
      ? BROWSER_MLKEM_THRESHOLDS.edge.android
      : BROWSER_MLKEM_THRESHOLDS.edge.desktop;
    const ok = major >= min;
    return {
      family: 'edge',
      major,
      platform,
      supportsMlkem: ok,
      minSupportedMajor: min,
      note: ok
        ? `Edge ${major} enables X25519MLKEM768 by default (Edge ${min}+).`
        : `Edge ${major} predates Edge ${min}, which enabled standardized X25519MLKEM768.`,
    };
  }

  // Opera (must check before Chrome because Opera UA contains Chrome/)
  const operaMatch = /\bOPR\/(\d+)/i.exec(ua);
  if (operaMatch) {
    const major = Number.parseInt(operaMatch[1]!, 10);
    const min = isAndroid
      ? BROWSER_MLKEM_THRESHOLDS.opera.android
      : BROWSER_MLKEM_THRESHOLDS.opera.desktop;
    const ok = major >= min;
    return {
      family: 'opera',
      major,
      platform,
      supportsMlkem: ok,
      minSupportedMajor: min,
      note: ok
        ? `Opera ${major} enables X25519MLKEM768 by default (Opera ${min}+ / Chromium 131+).`
        : `Opera ${major} predates Opera ${min} (Chromium 131), which enabled X25519MLKEM768.`,
    };
  }

  // Firefox
  const ffMatch = /\bFirefox\/(\d+)/i.exec(ua);
  if (ffMatch) {
    const major = Number.parseInt(ffMatch[1]!, 10);
    const min = isAndroid
      ? BROWSER_MLKEM_THRESHOLDS.firefox.android
      : BROWSER_MLKEM_THRESHOLDS.firefox.desktop;
    const ok = major >= min;
    return {
      family: 'firefox',
      major,
      platform,
      supportsMlkem: ok,
      minSupportedMajor: min,
      note: ok
        ? `Firefox ${major} (${isAndroid ? 'Android' : 'Desktop'}) enables X25519MLKEM768 by default (Firefox ${min}+).`
        : `Firefox ${major} (${isAndroid ? 'Android' : 'Desktop'}) predates Firefox ${min}, which enabled X25519MLKEM768 by default.`,
    };
  }

  // Chrome / HeadlessChrome / Brave / Chromium
  const chromeMatch = /\b(?:HeadlessChrome|Chrome|Chromium)\/(\d+)/i.exec(ua);
  if (chromeMatch) {
    const major = Number.parseInt(chromeMatch[1]!, 10);
    const family: NettestBrowserFamily = options?.isBrave ? 'brave' : 'chrome';
    const min = isAndroid
      ? BROWSER_MLKEM_THRESHOLDS.chrome.android
      : BROWSER_MLKEM_THRESHOLDS.chrome.desktop;
    const ok = major >= min;
    const displayName = family === 'brave' ? 'Brave (Chromium)' : 'Chrome';
    return {
      family,
      major,
      platform,
      supportsMlkem: ok,
      minSupportedMajor: min,
      note: ok
        ? `${displayName} ${major} enables standardized X25519MLKEM768 by default (Chromium ${min}+).`
        : major >= 124
          ? `${displayName} ${major} only shipped pre-standard X25519Kyber768; update to ${min}+ for standardized X25519MLKEM768.`
          : `${displayName} ${major} predates Chromium ${min} and lacks X25519MLKEM768.`,
    };
  }

  // Desktop Safari (contains Safari/ and Version/ without Chrome/Chromium)
  // Note: Apple ships X25519MLKEM768 in macOS Tahoe 26's Network.framework, not in Safari itself,
  // and desktop Safari 26 also runs on older macOS versions while freezing the UA at `Mac OS X 10_15_7`.
  const safariVersionMatch = /\bVersion\/(\d+)/i.exec(ua);
  if (/\bSafari\//i.test(ua) && safariVersionMatch) {
    const major = Number.parseInt(safariVersionMatch[1]!, 10);
    const min = BROWSER_MLKEM_THRESHOLDS.safari.desktop;
    const meetsVersion = major >= min;
    return {
      family: 'safari',
      major,
      platform,
      supportsMlkem: meetsVersion ? null : false,
      minSupportedMajor: min,
      note: meetsVersion
        ? `Safari ${major} requires macOS Tahoe 26+ for X25519MLKEM768 (older macOS versions use classical TLS even with Safari ${major}).`
        : `Safari ${major} predates Safari ${min} (macOS Tahoe 26), which enabled X25519MLKEM768 by default.`,
    };
  }

  return {
    family: 'other',
    major: 0,
    platform,
    supportsMlkem: null,
    minSupportedMajor: null,
    note: 'Browser version not recognized; results will be inferred from live endpoint probes.',
  };
}

/**
 * Reads optional `VITE_NETTEST_*` endpoints from Vite's `import.meta.env`.
 */
export function readConfiguredNettestEndpoints(
  env: Record<string, string | boolean | undefined> = (
    import.meta as unknown as { env?: Record<string, string | boolean | undefined> }
  ).env ?? {},
): NettestEndpointsConfig {
  const clean = (val: string | boolean | undefined): string | undefined => {
    if (typeof val !== 'string') return undefined;
    const trimmed = val.trim().replace(/\/+$/, '');
    return trimmed.length > 0 ? trimmed : undefined;
  };
  return {
    pq_only: clean(env.VITE_NETTEST_PQ_ONLY),
    control: clean(env.VITE_NETTEST_CONTROL),
    big_chain: clean(env.VITE_NETTEST_BIG_CHAIN),
    h3: clean(env.VITE_NETTEST_H3),
    big_dns: clean(env.VITE_NETTEST_BIG_DNS),
  };
}

export function buildProbeUrl(baseEndpoint: string, cacheBust = Date.now()): string {
  const trimmed = baseEndpoint.trim().replace(/\/+$/, '');
  const hasExplicitLeaf =
    /\.json$/i.test(trimmed) || /\/nettest\/mock\/(?:ok|fail|timeout)$/i.test(trimmed);
  const pathUrl = hasExplicitLeaf ? trimmed : `${trimmed}/probe.json`;
  const sep = pathUrl.includes('?') ? '&' : '?';
  return `${pathUrl}${sep}t=${cacheBust}`;
}

/**
 * Extracts TLS handshake duration (`connectEnd - secureConnectionStart`), total duration,
 * and `nextHopProtocol` from a `PerformanceResourceTiming` entry.
 */
export function extractResourceTiming(entry: NettestResourceTimingSample | null | undefined): {
  handshakeMs: number | null;
  totalMs: number | null;
  nextHopProtocol: string | null;
} {
  if (!entry) {
    return { handshakeMs: null, totalMs: null, nextHopProtocol: null };
  }
  const hasTls =
    typeof entry.secureConnectionStart === 'number' &&
    entry.secureConnectionStart > 0 &&
    typeof entry.connectEnd === 'number' &&
    entry.connectEnd >= entry.secureConnectionStart;
  const handshakeMs = hasTls
    ? Math.round((entry.connectEnd! - entry.secureConnectionStart!) * 10) / 10
    : null;
  const totalMs =
    typeof entry.duration === 'number' && Number.isFinite(entry.duration) && entry.duration >= 0
      ? Math.round(entry.duration * 10) / 10
      : null;
  const proto =
    typeof entry.nextHopProtocol === 'string' && entry.nextHopProtocol.trim().length > 0
      ? entry.nextHopProtocol.trim().toLowerCase()
      : null;
  return { handshakeMs, totalMs, nextHopProtocol: proto };
}

/**
 * Pure outcome classifier for a single probe attempt.
 */
export function classifyProbeAttempt(params: {
  id: NettestId;
  configured: boolean;
  browserSupportsMlkem: boolean | null;
  ok: boolean;
  timedOut: boolean;
  httpStatus?: number | null;
  elapsedMs: number;
  errorMessage?: string;
}): NettestOutcome {
  if (!params.configured) return 'not_configured';
  if (params.id === 'pq_only' && params.browserSupportsMlkem === false) {
    return 'unsupported';
  }
  if (params.ok) return 'ok';
  if (params.timedOut) return 'timed_out';
  if (typeof params.httpStatus === 'number' && params.httpStatus >= 400) {
    return params.elapsedMs < FAST_FAILURE_THRESHOLD_MS ? 'failed_fast' : 'timed_out';
  }
  return params.elapsedMs < FAST_FAILURE_THRESHOLD_MS ? 'failed_fast' : 'timed_out';
}

export const DEFAULT_CLOUDFLARE_TRACE_URL = '/cdn-cgi/trace';

/**
 * Parses a Cloudflare `/cdn-cgi/trace` plain-text response strictly for non-PII
 * transport fields (`kex`, `http`, `tls`).
 *
 * Hard zero-PII rule: `ip`, `uag`, `ts`, `loc`, `colo`, `fl`, `h`, etc. are
 * NEVER extracted, stored, or returned. Also rejects HTML SPA fallbacks.
 */
export function parseCloudflareTrace(body: string): CloudflareTraceInfo | null {
  if (!body || body.length > 8192) return null;
  const trimmedStart = body.trimStart();
  if (trimmedStart.startsWith('<') || trimmedStart.startsWith('{')) return null;

  let kex: string | null = null;
  let http: string | null = null;
  let tls: string | null = null;

  for (const rawLine of body.split(/\r?\n/)) {
    const eq = rawLine.indexOf('=');
    if (eq <= 0) continue;
    const key = rawLine.slice(0, eq).trim().toLowerCase();
    const val = rawLine.slice(eq + 1).trim();
    if (!val) continue;

    if (key === 'kex') {
      if (/^[A-Za-z0-9_.-]{2,64}$/.test(val)) kex = val;
    } else if (key === 'http') {
      if (/^(?:http\/\d(?:\.\d)?|h[23][A-Za-z0-9_-]*)$/i.test(val)) http = val.toLowerCase();
    } else if (key === 'tls') {
      if (/^TLSv1(?:\.[0-3])?$/i.test(val)) tls = val;
    }
  }

  // Require both a valid key-exchange token and either TLS or HTTP protocol line
  // so arbitrary plain-text pages or error responses are never misread as traces.
  if (!kex || (!tls && !http)) return null;
  return { kex, http, tls };
}

/**
 * Returns true when a Cloudflare `kex=` value confirms standardized FIPS 203 ML-KEM
 * (e.g. `X25519MLKEM768`, `SecP256r1MLKEM768`). Returns false for classical groups
 * (`X25519`, `P-256`) and pre-standard Kyber drafts (`X25519Kyber768Draft00`).
 */
export function isStandardizedMlkemKex(kex: string | null | undefined): boolean {
  if (!kex) return false;
  return /mlkem/i.test(kex);
}

/**
 * Normalizes Cloudflare trace `http=` strings (`http/3`, `http/2`, `http/1.1`)
 * into standard ALPN `nextHopProtocol` tokens (`h3`, `h2`, `http/1.1`).
 */
export function normalizeTraceHttpProtocol(http: string | null | undefined): string | null {
  if (!http) return null;
  const lower = http.trim().toLowerCase();
  if (lower === 'http/3' || lower.startsWith('h3')) return 'h3';
  if (lower === 'http/2' || lower === 'h2') return 'h2';
  if (lower === 'http/1.1' || lower === 'http/1.0') return lower;
  return lower.length > 0 ? lower : null;
}

/**
 * Derives the overall network readiness verdict (`ready`, `partly`, `not_ready`, `unknown`)
 * primarily by comparing `pq_only` against `control`, plus secondary checks (`big_chain`, `h3`, `big_dns`).
 */
export function computeNetworkVerdict(
  tests: readonly NettestSingleResult[],
  browser: BrowserMlkemSupport,
): { verdict: NetworkVerdict; headline: string; summary: string } {
  const byId = new Map<NettestId, NettestSingleResult>(tests.map((t) => [t.id, t]));
  const pq = byId.get('pq_only');
  const control = byId.get('control');
  const anyConfigured = tests.some((t) => t.outcome !== 'not_configured');

  if (!anyConfigured) {
    return {
      verdict: 'unknown',
      headline: 'Test servers not configured',
      summary:
        'Serve behind Cloudflare (auto-uses /cdn-cgi/trace) or set VITE_NETTEST_* endpoints to test live post-quantum TLS and HTTP/3 from this browser.',
    };
  }

  if (pq?.outcome === 'unsupported' || (pq?.outcome !== 'ok' && browser.supportsMlkem === false)) {
    if (browser.supportsMlkem === null && pq?.negotiatedKex) {
      return {
        verdict: 'unknown',
        headline: 'Post-quantum TLS not used on this connection',
        summary: pq.detail,
      };
    }
    return {
      verdict: 'unknown',
      headline: 'Browser needs an update first',
      summary: `${browser.note} Update your browser before testing whether your network allows hybrid post-quantum TLS.`,
    };
  }

  if (!pq || pq.outcome === 'not_configured') {
    const others = tests.filter((t) => t.outcome !== 'not_configured');
    const anyFail = others.some((t) => t.outcome === 'failed_fast' || t.outcome === 'timed_out');
    return {
      verdict: anyFail ? 'partly' : 'unknown',
      headline: anyFail ? 'Partly ready (PQ-only endpoint unset)' : 'PQ-only endpoint not configured',
      summary:
        'Configure VITE_NETTEST_PQ_ONLY and VITE_NETTEST_CONTROL to compare post-quantum vs. classical TLS on this network.',
    };
  }

  if (pq.outcome === 'failed_fast' || pq.outcome === 'timed_out') {
    if (pq.negotiatedKex && control?.outcome === 'ok') {
      return {
        verdict: 'not_ready',
        headline: 'Your network handles post-quantum: Not ready',
        summary: `HTTPS connected over classical ${pq.negotiatedKex} instead of X25519MLKEM768 — a corporate proxy, antivirus HTTPS scanner, or firewall likely downgraded post-quantum key exchange.`,
      };
    }
    if (control?.outcome === 'ok') {
      const reason =
        pq.outcome === 'timed_out'
          ? 'timed out (likely dropped by a firewall or DPI middlebox on the larger ~1.5 KB ClientHello)'
          : 'was refused quickly (TLS alert or proxy stripping X25519MLKEM768)';
      return {
        verdict: 'not_ready',
        headline: 'Your network handles post-quantum: Not ready',
        summary: `Classical HTTPS succeeded (${control.totalMs ?? '?'} ms), but the X25519MLKEM768-only endpoint ${reason}.`,
      };
    }
    if (control && (control.outcome === 'failed_fast' || control.outcome === 'timed_out')) {
      return {
        verdict: 'unknown',
        headline: 'Could not reach test servers',
        summary:
          'Both the post-quantum and classical control endpoints failed — check your internet connection or whether the test domain is blocked.',
      };
    }
    return {
      verdict: 'not_ready',
      headline: 'Your network handles post-quantum: Not ready',
      summary: `The X25519MLKEM768-only endpoint ${pq.outcome === 'timed_out' ? 'timed out' : 'failed fast'}, and no classical control endpoint was configured to rule out a general outage.`,
    };
  }

  // pq_only === 'ok'! Check secondary limits (big_chain, h3, big_dns)
  const secondaryIssues: string[] = [];
  const bigChain = byId.get('big_chain');
  if (bigChain && (bigChain.outcome === 'failed_fast' || bigChain.outcome === 'timed_out')) {
    secondaryIssues.push('large ~16 KB cert chain failed');
  }
  const h3 = byId.get('h3');
  if (h3 && (h3.outcome === 'failed_fast' || h3.outcome === 'timed_out')) {
    secondaryIssues.push('HTTP/3 endpoint failed');
  } else if (
    h3 &&
    h3.outcome === 'ok' &&
    h3.nextHopProtocol &&
    !h3.quicConfirmed &&
    !h3.quicPending
  ) {
    secondaryIssues.push(`HTTP/3 fell back to ${h3.nextHopProtocol} (UDP/443 QUIC may be blocked)`);
  }
  const bigDns = byId.get('big_dns');
  if (bigDns && (bigDns.outcome === 'failed_fast' || bigDns.outcome === 'timed_out')) {
    secondaryIssues.push('>1,232 B signed DNS failed');
  }

  if (secondaryIssues.length > 0) {
    const pqLabel = pq.negotiatedKex ? `Confirmed live ${pq.negotiatedKex} TLS` : 'Hybrid X25519MLKEM768 TLS works';
    return {
      verdict: 'partly',
      headline: 'Your network handles post-quantum: Partly',
      summary: `${pqLabel}, but secondary checks hit snags: ${secondaryIssues.join('; ')}.`,
    };
  }

  if (pq.negotiatedKex) {
    const h3Clause = h3?.quicConfirmed
      ? ' and HTTP/3 (QUIC)'
      : h3?.quicPending
        ? ' (HTTP/3 not used on this connection yet — re-run to check)'
        : '';
    return {
      verdict: 'ready',
      headline: 'Your network handles post-quantum: Ready',
      summary: `Confirmed live ${pq.negotiatedKex}${pq.negotiatedTls ? ` (${pq.negotiatedTls})` : ''} key exchange${h3Clause} on your connection.`,
    };
  }

  return {
    verdict: 'ready',
    headline: 'Your network handles post-quantum: Ready',
    summary:
      'Your browser and network negotiated hybrid X25519MLKEM768 cleanly and passed every configured post-quantum size and transport check.',
  };
}

/**
 * Honors browser-level Global Privacy Control (GPC) and Do Not Track (DNT).
 */
export function isPrivacyOptOutEnabled(
  nav: { globalPrivacyControl?: boolean; doNotTrack?: string | null } | undefined =
    typeof navigator !== 'undefined'
      ? (navigator as Navigator & { globalPrivacyControl?: boolean })
      : undefined,
  win: { doNotTrack?: string | null } | undefined =
    typeof window !== 'undefined' ? (window as Window & { doNotTrack?: string | null }) : undefined,
): boolean {
  if (nav?.globalPrivacyControl === true) return true;
  const dnt = nav?.doNotTrack ?? win?.doNotTrack;
  if (dnt === '1' || dnt === 'yes') return true;
  return false;
}

export interface RunNetworkTestsOptions {
  endpoints?: NettestEndpointsConfig;
  /**
   * Same-origin Cloudflare trace URL to auto-probe when no `VITE_NETTEST_*` endpoints
   * are configured (defaults to `'/cdn-cgi/trace'`). Pass `null` to disable auto-trace.
   */
  cloudflareTraceUrl?: string | null;
  timeoutMs?: number;
  userAgent?: string;
  isBrave?: boolean;
  fetchImpl?: typeof fetch;
  nowFn?: () => number;
  lookupResourceTiming?: (url: string) => NettestResourceTimingSample | null;
}

function defaultLookupResourceTiming(url: string): NettestResourceTimingSample | null {
  if (typeof performance === 'undefined' || typeof performance.getEntriesByName !== 'function') {
    return null;
  }
  const entries = performance.getEntriesByName(url, 'resource');
  if (!entries || entries.length === 0) return null;
  const last = entries[entries.length - 1] as PerformanceResourceTiming;
  return {
    connectEnd: last.connectEnd,
    secureConnectionStart: last.secureConnectionStart,
    duration: last.duration,
    nextHopProtocol: last.nextHopProtocol,
  };
}

function describeSingleOutcome(
  id: NettestId,
  outcome: NettestOutcome,
  totalMs: number | null,
  proto: string | null,
  browser: BrowserMlkemSupport,
): string {
  if (outcome === 'not_configured') return 'Not configured in this environment.';
  if (outcome === 'unsupported') return browser.note;
  if (outcome === 'ok') {
    if (id === 'h3') {
      if (proto && proto.startsWith('h3')) {
        return `Confirmed HTTP/3 (QUIC) via ${proto}${totalMs !== null ? ` in ${Math.round(totalMs)} ms` : ''}.`;
      }
      if (proto) {
        return `Connected over ${proto} instead of HTTP/3 — UDP/443 QUIC may be blocked or still warming up.`;
      }
      return `Connected${totalMs !== null ? ` in ${Math.round(totalMs)} ms` : ''} (browser did not expose nextHopProtocol).`;
    }
    return `Succeeded${totalMs !== null ? ` in ${Math.round(totalMs)} ms` : ''}${proto ? ` (${proto})` : ''}.`;
  }
  if (outcome === 'failed_fast') {
    return `Refused or TLS alert in ${totalMs !== null ? `${Math.round(totalMs)} ms` : '<300 ms'}.`;
  }
  return `Timed out / dropped after ${totalMs !== null ? `${Math.round(totalMs)} ms` : 'timeout'}.`;
}

async function probeCloudflareEdgeTrace(params: {
  traceBaseUrl: string;
  timeoutMs: number;
  fetchFn: typeof fetch;
  nowFn: () => number;
  lookupTiming: (url: string) => NettestResourceTimingSample | null;
  browser: BrowserMlkemSupport;
}): Promise<{ trace: CloudflareTraceInfo; tests: NettestSingleResult[] } | null> {
  const { traceBaseUrl, timeoutMs, fetchFn, nowFn, lookupTiming, browser } = params;
  const sep = traceBaseUrl.includes('?') ? '&' : '?';
  const url = `${traceBaseUrl}${sep}t=${Date.now() + Math.floor(Math.random() * 1000)}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const t0 = nowFn();

  let trace: CloudflareTraceInfo | null = null;
  let httpStatus: number | null = null;
  try {
    const res = await fetchFn(url, {
      method: 'GET',
      cache: 'no-store',
      credentials: 'omit',
      signal: controller.signal,
    });
    httpStatus = res.status;
    if (!res.ok) return null;
    const contentType = res.headers?.get?.('content-type')?.toLowerCase() ?? '';
    if (contentType.includes('text/html') || contentType.includes('application/json')) {
      return null;
    }
    const text = await res.text();
    trace = parseCloudflareTrace(text);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }

  if (!trace) return null;

  const elapsedMs = Math.max(0, Math.round((nowFn() - t0) * 10) / 10);
  const timing = extractResourceTiming(lookupTiming(url));
  const totalMs = timing.totalMs ?? elapsedMs;
  const proto = normalizeTraceHttpProtocol(trace.http) ?? timing.nextHopProtocol;
  const quicConfirmed = Boolean(proto && proto.startsWith('h3'));
  const quicPending = !quicConfirmed;
  const pqConfirmed = isStandardizedMlkemKex(trace.kex);

  const pqOutcome: NettestOutcome = pqConfirmed
    ? 'ok'
    : browser.supportsMlkem === true
      ? 'failed_fast'
      : 'unsupported';

  const pqDetail = pqConfirmed
    ? `Confirmed live ${trace.kex} key exchange via Cloudflare edge (${trace.tls ?? 'TLS 1.3'}${proto ? `, ${proto}` : ''}, ${Math.round(totalMs)} ms).`
    : browser.supportsMlkem === false
      ? `${browser.note} Live connection negotiated classical ${trace.kex}.`
      : browser.supportsMlkem === null
        ? browser.family === 'safari' && browser.platform === 'desktop'
          ? `Needs macOS Tahoe 26+ for X25519MLKEM768; your connection used classical ${trace.kex} (${trace.tls ?? 'TLS'}).`
          : `Connection used classical ${trace.kex} (${trace.tls ?? 'TLS'}) — your browser may not enable X25519MLKEM768 by default, or a proxy downgraded TLS.`
        : `Negotiated ${trace.kex} instead of X25519MLKEM768 (${trace.tls ?? 'TLS'}) — a corporate proxy, antivirus HTTPS scanner, or firewall likely downgraded post-quantum key exchange.`;

  const h3Detail = quicConfirmed
    ? `Confirmed HTTP/3 (QUIC over UDP/443) via Cloudflare edge in ${Math.round(totalMs)} ms.`
    : proto
      ? `HTTP/3 not used on this connection yet (fetched over ${proto}) — normal on a first visit before Alt-Svc caches; click Re-run test to check.`
      : `HTTP/3 not confirmed in ${Math.round(totalMs)} ms (re-run to check).`;

  const tests: NettestSingleResult[] = [
    {
      id: 'pq_only',
      label: 'Key exchange used',
      simpleLabel: 'Quantum-safe key exchange',
      endpointUrl: traceBaseUrl,
      outcome: pqOutcome,
      handshakeMs: timing.handshakeMs,
      totalMs,
      nextHopProtocol: proto,
      negotiatedKex: trace.kex,
      negotiatedTls: trace.tls,
      httpStatus,
      detail: pqDetail,
    },
    {
      id: 'control',
      label: 'HTTPS reachable',
      simpleLabel: 'HTTPS reachable',
      endpointUrl: traceBaseUrl,
      outcome: 'ok',
      handshakeMs: timing.handshakeMs,
      totalMs,
      nextHopProtocol: proto,
      negotiatedKex: trace.kex,
      negotiatedTls: trace.tls,
      httpStatus,
      detail: `HTTPS connection reached Cloudflare edge (${trace.tls ?? 'TLS'}${proto ? `, ${proto}` : ''}, ${Math.round(totalMs)} ms).`,
    },
    {
      id: 'big_chain',
      label: NETTEST_METADATA.big_chain.label,
      simpleLabel: NETTEST_METADATA.big_chain.simpleLabel,
      endpointUrl: null,
      outcome: 'not_configured',
      handshakeMs: null,
      totalMs: null,
      nextHopProtocol: null,
      httpStatus: null,
      detail: 'Optional custom VPS probe (not required for live Cloudflare edge PQ & HTTP/3 check).',
    },
    {
      id: 'h3',
      label: NETTEST_METADATA.h3.label,
      simpleLabel: NETTEST_METADATA.h3.simpleLabel,
      endpointUrl: traceBaseUrl,
      outcome: 'ok',
      handshakeMs: timing.handshakeMs,
      totalMs,
      nextHopProtocol: proto,
      quicConfirmed,
      quicPending,
      negotiatedKex: trace.kex,
      negotiatedTls: trace.tls,
      httpStatus,
      detail: h3Detail,
    },
    {
      id: 'big_dns',
      label: NETTEST_METADATA.big_dns.label,
      simpleLabel: NETTEST_METADATA.big_dns.simpleLabel,
      endpointUrl: null,
      outcome: 'not_configured',
      handshakeMs: null,
      totalMs: null,
      nextHopProtocol: null,
      httpStatus: null,
      detail: 'Optional custom DNSSEC zone probe (not required for live Cloudflare edge PQ & HTTP/3 check).',
    },
  ];

  return { trace, tests };
}

/**
 * Runs all configured client-side network tests and returns a classified `NettestRunResult`.
 *
 * When no `VITE_NETTEST_*` endpoints are configured, automatically checks same-origin
 * `/cdn-cgi/trace` (zero-VPS Cloudflare edge mode) for real negotiated `kex=` and `http=`.
 */
export async function runNetworkTests(
  options: RunNetworkTestsOptions = {},
): Promise<NettestRunResult> {
  const endpoints = options.endpoints ?? readConfiguredNettestEndpoints();
  const timeoutMs = options.timeoutMs ?? DEFAULT_NETTEST_TIMEOUT_MS;
  const fetchFn: typeof fetch =
    options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  const nowFn =
    options.nowFn ??
    (() => (typeof performance !== 'undefined' ? performance.now() : Date.now()));
  const lookupTiming = options.lookupResourceTiming ?? defaultLookupResourceTiming;

  const ua =
    options.userAgent ?? (typeof navigator !== 'undefined' ? navigator.userAgent : '');
  const isBrave =
    options.isBrave ??
    (typeof navigator !== 'undefined' &&
      typeof (navigator as Navigator & { brave?: { isBrave?: () => Promise<boolean> } }).brave
        ?.isBrave === 'function'
      ? await (navigator as Navigator & { brave: { isBrave: () => Promise<boolean> } }).brave
          .isBrave()
          .catch(() => false)
      : false);
  const browser = detectBrowserMlkemSupport(ua, { isBrave });
  const privacyOptOut = isPrivacyOptOutEnabled();

  const hasExplicitEndpoints = NETTEST_ORDER.some((id) => Boolean(endpoints[id]?.trim()));

  // Zero-VPS automatic Cloudflare edge detection when no custom VITE_NETTEST_* endpoints are set
  if (!hasExplicitEndpoints && options.cloudflareTraceUrl !== null) {
    const cfResult = await probeCloudflareEdgeTrace({
      traceBaseUrl: options.cloudflareTraceUrl ?? DEFAULT_CLOUDFLARE_TRACE_URL,
      timeoutMs,
      fetchFn,
      nowFn,
      lookupTiming,
      browser,
    });
    if (cfResult) {
      const verdictInfo = computeNetworkVerdict(cfResult.tests, browser);
      return {
        ranAt: new Date().toISOString(),
        mode: 'cloudflare_trace',
        browser,
        verdict: verdictInfo.verdict,
        verdictHeadline: verdictInfo.headline,
        verdictSummary: verdictInfo.summary,
        anyConfigured: true,
        cloudflareTrace: cfResult.trace,
        tests: cfResult.tests,
        privacyOptOut,
      };
    }
  }

  const runOne = async (id: NettestId): Promise<NettestSingleResult> => {
    const meta = NETTEST_METADATA[id];
    const base = endpoints[id]?.trim();
    if (!base) {
      return {
        id,
        label: meta.label,
        simpleLabel: meta.simpleLabel,
        endpointUrl: null,
        outcome: 'not_configured',
        handshakeMs: null,
        totalMs: null,
        nextHopProtocol: null,
        httpStatus: null,
        detail: describeSingleOutcome(id, 'not_configured', null, null, browser),
      };
    }

    if (id === 'pq_only' && browser.supportsMlkem === false) {
      return {
        id,
        label: meta.label,
        simpleLabel: meta.simpleLabel,
        endpointUrl: base,
        outcome: 'unsupported',
        handshakeMs: null,
        totalMs: null,
        nextHopProtocol: null,
        httpStatus: null,
        detail: describeSingleOutcome(id, 'unsupported', null, null, browser),
      };
    }

    const url = buildProbeUrl(base, Date.now() + Math.floor(Math.random() * 1000));
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    const t0 = nowFn();
    let ok = false;
    let httpStatus: number | null = null;
    let errorMessage: string | undefined;

    try {
      const res = await fetchFn(url, {
        method: 'GET',
        mode: 'cors',
        cache: 'no-store',
        credentials: 'omit',
        signal: controller.signal,
      });
      httpStatus = res.status;
      ok = res.ok;
      // Consume body so PerformanceResourceTiming finalizes responseEnd
      await res.text().catch(() => {});
    } catch (err) {
      errorMessage = err instanceof Error ? err.message : String(err);
      if (err instanceof Error && err.name === 'AbortError') {
        timedOut = true;
      }
    } finally {
      clearTimeout(timer);
    }

    const elapsedMs = Math.max(0, Math.round((nowFn() - t0) * 10) / 10);
    const timing = extractResourceTiming(lookupTiming(url));
    const totalMs = timing.totalMs ?? elapsedMs;
    const outcome = classifyProbeAttempt({
      id,
      configured: true,
      browserSupportsMlkem: browser.supportsMlkem,
      ok,
      timedOut,
      httpStatus,
      elapsedMs,
      errorMessage,
    });
    const quicConfirmed =
      id === 'h3' ? Boolean(timing.nextHopProtocol && timing.nextHopProtocol.startsWith('h3')) : undefined;

    return {
      id,
      label: meta.label,
      simpleLabel: meta.simpleLabel,
      endpointUrl: base,
      outcome,
      handshakeMs: timing.handshakeMs,
      totalMs,
      nextHopProtocol: timing.nextHopProtocol,
      ...(quicConfirmed !== undefined ? { quicConfirmed } : {}),
      httpStatus,
      detail: describeSingleOutcome(id, outcome, totalMs, timing.nextHopProtocol, browser),
    };
  };

  // Run control + PQ + secondary checks concurrently so total wall time stays bounded by one timeout
  const tests = await Promise.all(NETTEST_ORDER.map((id) => runOne(id)));
  const anyConfigured = tests.some((t) => t.outcome !== 'not_configured');
  const verdictInfo = computeNetworkVerdict(tests, browser);

  return {
    ranAt: new Date().toISOString(),
    mode: anyConfigured ? 'endpoints' : 'unconfigured',
    browser,
    verdict: verdictInfo.verdict,
    verdictHeadline: verdictInfo.headline,
    verdictSummary: verdictInfo.summary,
    anyConfigured,
    cloudflareTrace: null,
    tests,
    privacyOptOut,
  };
}

/**
 * Posts strictly anonymous counts (`browserFamily`, `browserMajor`, `results`) to
 * same-origin `POST /api/nettest`. Returns `false` if skipped (GPC/DNT or nothing to report).
 */
export async function submitAnonymousNettest(
  result: NettestRunResult,
  options?: { fetchImpl?: typeof fetch; endpoint?: string },
): Promise<boolean> {
  if (result.privacyOptOut || isPrivacyOptOutEnabled()) return false;
  const reportable = result.tests
    .filter((t) => {
      if (t.outcome === 'not_configured') return false;
      // Never submit HTTP/3 as `ok` unless QUIC (h3) was actually confirmed on the connection
      if (t.id === 'h3' && t.outcome === 'ok' && !t.quicConfirmed) return false;
      return true;
    })
    .map((t) => ({
      test: t.id,
      outcome: t.outcome,
      latencyMs: t.totalMs !== null ? Math.round(t.totalMs) : null,
    }));
  if (reportable.length === 0) return false;

  const fetchFn: typeof fetch =
    options?.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  try {
    const res = await fetchFn(options?.endpoint ?? '/api/nettest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'omit',
      body: JSON.stringify({
        browserFamily: result.browser.family,
        browserMajor: result.browser.major,
        results: reportable,
      }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

/**
 * Builds a clean copy-paste share summary of the user's network test (and optional device speed test).
 */
export function formatNetworkShareText(
  net: NettestRunResult,
  deviceSummary?: string,
): string {
  const verdictLabel =
    net.verdict === 'ready'
      ? 'Ready'
      : net.verdict === 'partly'
        ? 'Partly ready'
        : net.verdict === 'not_ready'
          ? 'Not ready'
          : 'Unknown';
  const lines = [
    `QuantaFeed Post-Quantum Network Test: ${verdictLabel}`,
    `Browser: ${net.browser.family} ${net.browser.major || '?'} (${net.browser.platform})`,
  ];
  if (net.cloudflareTrace?.kex) {
    lines.push(
      `Live TLS: ${net.cloudflareTrace.kex}${net.cloudflareTrace.tls ? ` (${net.cloudflareTrace.tls})` : ''}${net.cloudflareTrace.http ? ` · ${net.cloudflareTrace.http}` : ''}`,
    );
  }
  lines.push(
    ...net.tests
      .filter((t) => t.outcome !== 'not_configured')
      .map(
        (t) =>
          `- ${t.label}: ${t.outcome}${t.totalMs !== null ? ` (${Math.round(t.totalMs)} ms` : ''}${t.nextHopProtocol ? `, ${t.nextHopProtocol}` : ''}${t.totalMs !== null ? ')' : ''}`,
      ),
  );
  if (deviceSummary) {
    lines.push(deviceSummary);
  }
  lines.push('Test yours at https://www.quantafeed.com/network');
  return lines.join('\n');
}
