import { serve, type ServerType } from '@hono/node-server';
import {
  compareDomains,
  generateOgCardSvg,
  generateStatusBadgeSvg,
  getDemoDkimCutoverResult,
  getDemoJwksRolloverResult,
  getDemoLeaderboard,
  getDemoReport,
  getDemoTlsCutoverResult,
  normalizeDomainInput,
  quickProbeHost,
  scanDomain,
  scanGithubUserKeys,
  scanPublicGithubRepo,
  SsrfBlockedError,
  streamDomainScan,
  verifyDkimSelectorCutover,
  verifyJwksRollover,
  verifyTlsCutover,
  type LocalAndRepoAudit,
  type QuickHostResult,
  type ScanEvent,
} from '@quantafeed/core';
import { Hono, type Context } from 'hono';
import { cors } from 'hono/cors';
import { streamSSE } from 'hono/streaming';
import {
  NETTEST_MAX_BODY_BYTES,
  NettestAggregatorStore,
  validateNettestSubmission,
} from './nettest-store.js';
import { createRateLimitMiddleware, trustedProxyHopsFromEnv } from './rate-limit.js';
import { resolveStaticWebDir, serveStaticOrSpa } from './static-files.js';
import {
  isValidSyncCode,
  SYNC_TTL_MS,
  SyncStore,
  validateSyncAuditPayload,
} from './sync-store.js';

export const SERVER_VERSION = '0.1.0';
const MAX_BATCH_HOSTS = 15;

export interface CreateAppOptions {
  /** Preloaded local scan audit when launched via `npx quantafeed-pqc-scan --ui`. */
  localPreload?: LocalAndRepoAudit | null;
  /** Optional explicit directory containing the built `apps/web/dist` assets. */
  staticWebDir?: string;
  /** Disable per-IP rate limiting (for local testing). */
  disableRateLimit?: boolean;
  /** Optional injected SyncStore instance (defaults to a fresh in-memory store). */
  syncStore?: SyncStore;
  /** Optional injected NettestAggregatorStore instance (defaults to in-memory + optional NETTEST_STORE_PATH). */
  nettestStore?: NettestAggregatorStore;
  /** Optional override for POST /api/nettest rate-limit tokens/min (default 30). */
  nettestRateLimitMax?: number;
  /** Expose `/nettest/mock/{ok,fail,timeout}` dev endpoints (default: true outside NODE_ENV=production). */
  enableNettestMocks?: boolean;
  /**
   * Number of trusted reverse proxies in front of this server (defaults to the
   * `TRUST_PROXY_HOPS` env var, else 0 = ignore `X-Forwarded-For`).
   */
  trustedProxyHops?: number;
}

export interface StartServerOptions extends CreateAppOptions {
  port?: number;
  host?: string;
}

export interface StartedServer {
  app: Hono;
  server: ServerType;
  port: number;
  host: string;
  close: () => Promise<void>;
}

function getErrorMessage(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err.length > 0) return err;
  return 'Unexpected internal error';
}

function statusFromError(err: unknown, message: string): 400 | 404 | 502 {
  if (
    err instanceof SsrfBlockedError ||
    (typeof err === 'object' &&
      err !== null &&
      ((err as { code?: unknown }).code === 'SSRF_BLOCKED' ||
        (err as { name?: unknown }).name === 'SsrfBlockedError'))
  ) {
    return 400;
  }

  const lower = message.toLowerCase();
  if (lower.includes('not found') || lower.includes('404')) return 404;
  if (
    lower.includes('invalid') ||
    lower.includes('private') ||
    lower.includes('reserved') ||
    lower.includes('ssrf') ||
    lower.includes('missing') ||
    lower.includes('must be') ||
    lower.includes('expected') ||
    lower.includes('not allowed') ||
    lower.includes('not permitted') ||
    lower.includes('blocked') ||
    lower.includes('raw ip') ||
    lower.includes('cannot be empty') ||
    lower.includes('out of range') ||
    lower.includes('single-label') ||
    lower.includes('too long')
  ) {
    return 400;
  }
  return 502;
}

function isLoopbackHostHeader(host: string | undefined): boolean {
  if (!host) return false;
  const name = host.trim().toLowerCase().replace(/:\d+$/, '');
  return name === '127.0.0.1' || name === 'localhost' || name === '[::1]';
}

function resolveForwardedProto(
  header: string | undefined,
  trustedProxyHops: number,
): 'http' | 'https' | null {
  if (trustedProxyHops <= 0 || !header) return null;
  const parts = header
    .split(',')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  if (parts.length === 0) return null;
  const idx = Math.max(0, parts.length - trustedProxyHops);
  const proto = parts[idx];
  return proto === 'https' || proto === 'http' ? proto : null;
}

function isSameOrigin(
  origin: string,
  requestUrl: string,
  options: { trustedProxyHops: number; forwardedProto?: string } = { trustedProxyHops: 0 },
): boolean {
  try {
    const originUrl = new URL(origin);
    const reqUrl = new URL(requestUrl);
    const effectiveProto = resolveForwardedProto(
      options.forwardedProto,
      options.trustedProxyHops,
    );
    const expectedOrigin = effectiveProto
      ? `${effectiveProto}://${reqUrl.host}`
      : reqUrl.origin;
    return originUrl.origin === expectedOrigin;
  } catch {
    return false;
  }
}

function buildFallbackQuickResult(host: string, errorMessage: string): QuickHostResult {
  return {
    host,
    verdict: 'INCONCLUSIVE',
    isHybridPqc: false,
    isCnsa2: false,
    latencyMs: 0,
    cached: false,
    checkedAt: new Date().toISOString(),
    summary: errorMessage,
    error: errorMessage,
  };
}

export function createApp(options: CreateAppOptions = {}): Hono {
  const app = new Hono();
  const localPreload = options.localPreload ?? null;
  const syncStore = options.syncStore ?? new SyncStore();
  const nettestStore = options.nettestStore ?? new NettestAggregatorStore();
  const enableNettestMocks =
    options.enableNettestMocks ?? process.env.NODE_ENV !== 'production';
  const staticWebDir = resolveStaticWebDir(options.staticWebDir);
  const disableRateLimit = Boolean(options.disableRateLimit);
  // Client IPs, forwarded proto, and CF-IPCountry are trusted ONLY when TRUST_PROXY_HOPS > 0.
  const trustedProxyHops = options.trustedProxyHops ?? trustedProxyHopsFromEnv();

  // Public scan endpoints stay open to any origin (extension, embeds). Endpoints that
  // hold private data — the local machine preload, the CLI sync bridge, and POST /api/nettest —
  // are never callable cross-origin, so a random web page cannot read or overwrite them.
  app.use('*', async (c, next) => {
    const path = c.req.path;
    const isPrivateRoute =
      path === '/api/local-preload' ||
      path.startsWith('/api/sync/') ||
      path === '/api/nettest';
    if (isPrivateRoute) {
      c.header('X-Robots-Tag', 'noindex, nofollow');
      // Anti-DNS-rebinding: local machine data is only served to loopback host names.
      const hostHeader = c.req.header('host') ?? new URL(c.req.url).host;
      if (path === '/api/local-preload' && localPreload && !isLoopbackHostHeader(hostHeader)) {
        return c.json({ error: 'Forbidden host header.' }, 403);
      }
      const origin = c.req.header('origin');
      if (
        origin !== undefined &&
        !isSameOrigin(origin, c.req.url, {
          trustedProxyHops,
          forwardedProto: c.req.header('x-forwarded-proto'),
        })
      ) {
        c.header('Vary', 'Origin');
        return c.json({ error: 'Cross-origin request refused.' }, 403);
      }
      await next();
      return;
    }
    return cors({
      origin: '*',
      allowMethods: ['GET', 'POST', 'OPTIONS'],
      allowHeaders: ['Content-Type'],
      maxAge: 86400,
    })(c, next);
  });

  // Rate limiters: 25 tokens/min on live scans, 120 tokens/min on quick extension probes.
  const scanLimiter = createRateLimitMiddleware(
    {
      maxTokens: 25,
      windowMs: 60_000,
      trustedProxyHops,
      // Only the domain scan honours `demo=1` (served from offline fixtures). Other scan
      // routes ignore the flag, so it must not exempt them from the limiter.
      skip: (c) => {
        if (c.req.path !== '/api/scan/domain') return false;
        const demo = c.req.query('demo');
        return demo === '1' || demo === 'true';
      },
      // A comparison runs two full domain scans.
      cost: (c) => (c.req.path === '/api/compare' ? 2 : 1),
    },
    disableRateLimit,
  );
  const quickLimiter = createRateLimitMiddleware(
    {
      maxTokens: 120,
      windowMs: 60_000,
      trustedProxyHops,
      // A batch probe costs one token per unique host it will probe.
      cost: async (c) => {
        if (c.req.method !== 'POST' || c.req.path !== '/api/quick/batch') return 1;
        try {
          const body = (await c.req.json()) as { hosts?: unknown };
          if (!Array.isArray(body?.hosts)) return 1;
          const unique = new Set(
            body.hosts
              .filter((h): h is string => typeof h === 'string' && h.trim() !== '')
              .map((h) => h.trim().toLowerCase()),
          );
          return Math.max(1, Math.min(MAX_BATCH_HOSTS, unique.size));
        } catch {
          return 1;
        }
      },
    },
    disableRateLimit,
  );
  const syncLimiter = createRateLimitMiddleware(
    { maxTokens: 60, windowMs: 60_000, trustedProxyHops },
    disableRateLimit,
  );
  const nettestLimiter = createRateLimitMiddleware(
    {
      maxTokens: options.nettestRateLimitMax ?? 30,
      windowMs: 60_000,
      trustedProxyHops,
    },
    disableRateLimit,
  );

  app.use('/api/scan/*', scanLimiter);
  app.use('/api/compare', scanLimiter);
  app.use('/api/quick', quickLimiter);
  app.use('/api/quick/*', quickLimiter);
  app.use('/api/verify/*', quickLimiter);
  app.use('/api/sync/*', syncLimiter);
  app.use('/api/nettest', nettestLimiter);
  app.use('/api/nettest/summary', nettestLimiter);
  app.use('/badge/*', quickLimiter);

  // -------------------------------------------------------------------------
  // Health & Local Preload
  // -------------------------------------------------------------------------

  app.get('/api/health', (c) => {
    return c.json({
      ok: true,
      version: SERVER_VERSION,
      mode: localPreload ? 'local-ui' : 'live',
      hasLocalPreload: Boolean(localPreload),
    });
  });

  app.get('/api/local-preload', (c) => {
    c.header('Cache-Control', 'no-store');
    return c.json({ audit: localPreload });
  });

  // -------------------------------------------------------------------------
  // Live SSE Domain Scan
  // -------------------------------------------------------------------------

  app.get('/api/scan/domain', async (c) => {
    const rawDomain = c.req.query('domain')?.trim() ?? '';
    const demoParam = c.req.query('demo')?.trim().toLowerCase() ?? '';
    const isDemo = demoParam === '1' || demoParam === 'true';
    const format = c.req.query('format')?.trim().toLowerCase() ?? '';
    const maxSubdomainsParam = c.req.query('maxSubdomains');
    const parsedMax = maxSubdomainsParam ? Number.parseInt(maxSubdomainsParam, 10) : undefined;
    const maxSubdomains =
      parsedMax !== undefined && Number.isFinite(parsedMax)
        ? Math.max(1, Math.min(15, parsedMax))
        : undefined;

    if (format === 'json') {
      const targetRaw = rawDomain || (isDemo ? 'acme.example' : '');
      if (!targetRaw) {
        return c.json({ error: 'Missing required query parameter: domain' }, 400);
      }
      try {
        const normalized = isDemo ? targetRaw : normalizeDomainInput(targetRaw);
        const report = await scanDomain(normalized, { demo: isDemo, maxSubdomains });
        return c.json(report);
      } catch (err) {
        const message = getErrorMessage(err);
        return c.json({ error: message }, statusFromError(err, message));
      }
    }

    c.header('Cache-Control', 'no-cache, no-transform');
    c.header('X-Accel-Buffering', 'no');

    return streamSSE(c, async (stream) => {
      let aborted = false;
      let finished = false;
      stream.onAbort(() => {
        aborted = true;
      });

      const sendScanEvent = async (event: ScanEvent): Promise<void> => {
        if (aborted) return;
        await stream.writeSSE({
          event: 'scan',
          data: JSON.stringify(event),
        });
      };

      const targetRaw = rawDomain || (isDemo ? 'acme.example' : '');
      if (!targetRaw) {
        await sendScanEvent({
          type: 'error',
          message: 'Missing required query parameter: domain',
        });
        return;
      }

      let normalizedDomain = targetRaw;
      if (!isDemo) {
        try {
          normalizedDomain = normalizeDomainInput(targetRaw);
        } catch (err) {
          await sendScanEvent({
            type: 'error',
            message: getErrorMessage(err),
          });
          return;
        }
      }

      const keepAliveTimer = setInterval(() => {
        if (aborted || finished) return;
        void stream.write(': ping\n\n').catch(() => {
          aborted = true;
        });
      }, 10_000);

      try {
        const generator = streamDomainScan(normalizedDomain, {
          demo: isDemo,
          maxSubdomains,
        });
        for await (const event of generator) {
          if (aborted) break;
          await sendScanEvent(event);
        }
      } catch (err) {
        if (!aborted) {
          await sendScanEvent({
            type: 'error',
            message: getErrorMessage(err),
          });
        }
      } finally {
        finished = true;
        clearInterval(keepAliveTimer);
      }
    });
  });

  // -------------------------------------------------------------------------
  // Quick Single-Host & Batch Probes (Chrome Extension + Badges)
  // -------------------------------------------------------------------------

  app.get('/api/quick', async (c) => {
    const rawHost = c.req.query('host')?.trim() ?? '';
    if (!rawHost) {
      return c.json({ error: 'Missing required query parameter: host' }, 400);
    }

    const refresh = c.req.query('refresh')?.trim().toLowerCase() ?? '';
    const bypassCache = refresh === '1' || refresh === 'true';

    try {
      const normalized = normalizeDomainInput(rawHost);
      const result = await quickProbeHost(normalized, { bypassCache });
      c.header('Cache-Control', bypassCache ? 'no-store' : 'public, max-age=300');
      return c.json(result);
    } catch (err) {
      const message = getErrorMessage(err);
      return c.json({ error: message }, statusFromError(err, message));
    }
  });

  app.post('/api/quick/batch', async (c) => {
    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: 'Invalid JSON request body.' }, 400);
    }

    if (
      !body ||
      typeof body !== 'object' ||
      !Array.isArray((body as { hosts?: unknown }).hosts)
    ) {
      return c.json({ error: 'Request body must include a hosts string array.' }, 400);
    }

    const rawHosts = (body as { hosts: unknown[] }).hosts;
    const seen = new Set<string>();
    const uniqueHosts: string[] = [];

    for (const item of rawHosts) {
      if (typeof item !== 'string') continue;
      const trimmed = item.trim();
      if (!trimmed) continue;
      const key = trimmed.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      uniqueHosts.push(trimmed);
      if (uniqueHosts.length >= MAX_BATCH_HOSTS) break;
    }

    const settled = await Promise.allSettled(
      uniqueHosts.map(async (rawHost) => {
        const normalized = normalizeDomainInput(rawHost);
        return quickProbeHost(normalized);
      }),
    );

    const results: QuickHostResult[] = settled.map((outcome, index) => {
      if (outcome.status === 'fulfilled') {
        return outcome.value;
      }
      return buildFallbackQuickResult(uniqueHosts[index] ?? '', getErrorMessage(outcome.reason));
    });

    c.header('Cache-Control', 'public, max-age=120');
    return c.json({ results });
  });

  // -------------------------------------------------------------------------
  // GitHub User Keys & Public GitHub Repo Audits
  // -------------------------------------------------------------------------

  app.get('/api/scan/github-user', async (c) => {
    const user = (c.req.query('user') ?? c.req.query('username') ?? '').trim();
    if (!user) {
      return c.json({ error: 'Missing required query parameter: user' }, 400);
    }

    try {
      const result = await scanGithubUserKeys(user);
      c.header('Cache-Control', 'public, max-age=120');
      return c.json(result);
    } catch (err) {
      const message = getErrorMessage(err);
      return c.json({ error: message }, statusFromError(err, message));
    }
  });

  app.get('/api/scan/github-repo', async (c) => {
    const repo = c.req.query('repo')?.trim() ?? '';
    if (!repo) {
      return c.json({ error: 'Missing required query parameter: repo' }, 400);
    }

    try {
      const result = await scanPublicGithubRepo(repo);
      c.header('Cache-Control', 'public, max-age=120');
      return c.json(result);
    } catch (err) {
      const message = getErrorMessage(err);
      return c.json({ error: message }, statusFromError(err, message));
    }
  });

  // -------------------------------------------------------------------------
  // Head-to-Head Compare, Demo Fixtures & Leaderboard
  // -------------------------------------------------------------------------

  app.get('/api/compare', async (c) => {
    const rawA = c.req.query('a')?.trim() ?? '';
    const rawB = c.req.query('b')?.trim() ?? '';

    if (!rawA || !rawB) {
      return c.json({ error: 'Missing required query parameters: a and b' }, 400);
    }

    try {
      const domainA = normalizeDomainInput(rawA);
      const domainB = normalizeDomainInput(rawB);
      const report = await compareDomains(domainA, domainB);
      return c.json(report);
    } catch (err) {
      const message = getErrorMessage(err);
      return c.json({ error: message }, statusFromError(err, message));
    }
  });

  app.get('/api/demo/:id', (c) => {
    const id = c.req.param('id')?.trim().toLowerCase() ?? 'acme';
    const allowedDemoIds = new Set(['acme', 'cloudflare', 'gov-cnsa']);
    if (!allowedDemoIds.has(id)) {
      return c.json(
        { error: `Unknown demo fixture '${id}'. Available: acme, cloudflare, gov-cnsa.` },
        404,
      );
    }
    const report = getDemoReport(id);
    c.header('Cache-Control', 'public, max-age=300');
    return c.json(report);
  });

  app.get('/api/leaderboard', (c) => {
    const entries = getDemoLeaderboard();
    c.header('Cache-Control', 'public, max-age=300');
    return c.json({ entries });
  });

  // -------------------------------------------------------------------------
  // Zero-Trust Pre-Cutover Live Verifiers (Public Endpoints & Public Keys Only)
  // -------------------------------------------------------------------------

  app.get('/api/verify/tls', async (c) => {
    const demo = c.req.query('demo')?.trim().toLowerCase();
    if (demo === '1' || demo === 'true') {
      return c.json(getDemoTlsCutoverResult());
    }

    const staging = c.req.query('staging')?.trim() ?? '';
    const prod = c.req.query('prod')?.trim() || undefined;
    if (!staging) {
      return c.json({ error: 'Missing required query parameter: staging' }, 400);
    }

    try {
      const result = await verifyTlsCutover(staging, prod);
      c.header('Cache-Control', 'no-store');
      return c.json(result);
    } catch (err) {
      const message = getErrorMessage(err);
      return c.json({ error: message }, statusFromError(err, message));
    }
  });

  app.get('/api/verify/dkim', async (c) => {
    const demo = c.req.query('demo')?.trim().toLowerCase();
    if (demo === '1' || demo === 'true') {
      return c.json(getDemoDkimCutoverResult());
    }

    const domain = c.req.query('domain')?.trim() ?? '';
    const selector = c.req.query('selector')?.trim() ?? '';
    const expectedSha256 = c.req.query('expectedSha256')?.trim() || undefined;
    if (!domain || !selector) {
      return c.json({ error: 'Missing required query parameters: domain and selector' }, 400);
    }

    try {
      const result = await verifyDkimSelectorCutover(domain, selector, {
        expectedSha256,
      });
      c.header('Cache-Control', 'no-store');
      return c.json(result);
    } catch (err) {
      const message = getErrorMessage(err);
      return c.json({ error: message }, statusFromError(err, message));
    }
  });

  app.get('/api/verify/jwks', async (c) => {
    const demo = c.req.query('demo')?.trim().toLowerCase();
    if (demo === '1' || demo === 'true') {
      return c.json(getDemoJwksRolloverResult());
    }

    const target = c.req.query('target')?.trim() ?? '';
    const oldKid = c.req.query('oldKid')?.trim() || undefined;
    const newKid = c.req.query('newKid')?.trim() || undefined;
    if (!target) {
      return c.json({ error: 'Missing required query parameter: target' }, 400);
    }

    try {
      const result = await verifyJwksRollover(target, { oldKid, newKid });
      c.header('Cache-Control', 'no-store');
      return c.json(result);
    } catch (err) {
      const message = getErrorMessage(err);
      return c.json({ error: message }, statusFromError(err, message));
    }
  });

  // -------------------------------------------------------------------------
  // Ephemeral CLI-to-Browser Sync Bridge (In-Memory 30-min TTL, Max 200)
  // -------------------------------------------------------------------------

  app.post('/api/sync/:code', async (c) => {
    const code = c.req.param('code')?.trim() ?? '';
    if (!isValidSyncCode(code)) {
      return c.json(
        {
          error:
            'Invalid sync code. Expected 4-16 uppercase alphanumeric characters or hyphens (^[A-Z0-9-]{4,16}$).',
        },
        400,
      );
    }

    let rawText: string;
    let parsed: unknown;
    try {
      rawText = await c.req.text();
      parsed = JSON.parse(rawText);
    } catch {
      return c.json({ error: 'Invalid JSON body.' }, 400);
    }

    const validation = validateSyncAuditPayload(parsed, rawText);
    if (!validation.ok) {
      return c.json({ error: validation.error }, 400);
    }

    const result = syncStore.trySet(code, validation.audit);
    if (!result.ok) {
      return c.json(
        { error: 'Sync code already used. Generate a fresh code in your browser.' },
        409,
      );
    }

    c.header('Cache-Control', 'no-store');
    return c.json({ ok: true, code });
  });

  app.get('/api/sync/:code', (c) => {
    const code = c.req.param('code')?.trim() ?? '';
    if (!isValidSyncCode(code)) {
      return c.json(
        {
          error:
            'Invalid sync code. Expected 4-12 uppercase alphanumeric characters or hyphens (^[A-Z0-9-]{4,12}$).',
        },
        400,
      );
    }

    const audit = syncStore.get(code);
    c.header('Cache-Control', 'no-store');
    if (!audit) {
      return c.json({ found: false });
    }
    return c.json({ found: true, audit });
  });

  app.get('/api/sync/:code/stream', (c) => {
    const code = c.req.param('code')?.trim() ?? '';
    if (!isValidSyncCode(code)) {
      return c.json(
        {
          error:
            'Invalid sync code. Expected 4-12 uppercase alphanumeric characters or hyphens (^[A-Z0-9-]{4,12}$).',
        },
        400,
      );
    }

    c.header('Cache-Control', 'no-cache, no-transform');
    c.header('X-Accel-Buffering', 'no');

    return streamSSE(c, async (stream) => {
      let closed = false;

      const existing = syncStore.get(code);
      if (existing) {
        await stream.writeSSE({
          data: JSON.stringify({ type: 'synced', audit: existing }),
        });
        return;
      }

      await stream.write(': connected\n\n');

      await new Promise<void>((resolve) => {
        let settled = false;
        const finish = (): void => {
          if (settled) return;
          settled = true;
          closed = true;
          unsubscribe();
          clearInterval(keepAliveTimer);
          clearTimeout(ttlTimer);
          resolve();
        };

        const unsubscribe = syncStore.subscribe(code, (audit) => {
          if (closed) return;
          void stream
            .writeSSE({
              data: JSON.stringify({ type: 'synced', audit }),
            })
            .catch(() => {})
            .finally(() => finish());
        });

        stream.onAbort(() => {
          finish();
        });

        const keepAliveTimer = setInterval(() => {
          if (closed) return;
          void stream.write(': ping\n\n').catch(() => finish());
        }, 15_000);

        const ttlTimer = setTimeout(() => {
          if (closed) return;
          void stream
            .writeSSE({
              data: JSON.stringify({ type: 'expired', code }),
            })
            .catch(() => {})
            .finally(() => finish());
        }, SYNC_TTL_MS);
      });
    });
  });

  // -------------------------------------------------------------------------
  // Anonymous Network Measurement Aggregator (Counts Only · Zero PII · k>=20)
  // -------------------------------------------------------------------------

  app.post('/api/nettest', async (c) => {
    c.header('Cache-Control', 'no-store');
    const contentLengthHeader = c.req.header('content-length');
    if (contentLengthHeader) {
      const declared = Number.parseInt(contentLengthHeader, 10);
      if (Number.isFinite(declared) && declared > NETTEST_MAX_BODY_BYTES) {
        return c.json({ error: `Payload exceeds maximum ${NETTEST_MAX_BODY_BYTES} bytes.` }, 413);
      }
    }

    let rawText: string;
    try {
      rawText = await c.req.text();
    } catch {
      return c.json({ error: 'Unable to read request body.' }, 400);
    }

    if (Buffer.byteLength(rawText, 'utf8') > NETTEST_MAX_BODY_BYTES) {
      return c.json({ error: `Payload exceeds maximum ${NETTEST_MAX_BODY_BYTES} bytes.` }, 413);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return c.json({ error: 'Invalid JSON request body.' }, 400);
    }

    const validated = validateNettestSubmission(parsed);
    if (!validated.ok) {
      return c.json({ error: validated.error }, 400);
    }

    // Only trust CF-IPCountry when sitting behind a trusted reverse proxy;
    // direct callers must not be able to spoof arbitrary country codes.
    const cfCountry = trustedProxyHops > 0 ? c.req.header('cf-ipcountry') : undefined;
    const recorded = nettestStore.record(validated.value, cfCountry);
    return c.json({ ok: true, recorded }, 202);
  });

  app.get('/api/nettest/summary', (c) => {
    c.header('Cache-Control', 'public, max-age=300');
    return c.json(nettestStore.getSummary());
  });

  // Local dev mock endpoints (`/nettest/mock/{ok,fail,timeout}`) so `/network`
  // can be exercised end-to-end without external test infrastructure.
  if (enableNettestMocks) {
    const handleMock = async (c: Context, mode: string) => {
      c.header('Timing-Allow-Origin', '*');
      c.header('Access-Control-Allow-Origin', '*');
      c.header('Cache-Control', 'no-store');

      if (mode === 'ok') {
        return c.json({ ok: true, mock: 'ok', group: 'X25519MLKEM768' }, 200);
      }
      if (mode === 'fail') {
        return c.json({ ok: false, mock: 'fail', reason: 'Simulated fast TLS/network failure' }, 502);
      }
      if (mode === 'timeout') {
        const delayParam = Number.parseInt(c.req.query('delay') ?? '8000', 10);
        const delayMs = Number.isFinite(delayParam)
          ? Math.max(50, Math.min(15_000, delayParam))
          : 8000;
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, delayMs);
          c.req.raw.signal?.addEventListener('abort', () => {
            clearTimeout(timer);
            resolve();
          });
        });
        return c.json({ ok: false, mock: 'timeout' }, 504);
      }
      return c.json({ error: 'Unknown nettest mock mode. Expected ok, fail, or timeout.' }, 404);
    };

    app.get('/nettest/mock/:mode', (c) => handleMock(c, c.req.param('mode')));
    app.get('/nettest/mock/:mode/probe.json', (c) => handleMock(c, c.req.param('mode')));
  }

  // -------------------------------------------------------------------------
  // Live Embeddable Status SVG Badge
  // -------------------------------------------------------------------------

  app.get('/badge/:file', async (c) => {
    const file = c.req.param('file')?.trim() ?? '';
    if (!file.toLowerCase().endsWith('.svg')) {
      return c.json({ error: 'Badge URL must end with .svg' }, 404);
    }

    const rawDomain = file.slice(0, -4).trim();
    if (!rawDomain) {
      return c.json({ error: 'Missing domain in badge path' }, 400);
    }

    let svg: string;
    const lower = rawDomain.toLowerCase();

    if (lower === 'acme.example' || lower === 'acme') {
      const demoReport = getDemoReport('acme');
      svg = generateStatusBadgeSvg('acme.example', demoReport);
    } else {
      try {
        const normalized = normalizeDomainInput(rawDomain);
        const result = await quickProbeHost(normalized);
        svg = generateStatusBadgeSvg(normalized, result);
      } catch (err) {
        const safeDomain = rawDomain.slice(0, 64);
        svg = generateStatusBadgeSvg(
          safeDomain,
          buildFallbackQuickResult(safeDomain, getErrorMessage(err)),
        );
      }
    }

    c.header('Content-Type', 'image/svg+xml; charset=utf-8');
    c.header('Cache-Control', 'public, max-age=600');
    c.header('X-Content-Type-Options', 'nosniff');
    return c.body(svg, 200);
  });

  // -------------------------------------------------------------------------
  // Dynamic 1200x630 Open Graph Report Card SVG (`/og/<domain>.svg`)
  // -------------------------------------------------------------------------

  app.get('/og/:file', async (c) => {
    const file = c.req.param('file')?.trim() ?? '';
    if (!file.toLowerCase().endsWith('.svg')) {
      return c.json({ error: 'OG card URL must end with .svg' }, 404);
    }

    const rawDomain = file.slice(0, -4).trim();
    if (!rawDomain) {
      return c.json({ error: 'Missing domain in OG card path' }, 400);
    }

    let svg: string;
    const lower = rawDomain.toLowerCase();

    if (lower === 'acme.example' || lower === 'acme') {
      const demoReport = getDemoReport('acme');
      svg = generateOgCardSvg('acme.example', demoReport);
    } else {
      try {
        const normalized = normalizeDomainInput(rawDomain);
        const result = await quickProbeHost(normalized);
        svg = generateOgCardSvg(normalized, result);
      } catch (err) {
        const safeDomain = rawDomain.slice(0, 64);
        svg = generateOgCardSvg(
          safeDomain,
          buildFallbackQuickResult(safeDomain, getErrorMessage(err)),
        );
      }
    }

    c.header('Content-Type', 'image/svg+xml; charset=utf-8');
    c.header('Cache-Control', 'public, max-age=600');
    c.header('X-Content-Type-Options', 'nosniff');
    return c.body(svg, 200);
  });

  // -------------------------------------------------------------------------
  // Static Web UI Serving + SPA Fallback (for production & `quantafeed --ui`)
  // -------------------------------------------------------------------------

  if (staticWebDir) {
    app.get('*', (c, next) => {
      const response = serveStaticOrSpa(c, staticWebDir);
      if (response) return response;
      return next();
    });
  }

  // Clean JSON 404 & Error Handlers
  app.notFound((c) => {
    return c.json(
      {
        error: 'Not found',
        path: c.req.path,
      },
      404,
    );
  });

  app.onError((err, c) => {
    return c.json(
      {
        error: getErrorMessage(err),
      },
      500,
    );
  });

  return app;
}

export async function startServer(
  options: StartServerOptions = {},
): Promise<StartedServer> {
  const host = options.host ?? process.env.HOST ?? '127.0.0.1';
  const port = options.port ?? Number(process.env.PORT ?? 3001);
  const app = createApp(options);

  return new Promise<StartedServer>((resolve, reject) => {
    let server: ServerType;
    try {
      server = serve(
        {
          fetch: app.fetch,
          hostname: host,
          port,
        },
        (info) => {
          resolve({
            app,
            server,
            port: info.port,
            host,
            close: () =>
              new Promise<void>((res, rej) => {
                server.close((err) => {
                  if (err) rej(err);
                  else res();
                });
              }),
          });
        },
      );
      server.once('error', (err) => {
        reject(err);
      });
    } catch (err) {
      reject(err);
    }
  });
}
