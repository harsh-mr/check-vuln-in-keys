import fs from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  compareDomains,
  generateStatusBadgeSvg,
  getDemoLeaderboard,
  getDemoReport,
  normalizeDomainInput,
  quickProbeHost,
  scanGithubUserKeys,
  scanPublicGithubRepo,
  streamDomainScan,
  type LocalAndRepoAudit,
  type QuickHostResult,
  type ScanEvent,
} from '@quantafeed/core';
import { CLI_VERSION } from './formatters.js';

const SYNC_CODE_REGEX = /^[A-Z0-9-]{4,16}$/;
const SYNC_TTL_MS = 30 * 60 * 1000;
const SYNC_MAX_ENTRIES = 200;
const MAX_BODY_BYTES = 5 * 1024 * 1024;
const MAX_BATCH_HOSTS = 15;
const PRIVATE_KEY_MARKER_RE = /-----BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY-----/i;

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.zip': 'application/zip',
  '.map': 'application/json; charset=utf-8',
};

interface SyncRecord {
  audit: LocalAndRepoAudit;
  expiresAt: number;
}

export interface LocalUiServerOptions {
  port?: number;
  host?: string;
  localPreload: LocalAndRepoAudit;
  staticWebDir?: string;
}

export interface StartedLocalUiServer {
  server: http.Server;
  host: string;
  port: number;
  url: string;
  hasWebDist: boolean;
  close: () => Promise<void>;
}

function getErrorMessage(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err.length > 0) return err;
  return 'Unexpected internal error';
}

function resolveWebDistDir(explicitDir?: string): string | null {
  const candidates: string[] = [];
  if (explicitDir) candidates.push(path.resolve(explicitDir));
  if (process.env.QUANTAFEED_WEB_DIR) candidates.push(path.resolve(process.env.QUANTAFEED_WEB_DIR));

  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  candidates.push(
    path.resolve(currentDir, '../web-dist'),
    path.resolve(currentDir, '../../../apps/web/dist'),
    path.resolve(currentDir, '../../apps/web/dist'),
    path.resolve(process.cwd(), 'apps/web/dist'),
  );

  for (const dir of candidates) {
    try {
      const indexFile = path.join(dir, 'index.html');
      if (fs.existsSync(indexFile) && fs.statSync(indexFile).isFile()) {
        return dir;
      }
    } catch {
      // Ignore inaccessible dirs.
    }
  }
  return null;
}

/**
 * Host names the local UI may be reached by. Anything else (e.g. `evil.example`
 * resolving to 127.0.0.1) is a DNS-rebinding attempt and is refused.
 */
export function isAllowedLocalHostHeader(hostHeader: string | undefined, port: number): boolean {
  if (!hostHeader) return false;
  const allowed = [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`];
  return allowed.includes(hostHeader.trim().toLowerCase());
}

/**
 * Browser origins allowed to call the local UI API cross-origin: the UI itself,
 * the Vite dev server, and browser extensions. Every other web page is refused so
 * a site you visit cannot read `/api/local-preload` or write to `/api/sync/*`.
 */
export function isAllowedLocalOrigin(origin: string, port: number): boolean {
  const o = origin.trim().toLowerCase();
  if (o.startsWith('chrome-extension://') || o.startsWith('moz-extension://')) return true;
  return [
    `http://127.0.0.1:${port}`,
    `http://localhost:${port}`,
    `http://[::1]:${port}`,
    'http://127.0.0.1:5173',
    'http://localhost:5173',
  ].includes(o);
}

function applyCorsHeaders(res: ServerResponse, allowedOrigin: string | null): void {
  res.setHeader('Vary', 'Origin');
  if (!allowedOrigin) return;
  res.setHeader('Access-Control-Allow-Origin', allowedOrigin);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
}

function sendJson(
  res: ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    ...extraHeaders,
  });
  res.end(JSON.stringify(payload));
}

function readRequestBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;

    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('Request payload exceeds 5 MB limit.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function fallbackQuickResult(host: string, errorMessage: string): QuickHostResult {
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

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function renderFallbackHtml(audit: LocalAndRepoAudit): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>quantafeed · Local UI</title>
  <style>
    body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #F7F6F2; color: #121417; margin: 2rem auto; max-width: 860px; padding: 0 1.25rem; line-height: 1.5; }
    .card { background: #FFF; border: 1px solid #E2E0D8; padding: 1.25rem 1.5rem; margin-bottom: 1rem; }
    h1 { margin-top: 0; font-size: 1.25rem; }
    pre { background: #F0EFE9; padding: 1rem; overflow-x: auto; font-size: 0.85rem; }
  </style>
</head>
<body>
  <div class="card">
    <h1>quantafeed v${escapeHtml(CLI_VERSION)} · Local UI API Ready</h1>
    <p>Pre-loaded audit for <strong>${escapeHtml(audit.targetLabel)}</strong> · Verdict: <strong>${escapeHtml(audit.verdict)}</strong></p>
    <p>Built web assets (<code>apps/web/dist</code>) were not found. Run <code>pnpm --filter @quantafeed/web build</code> to enable the full interactive UI, or query <code>/api/local-preload</code> directly.</p>
  </div>
  <div class="card">
    <pre>${escapeHtml(JSON.stringify(audit, null, 2))}</pre>
  </div>
</body>
</html>`;
}

/**
 * Zero-dependency built-in HTTP server for `npx quantafeed-pqc-scan --ui`.
 * Always binds strictly to 127.0.0.1 and serves the exact locked `/api/*` + `/badge/*`
 * contract alongside static `apps/web/dist` assets.
 */
export async function startLocalUiServer(
  options: LocalUiServerOptions,
): Promise<StartedLocalUiServer> {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 3001;
  const localPreload = options.localPreload;
  const webDistDir = resolveWebDistDir(options.staticWebDir);

  const syncEntries = new Map<string, SyncRecord>();
  const syncListeners = new Map<string, Set<(audit: LocalAndRepoAudit) => void>>();

  const getSync = (code: string): LocalAndRepoAudit | undefined => {
    const rec = syncEntries.get(code);
    if (!rec) return undefined;
    if (Date.now() > rec.expiresAt) {
      syncEntries.delete(code);
      return undefined;
    }
    return rec.audit;
  };

  const setSync = (code: string, audit: LocalAndRepoAudit): void => {
    const now = Date.now();
    for (const [k, rec] of syncEntries) {
      if (now > rec.expiresAt) syncEntries.delete(k);
    }
    if (syncEntries.has(code)) {
      syncEntries.delete(code);
    } else if (syncEntries.size >= SYNC_MAX_ENTRIES) {
      const oldest = syncEntries.keys().next().value;
      if (oldest !== undefined) syncEntries.delete(oldest);
    }
    syncEntries.set(code, { audit, expiresAt: now + SYNC_TTL_MS });

    const subs = syncListeners.get(code);
    if (subs) {
      for (const cb of [...subs]) {
        try {
          cb(audit);
        } catch {
          // ignore closed streams
        }
      }
    }
  };

  let boundPort = port;

  const server = http.createServer(async (req, res) => {
    try {
      // Anti-DNS-rebinding: only answer to the loopback names we bound to.
      if (!isAllowedLocalHostHeader(req.headers.host, boundPort)) {
        sendJson(res, 403, { error: 'Forbidden host header.' });
        return;
      }

      // Refuse cross-origin browser requests from arbitrary web pages. Non-browser
      // clients (the CLI's --sync, curl) send no Origin header and are unaffected.
      const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      if (origin !== undefined && !isAllowedLocalOrigin(origin, boundPort)) {
        res.setHeader('Vary', 'Origin');
        sendJson(res, 403, { error: 'Cross-origin request refused.' });
        return;
      }
      applyCorsHeaders(res, origin ?? null);

      const method = (req.method ?? 'GET').toUpperCase();
      if (method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }

      const url = new URL(req.url ?? '/', `http://${host}:${port}`);
      const pathname = url.pathname;

      // GET /api/health
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          ok: true,
          version: CLI_VERSION,
          mode: 'local-ui',
          hasLocalPreload: true,
        });
        return;
      }

      // GET /api/local-preload
      if (method === 'GET' && pathname === '/api/local-preload') {
        sendJson(res, 200, { audit: localPreload }, { 'Cache-Control': 'no-store' });
        return;
      }

      // GET /api/scan/domain (SSE)
      if (method === 'GET' && pathname === '/api/scan/domain') {
        const rawDomain = url.searchParams.get('domain')?.trim() ?? '';
        const demoParam = url.searchParams.get('demo')?.trim().toLowerCase() ?? '';
        const isDemo = demoParam === '1' || demoParam === 'true';

        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        });

        let aborted = false;
        req.on('close', () => {
          aborted = true;
        });

        const emit = (event: ScanEvent) => {
          if (aborted || res.writableEnded) return;
          res.write(`event: scan\ndata: ${JSON.stringify(event)}\n\n`);
        };

        const targetRaw = rawDomain || (isDemo ? 'acme.example' : '');
        if (!targetRaw) {
          emit({ type: 'error', message: 'Missing required query parameter: domain' });
          res.end();
          return;
        }

        let domain = targetRaw;
        if (!isDemo) {
          try {
            domain = normalizeDomainInput(targetRaw);
          } catch (err) {
            emit({ type: 'error', message: getErrorMessage(err) });
            res.end();
            return;
          }
        }

        const ping = setInterval(() => {
          if (!aborted && !res.writableEnded) {
            res.write(': ping\n\n');
          }
        }, 10_000);

        try {
          for await (const event of streamDomainScan(domain, { demo: isDemo })) {
            if (aborted) break;
            emit(event);
          }
        } catch (err) {
          emit({ type: 'error', message: getErrorMessage(err) });
        } finally {
          clearInterval(ping);
          if (!res.writableEnded) res.end();
        }
        return;
      }

      // GET /api/quick
      if (method === 'GET' && pathname === '/api/quick') {
        const rawHost = url.searchParams.get('host')?.trim() ?? '';
        if (!rawHost) {
          sendJson(res, 400, { error: 'Missing required query parameter: host' });
          return;
        }
        const refresh = url.searchParams.get('refresh')?.trim().toLowerCase() ?? '';
        const bypassCache = refresh === '1' || refresh === 'true';
        try {
          const normalized = normalizeDomainInput(rawHost);
          const result = await quickProbeHost(normalized, { bypassCache });
          sendJson(res, 200, result, {
            'Cache-Control': bypassCache ? 'no-store' : 'public, max-age=300',
          });
        } catch (err) {
          sendJson(res, 400, { error: getErrorMessage(err) });
        }
        return;
      }

      // POST /api/quick/batch
      if (method === 'POST' && pathname === '/api/quick/batch') {
        let parsed: unknown;
        try {
          parsed = JSON.parse(await readRequestBody(req));
        } catch {
          sendJson(res, 400, { error: 'Invalid JSON request body.' });
          return;
        }
        if (
          !parsed ||
          typeof parsed !== 'object' ||
          !Array.isArray((parsed as { hosts?: unknown }).hosts)
        ) {
          sendJson(res, 400, { error: 'Request body must include a hosts array.' });
          return;
        }
        const seen = new Set<string>();
        const hosts: string[] = [];
        for (const h of (parsed as { hosts: unknown[] }).hosts) {
          if (typeof h !== 'string') continue;
          const trimmed = h.trim();
          if (!trimmed) continue;
          const key = trimmed.toLowerCase();
          if (seen.has(key)) continue;
          seen.add(key);
          hosts.push(trimmed);
          if (hosts.length >= MAX_BATCH_HOSTS) break;
        }

        const settled = await Promise.allSettled(
          hosts.map((h) => quickProbeHost(normalizeDomainInput(h))),
        );
        const results: QuickHostResult[] = settled.map((s, idx) =>
          s.status === 'fulfilled'
            ? s.value
            : fallbackQuickResult(hosts[idx] ?? '', getErrorMessage(s.reason)),
        );
        sendJson(res, 200, { results }, { 'Cache-Control': 'public, max-age=120' });
        return;
      }

      // GET /api/scan/github-user
      if (method === 'GET' && pathname === '/api/scan/github-user') {
        const user = (
          url.searchParams.get('user') ??
          url.searchParams.get('username') ??
          ''
        ).trim();
        if (!user) {
          sendJson(res, 400, { error: 'Missing required query parameter: user' });
          return;
        }
        try {
          const result = await scanGithubUserKeys(user);
          sendJson(res, 200, result);
        } catch (err) {
          sendJson(res, 400, { error: getErrorMessage(err) });
        }
        return;
      }

      // GET /api/scan/github-repo
      if (method === 'GET' && pathname === '/api/scan/github-repo') {
        const repo = url.searchParams.get('repo')?.trim() ?? '';
        if (!repo) {
          sendJson(res, 400, { error: 'Missing required query parameter: repo' });
          return;
        }
        try {
          const result = await scanPublicGithubRepo(repo);
          sendJson(res, 200, result);
        } catch (err) {
          sendJson(res, 400, { error: getErrorMessage(err) });
        }
        return;
      }

      // GET /api/compare
      if (method === 'GET' && pathname === '/api/compare') {
        const a = url.searchParams.get('a')?.trim() ?? '';
        const b = url.searchParams.get('b')?.trim() ?? '';
        if (!a || !b) {
          sendJson(res, 400, { error: 'Missing required query parameters: a and b' });
          return;
        }
        try {
          const report = await compareDomains(normalizeDomainInput(a), normalizeDomainInput(b));
          sendJson(res, 200, report);
        } catch (err) {
          sendJson(res, 400, { error: getErrorMessage(err) });
        }
        return;
      }

      // GET /api/demo/:id
      const demoMatch = pathname.match(/^\/api\/demo\/([^/]+)$/);
      if (method === 'GET' && demoMatch) {
        const id = decodeURIComponent(demoMatch[1]!).toLowerCase();
        if (!['acme', 'cloudflare', 'gov-cnsa'].includes(id)) {
          sendJson(res, 404, { error: `Unknown demo fixture '${id}'.` });
          return;
        }
        sendJson(res, 200, getDemoReport(id), { 'Cache-Control': 'public, max-age=300' });
        return;
      }

      // GET /api/leaderboard
      if (method === 'GET' && pathname === '/api/leaderboard') {
        sendJson(res, 200, { entries: getDemoLeaderboard() }, { 'Cache-Control': 'public, max-age=300' });
        return;
      }

      // Sync Bridge: /api/sync/:code/stream
      const syncStreamMatch = pathname.match(/^\/api\/sync\/([^/]+)\/stream$/);
      if (method === 'GET' && syncStreamMatch) {
        const code = decodeURIComponent(syncStreamMatch[1]!);
        if (!SYNC_CODE_REGEX.test(code)) {
          sendJson(res, 400, { error: 'Invalid sync code.' });
          return;
        }

        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        });

        const existing = getSync(code);
        if (existing) {
          res.write(`data: ${JSON.stringify({ type: 'synced', audit: existing })}\n\n`);
          res.end();
          return;
        }

        res.write(': connected\n\n');

        let subs = syncListeners.get(code);
        if (!subs) {
          subs = new Set();
          syncListeners.set(code, subs);
        }

        const cleanup = () => {
          clearInterval(ping);
          clearTimeout(timeout);
          const cur = syncListeners.get(code);
          if (cur) {
            cur.delete(onAudit);
            if (cur.size === 0) syncListeners.delete(code);
          }
        };

        const onAudit = (audit: LocalAndRepoAudit) => {
          if (!res.writableEnded) {
            res.write(`data: ${JSON.stringify({ type: 'synced', audit })}\n\n`);
            res.end();
          }
          cleanup();
        };

        subs.add(onAudit);
        const ping = setInterval(() => {
          if (!res.writableEnded) res.write(': ping\n\n');
        }, 15_000);
        const timeout = setTimeout(() => {
          if (!res.writableEnded) {
            res.write(`data: ${JSON.stringify({ type: 'expired', code })}\n\n`);
            res.end();
          }
          cleanup();
        }, SYNC_TTL_MS);

        req.on('close', cleanup);
        return;
      }

      // Sync Bridge: POST/GET /api/sync/:code
      const syncMatch = pathname.match(/^\/api\/sync\/([^/]+)$/);
      if (syncMatch) {
        const code = decodeURIComponent(syncMatch[1]!);
        if (!SYNC_CODE_REGEX.test(code)) {
          sendJson(res, 400, { error: 'Invalid sync code.' });
          return;
        }
        if (method === 'GET') {
          const audit = getSync(code);
          sendJson(res, 200, audit ? { found: true, audit } : { found: false }, {
            'Cache-Control': 'no-store',
          });
          return;
        }
        if (method === 'POST') {
          let rawText: string;
          let parsed: unknown;
          try {
            rawText = await readRequestBody(req);
            if (PRIVATE_KEY_MARKER_RE.test(rawText)) {
              sendJson(res, 400, { error: 'Private key material detected and rejected.' });
              return;
            }
            parsed = JSON.parse(rawText);
          } catch (err) {
            sendJson(res, 400, { error: getErrorMessage(err) });
            return;
          }

          const candidate =
            parsed && typeof parsed === 'object' && 'audit' in parsed && parsed.audit
              ? (parsed as { audit: unknown }).audit
              : parsed;

          if (
            !candidate ||
            typeof candidate !== 'object' ||
            !Array.isArray((candidate as LocalAndRepoAudit).tools) ||
            !Array.isArray((candidate as LocalAndRepoAudit).sshKeys) ||
            !Array.isArray((candidate as LocalAndRepoAudit).codeFindings)
          ) {
            sendJson(res, 400, { error: 'Invalid LocalAndRepoAudit payload.' });
            return;
          }

          if (getSync(code)) {
            sendJson(
              res,
              409,
              { error: 'Sync code already used. Generate a fresh code in your browser.' },
              { 'Cache-Control': 'no-store' },
            );
            return;
          }

          setSync(code, candidate as LocalAndRepoAudit);
          sendJson(res, 200, { ok: true, code }, { 'Cache-Control': 'no-store' });
          return;
        }
      }

      // GET /badge/:domain.svg
      const badgeMatch = pathname.match(/^\/badge\/([^/]+)\.svg$/i);
      if (method === 'GET' && badgeMatch) {
        const rawDomain = decodeURIComponent(badgeMatch[1]!);
        let svg: string;
        if (rawDomain.toLowerCase() === 'acme.example' || rawDomain.toLowerCase() === 'acme') {
          svg = generateStatusBadgeSvg('acme.example', getDemoReport('acme'));
        } else {
          try {
            const normalized = normalizeDomainInput(rawDomain);
            const result = await quickProbeHost(normalized);
            svg = generateStatusBadgeSvg(normalized, result);
          } catch (err) {
            svg = generateStatusBadgeSvg(
              rawDomain.slice(0, 64),
              fallbackQuickResult(rawDomain.slice(0, 64), getErrorMessage(err)),
            );
          }
        }
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml; charset=utf-8',
          'Cache-Control': 'public, max-age=600',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(svg);
        return;
      }

      // Local CLI UI runs strictly offline/local — anonymous aggregator is disabled (404).
      if (pathname === '/api/nettest' || pathname.startsWith('/api/nettest/')) {
        sendJson(
          res,
          404,
          {
            error: 'Anonymous network measurement aggregator is disabled in local CLI UI mode.',
            path: pathname,
          },
          { 'Cache-Control': 'no-store' },
        );
        return;
      }

      // Unknown /api/* routes return JSON 404
      if (pathname === '/api' || pathname.startsWith('/api/')) {
        sendJson(res, 404, { error: 'Not found', path: pathname });
        return;
      }

      // Static Web UI serving + SPA fallback
      if ((method === 'GET' || method === 'HEAD') && webDistDir) {
        let decodedPath: string;
        try {
          decodedPath = decodeURIComponent(pathname);
        } catch {
          sendJson(res, 400, { error: 'Malformed URL path' });
          return;
        }

        const root = path.resolve(webDistDir);
        const rel = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
        const candidate = path.resolve(root, rel);

        if (candidate !== root && !candidate.startsWith(root + path.sep)) {
          sendJson(res, 403, { error: 'Forbidden path' });
          return;
        }

        let targetFile: string | null = null;
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          targetFile = candidate;
        } else {
          const indexFile = path.join(root, 'index.html');
          if (fs.existsSync(indexFile)) targetFile = indexFile;
        }

        if (targetFile) {
          const ext = path.extname(targetFile).toLowerCase();
          res.writeHead(200, {
            'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream',
            'Cache-Control': rel.startsWith('assets/')
              ? 'public, max-age=31536000, immutable'
              : 'no-cache',
          });
          if (method === 'HEAD') {
            res.end();
          } else {
            res.end(fs.readFileSync(targetFile));
          }
          return;
        }
      }

      // Fallback HTML when built apps/web/dist is absent
      if (method === 'GET' || method === 'HEAD') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-cache',
        });
        res.end(method === 'HEAD' ? undefined : renderFallbackHtml(localPreload));
        return;
      }

      sendJson(res, 404, { error: 'Not found', path: pathname });
    } catch (err) {
      if (!res.headersSent) {
        sendJson(res, 500, { error: getErrorMessage(err) });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  return new Promise<StartedLocalUiServer>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      boundPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        server,
        host,
        port: boundPort,
        url: `http://${host}:${boundPort}`,
        hasWebDist: Boolean(webDistDir),
        close: () =>
          new Promise<void>((res, rej) => {
            server.close((err) => (err ? rej(err) : res()));
          }),
      });
    });
  });
}
