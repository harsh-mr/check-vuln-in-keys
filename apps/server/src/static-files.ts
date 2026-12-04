import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Context } from 'hono';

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

export function getMimeType(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  return MIME_TYPES[ext] ?? 'application/octet-stream';
}

export function resolveStaticWebDir(explicitDir?: string): string | null {
  const candidates: string[] = [];

  if (explicitDir) {
    candidates.push(path.resolve(explicitDir));
  }
  if (process.env.QUANTAFEED_WEB_DIR) {
    candidates.push(path.resolve(process.env.QUANTAFEED_WEB_DIR));
  }

  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  candidates.push(
    path.resolve(currentDir, '../../web/dist'),
    path.resolve(currentDir, '../../../apps/web/dist'),
    path.resolve(process.cwd(), 'apps/web/dist'),
    path.resolve(process.cwd(), '../web/dist'),
  );

  for (const dir of candidates) {
    try {
      const indexFile = path.join(dir, 'index.html');
      if (fs.existsSync(indexFile) && fs.statSync(indexFile).isFile()) {
        return dir;
      }
    } catch {
      // Skip unreadable paths.
    }
  }

  return null;
}

/**
 * Safely serves a file from `rootDir` or falls back to `index.html` for SPA routes.
 * Never handles `/api/*` or `/badge/*` paths.
 */
export function serveStaticOrSpa(c: Context, rootDir: string): Response | null {
  const method = c.req.method.toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    return null;
  }

  const reqPath = c.req.path;
  if (reqPath === '/api' || reqPath.startsWith('/api/') || reqPath.startsWith('/badge/')) {
    return null;
  }

  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(reqPath);
  } catch {
    return c.json({ error: 'Malformed URL path' }, 400);
  }

  const normalizedRoot = path.resolve(rootDir);

  // Content negotiation for AI agents: if `/` is requested explicitly as Markdown (not HTML),
  // serve `/llms.txt` directly as token-efficient `text/markdown; charset=utf-8`.
  const acceptHeader = (c.req.header('accept') ?? '').toLowerCase();
  if (
    decodedPath === '/' &&
    acceptHeader.includes('text/markdown') &&
    !acceptHeader.includes('text/html')
  ) {
    const llmsPath = path.join(normalizedRoot, 'llms.txt');
    if (fs.existsSync(llmsPath) && fs.statSync(llmsPath).isFile()) {
      const content = method === 'HEAD' ? null : fs.readFileSync(llmsPath);
      const headers = new Headers();
      headers.set('Content-Type', 'text/markdown; charset=utf-8');
      headers.set('Cache-Control', 'no-cache');
      headers.set('Vary', 'Accept');
      headers.set('Access-Control-Allow-Origin', '*');
      headers.set('X-Content-Type-Options', 'nosniff');
      return new Response(content, { status: 200, headers });
    }
  }

  const relativeTarget = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
  const candidatePath = path.resolve(normalizedRoot, relativeTarget);

  // Prevent directory traversal outside staticWebDir.
  if (
    candidatePath !== normalizedRoot &&
    !candidatePath.startsWith(normalizedRoot + path.sep)
  ) {
    return c.json({ error: 'Forbidden path' }, 403);
  }

  let fileToServe: string | null = null;
  let isHashedAsset = false;

  try {
    if (fs.existsSync(candidatePath)) {
      const stat = fs.statSync(candidatePath);
      if (stat.isFile()) {
        fileToServe = candidatePath;
        isHashedAsset = relativeTarget.startsWith('assets/');
      } else if (stat.isDirectory()) {
        const nestedIndex = path.join(candidatePath, 'index.html');
        if (fs.existsSync(nestedIndex) && fs.statSync(nestedIndex).isFile()) {
          fileToServe = nestedIndex;
        }
      }
    }
  } catch {
    fileToServe = null;
  }

  // SPA fallback to root index.html for client-side routes.
  if (!fileToServe) {
    const indexPath = path.join(normalizedRoot, 'index.html');
    if (fs.existsSync(indexPath) && fs.statSync(indexPath).isFile()) {
      fileToServe = indexPath;
    } else {
      return null;
    }
  }

  const content = method === 'HEAD' ? null : fs.readFileSync(fileToServe);
  const mimeType = getMimeType(fileToServe);
  const headers = new Headers();
  headers.set('Content-Type', mimeType);
  headers.set(
    'Cache-Control',
    isHashedAsset ? 'public, max-age=31536000, immutable' : 'no-cache',
  );
  headers.set('Access-Control-Allow-Origin', '*');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');

  if (mimeType.startsWith('text/html')) {
    headers.set('Vary', 'Accept');
    headers.set(
      'Link',
      '</llms.txt>; rel="describedby"; type="text/plain", </openapi.json>; rel="service-desc"; type="application/openapi+json", </sitemap.xml>; rel="sitemap"; type="application/xml"',
    );
  }

  return new Response(content, { status: 200, headers });
}
