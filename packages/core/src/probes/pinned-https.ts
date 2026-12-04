/**
 * SSRF-safe HTTPS GET for URLs that come from third-party documents (e.g. an
 * OpenID Connect `jwks_uri`).
 *
 * - `https:` on port 443 only; no credentials, no IP literals, no internal suffixes.
 * - DNS is resolved once by `validatePublicHostname` (every A/AAAA must be public)
 *   and the socket is pinned to that IP, so a rebinding answer cannot redirect it.
 *   SNI and certificate verification still use the real hostname.
 * - Redirects are followed manually (each hop re-validated), up to `maxRedirects`.
 * - Bodies are capped at `maxBytes`; larger responses fail instead of buffering.
 */

import * as https from 'node:https';
import type { LookupFunction } from 'node:net';
import { SsrfBlockedError, validatePublicHostname } from './ssrf-guard.js';

export interface PinnedHttpsResponse {
  /** Final URL after redirects. */
  url: string;
  status: number;
  contentType: string;
  body: string;
}

export interface PinnedHttpsOptions {
  timeoutMs: number;
  maxBytes: number;
  maxRedirects?: number;
  accept?: string;
}

export class PinnedHttpsError extends Error {
  constructor(
    message: string,
    readonly code: 'invalid_url' | 'ssrf_blocked' | 'timeout' | 'too_large' | 'too_many_redirects' | 'network',
  ) {
    super(message);
    this.name = 'PinnedHttpsError';
  }
}

/** Parses and checks a URL is plain `https://host[:443]/path` with no credentials. */
export function parseSafeHttpsUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new PinnedHttpsError(`Not a valid URL: ${raw.slice(0, 120)}`, 'invalid_url');
  }
  if (url.protocol !== 'https:') {
    throw new PinnedHttpsError(`Only https:// URLs are fetched (got ${url.protocol})`, 'invalid_url');
  }
  if (url.username || url.password) {
    throw new PinnedHttpsError('URLs with embedded credentials are not fetched', 'invalid_url');
  }
  if (url.port && url.port !== '443') {
    throw new PinnedHttpsError(`Only port 443 is fetched (got ${url.port})`, 'invalid_url');
  }
  return url;
}

function requestOnce(
  url: URL,
  ip: string,
  family: 4 | 6,
  options: PinnedHttpsOptions,
  deadline: number,
): Promise<{ status: number; location?: string; contentType: string; body: string }> {
  const pinnedLookup: LookupFunction = (_hostname, opts, callback) => {
    if (opts && typeof opts === 'object' && opts.all) {
      (callback as unknown as (err: null, addrs: { address: string; family: number }[]) => void)(null, [
        { address: ip, family },
      ]);
    } else {
      callback(null, ip, family);
    }
  };

  return new Promise((resolve, reject) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      reject(new PinnedHttpsError('Request timed out', 'timeout'));
      return;
    }

    const req = https.request(
      {
        protocol: 'https:',
        hostname: url.hostname,
        port: 443,
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        agent: false,
        lookup: pinnedLookup,
        headers: {
          Accept: options.accept ?? 'application/json',
          'User-Agent': 'quantafeed/0.1.0',
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const contentType = String(res.headers['content-type'] ?? '');
        if (status >= 300 && status < 400) {
          const location = typeof res.headers.location === 'string' ? res.headers.location : undefined;
          res.resume();
          resolve({ status, location, contentType, body: '' });
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > options.maxBytes) {
            req.destroy(new PinnedHttpsError(`Response exceeded ${options.maxBytes} bytes`, 'too_large'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          resolve({ status, contentType, body: Buffer.concat(chunks).toString('utf8') });
        });
        res.on('error', reject);
      },
    );

    const timer = setTimeout(() => {
      req.destroy(new PinnedHttpsError('Request timed out', 'timeout'));
    }, remaining);
    req.on('close', () => clearTimeout(timer));
    req.on('error', (err) => {
      clearTimeout(timer);
      reject(
        err instanceof PinnedHttpsError
          ? err
          : new PinnedHttpsError(err instanceof Error ? err.message : 'Network error', 'network'),
      );
    });
    req.end();
  });
}

/** Resolves and checks the host, giving up (as a timeout) once the deadline passes. */
async function validateWithinDeadline(
  hostname: string,
  deadline: number,
): Promise<{ hostname: string; ip: string; family: 4 | 6 }> {
  const remaining = deadline - Date.now();
  if (remaining <= 0) throw new PinnedHttpsError('Request timed out', 'timeout');
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new PinnedHttpsError('Request timed out', 'timeout')), remaining);
  });
  try {
    return await Promise.race([validatePublicHostname(hostname), timeout]);
  } catch (err) {
    if (err instanceof PinnedHttpsError) throw err;
    if (err instanceof SsrfBlockedError) throw new PinnedHttpsError(err.message, 'ssrf_blocked');
    throw new PinnedHttpsError(err instanceof Error ? err.message : 'Host validation failed', 'network');
  } finally {
    clearTimeout(timer);
  }
}

/**
 * GETs an https URL with DNS pinned to a verified public IP. Throws
 * `PinnedHttpsError` on any failure (code `ssrf_blocked` for non-public hosts).
 */
export async function pinnedHttpsGet(
  rawUrl: string,
  options: PinnedHttpsOptions,
): Promise<PinnedHttpsResponse> {
  const deadline = Date.now() + options.timeoutMs;
  const maxRedirects = options.maxRedirects ?? 2;
  let url = parseSafeHttpsUrl(rawUrl);

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const pinned = await validateWithinDeadline(url.hostname, deadline);

    const res = await requestOnce(url, pinned.ip, pinned.family, options, deadline);
    if (res.status >= 300 && res.status < 400) {
      if (!res.location) {
        throw new PinnedHttpsError(`HTTP ${res.status} without a Location header`, 'network');
      }
      let next: string;
      try {
        next = new URL(res.location, url).toString();
      } catch {
        throw new PinnedHttpsError(`Redirect to an invalid URL: ${res.location.slice(0, 120)}`, 'invalid_url');
      }
      url = parseSafeHttpsUrl(next);
      continue;
    }
    return { url: url.toString(), status: res.status, contentType: res.contentType, body: res.body };
  }

  throw new PinnedHttpsError(`More than ${maxRedirects} redirects`, 'too_many_redirects');
}
