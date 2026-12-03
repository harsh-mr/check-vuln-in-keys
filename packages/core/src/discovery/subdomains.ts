/**
 * Never-hanging 2-track subdomain discovery + CNAME CDN fingerprinting.
 *
 * Track 1 (Instant): parallel DNS lookup of high-value security-critical prefixes
 * with wildcard DNS detection and a strict 1.5s cap per lookup.
 * Track 2 (CT Logs): crt.sh with CertSpotter fallback under a hard 3.5s abort
 * timeout and a 2 MB streaming body cap.
 */

import * as dns from 'node:dns';
import * as crypto from 'node:crypto';

export interface SubdomainDiscoveryOptions {
  maxSubdomains?: number;
  skipCtLogs?: boolean;
}

const TRACK1_PREFIXES = [
  'www',
  'api',
  'app',
  'auth',
  'sso',
  'mail',
  'vpn',
  'status',
  'admin',
  'staging',
  'login',
  'docs',
] as const;

const CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_CACHE_ENTRIES = 500;
const CT_TIMEOUT_MS = 3500;
const CT_MAX_BYTES = 2 * 1024 * 1024; // 2 MB cap
const DNS_LOOKUP_TIMEOUT_MS = 1500;

interface CacheEntry {
  hosts: string[];
  expiresAt: number;
}

const discoveryCache = new Map<string, CacheEntry>();

const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const CNAME_CDN_RULES: ReadonlyArray<{ pattern: RegExp; provider: string }> = [
  { pattern: /(?:^|\.)cloudflare(?:\.net|\.com)$/i, provider: 'Cloudflare' },
  { pattern: /(?:^|\.)cdn\.cloudflare\.net$/i, provider: 'Cloudflare' },
  { pattern: /(?:^|\.)fastly(?:lb)?\.net$/i, provider: 'Fastly' },
  { pattern: /(?:^|\.)akamai(?:edge|zed)?\.net$/i, provider: 'Akamai' },
  { pattern: /(?:^|\.)edge(?:key|suite)\.net$/i, provider: 'Akamai' },
  { pattern: /(?:^|\.)cloudfront\.net$/i, provider: 'AWS CloudFront' },
  { pattern: /(?:^|\.)elb\.amazonaws\.com$/i, provider: 'AWS ALB/ELB' },
  { pattern: /(?:^|\.)awsglobalaccelerator\.com$/i, provider: 'AWS Global Accelerator' },
  { pattern: /(?:^|\.)vercel(?:-dns\.com|\.app)$/i, provider: 'Vercel' },
  { pattern: /(?:^|\.)netlify(?:globalcdn\.com|\.app)$/i, provider: 'Netlify' },
  { pattern: /(?:^|\.)azurefd\.net$/i, provider: 'Azure Front Door' },
  { pattern: /(?:^|\.)azureedge\.net$/i, provider: 'Azure CDN' },
  { pattern: /(?:^|\.)trafficmanager\.net$/i, provider: 'Azure Traffic Manager' },
  { pattern: /(?:^|\.)(?:ghs\.googlehosted\.com|googleusercontent\.com)$/i, provider: 'Google Front End' },
  { pattern: /(?:^|\.)github\.io$/i, provider: 'GitHub Pages' },
  { pattern: /(?:^|\.)(?:incapdns|impervadns)\.net$/i, provider: 'Imperva' },
  { pattern: /(?:^|\.)b-cdn\.net$/i, provider: 'BunnyCDN' },
  { pattern: /(?:^|\.)sucuri\.net$/i, provider: 'Sucuri' },
];

const SECURITY_PREFIX_RANK: ReadonlyArray<{ rank: number; prefixes: readonly string[] }> = [
  { rank: 1, prefixes: ['auth', 'sso', 'login', 'oauth', 'id', 'accounts', 'identity', 'signin'] },
  { rank: 2, prefixes: ['api', 'gateway', 'graphql', 'webhooks', 'webhook', 'ws', 'rpc'] },
  { rank: 3, prefixes: ['vpn', 'remote', 'bastion', 'wireguard', 'wg', 'ssh', 'citrix', 'rdp'] },
  { rank: 4, prefixes: ['admin', 'console', 'portal', 'dashboard', 'manage', 'ops', 'internal'] },
  { rank: 5, prefixes: ['mail', 'smtp', 'imap', 'webmail', 'mx'] },
  { rank: 6, prefixes: ['app', 'pay', 'checkout', 'billing', 'vault', 'keys', 'kms'] },
  { rank: 7, prefixes: ['staging', 'dev', 'sandbox', 'beta', 'test', 'status'] },
  { rank: 8, prefixes: ['www', 'docs', 'cdn', 'static', 'blog'] },
];

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return new Promise<T | null>((resolve) => {
    timer = setTimeout(() => resolve(null), timeoutMs);
    promise
      .then((value) => {
        if (timer) clearTimeout(timer);
        resolve(value);
      })
      .catch(() => {
        if (timer) clearTimeout(timer);
        resolve(null);
      });
  });
}

async function lookupIps(host: string, timeoutMs = DNS_LOOKUP_TIMEOUT_MS): Promise<string[]> {
  const res = await withTimeout(
    dns.promises.lookup(host, { all: true }),
    timeoutMs,
  );
  if (!res || res.length === 0) return [];
  return res.map((entry) => entry.address).sort();
}

/**
 * Inspects a hostname's CNAME chain and returns a normalized CDN/edge provider
 * name if recognized (Cloudflare, Fastly, Akamai, CloudFront, Vercel, Netlify,
 * Azure Front Door, etc.).
 */
export async function detectCnameCdn(host: string): Promise<string | undefined> {
  const target = await resolveCnameTarget(host);
  if (!target) return undefined;
  return matchCdnFromCname(target);
}

/**
 * Resolves the first CNAME target for a host under a 1.5s cap.
 */
export async function resolveCnameTarget(host: string): Promise<string | undefined> {
  const cnames = await withTimeout(dns.promises.resolveCname(host), DNS_LOOKUP_TIMEOUT_MS);
  if (!cnames || cnames.length === 0) return undefined;
  return cnames[0]?.toLowerCase().replace(/\.$/, '');
}

/**
 * Pure helper matching a CNAME target string against known CDN/edge suffixes.
 */
export function matchCdnFromCname(cname: string): string | undefined {
  const normalized = cname.toLowerCase().replace(/\.$/, '');
  for (const rule of CNAME_CDN_RULES) {
    if (rule.pattern.test(normalized)) {
      return rule.provider;
    }
  }
  return undefined;
}

/**
 * Scores a subdomain for security-critical prioritization (lower is higher priority).
 */
export function scoreSubdomainPriority(host: string, baseDomain: string): number {
  const suffix = `.${baseDomain}`;
  const subPart = host.endsWith(suffix) ? host.slice(0, -suffix.length) : host;
  const labels = subPart.split('.');
  const leftMost = labels[0] ?? '';

  for (const group of SECURITY_PREFIX_RANK) {
    if (group.prefixes.includes(leftMost)) {
      return group.rank * 10 + Math.min(labels.length - 1, 5);
    }
    if (group.prefixes.some((p) => leftMost.startsWith(`${p}-`) || leftMost.endsWith(`-${p}`))) {
      return group.rank * 10 + 5 + Math.min(labels.length - 1, 5);
    }
  }

  return 100 + Math.min(labels.length, 5) * 10 + Math.min(subPart.length, 30);
}

/**
 * Cleans and validates a raw candidate name from CT logs against the base domain.
 */
export function sanitizeSubdomainCandidate(raw: string, baseDomain: string): string | null {
  let host = raw.trim().toLowerCase();
  if (!host) return null;
  // Strip wildcard prefix and trailing dot
  while (host.startsWith('*.')) {
    host = host.slice(2);
  }
  host = host.replace(/\.$/, '');
  if (!host || host === baseDomain) return null;
  if (!host.endsWith(`.${baseDomain}`)) return null;
  if (host.includes('_') || host.includes('*') || host.length > 253) return null;
  if (!HOSTNAME_RE.test(host)) return null;
  return host;
}

async function readResponseWithCap(
  url: string,
  timeoutMs: number,
  maxBytes: number,
): Promise<string | null> {
  try {
    const res = await fetch(url, {
      headers: {
        Accept: 'application/json',
        'User-Agent': 'quantafeed/0.1.0 (+https://github.com/harsh-mr/check-vuln-in-keys)',
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok || !res.body) return null;

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let totalBytes = 0;
    let text = '';

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            const allowed = value.byteLength - (totalBytes - maxBytes);
            if (allowed > 0) {
              text += decoder.decode(value.subarray(0, allowed), { stream: false });
            }
            await reader.cancel().catch(() => {});
            break;
          }
          text += decoder.decode(value, { stream: true });
        }
      }
      text += decoder.decode();
    } finally {
      reader.releaseLock();
    }

    return text;
  } catch {
    return null;
  }
}

function extractDomainsFromText(rawText: string, baseDomain: string): string[] {
  const escapedBase = baseDomain.replace(/\./g, '\\.');
  const re = new RegExp(`(?:\\*\\.)?(?:[a-z0-9-]+\\.)+${escapedBase}`, 'gi');
  const found = new Set<string>();
  const matches = rawText.match(re);
  if (!matches) return [];
  for (const m of matches) {
    const clean = sanitizeSubdomainCandidate(m, baseDomain);
    if (clean) found.add(clean);
  }
  return [...found];
}

async function queryCrtSh(domain: string, timeoutMs: number): Promise<string[]> {
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`;
  const text = await readResponseWithCap(url, timeoutMs, CT_MAX_BYTES);
  if (!text) return [];

  const found = new Set<string>();
  try {
    const parsed = JSON.parse(text) as unknown;
    if (Array.isArray(parsed)) {
      for (const row of parsed) {
        if (!row || typeof row !== 'object') continue;
        const nameValue = (row as { name_value?: unknown }).name_value;
        const commonName = (row as { common_name?: unknown }).common_name;
        const rawNames: string[] = [];
        if (typeof nameValue === 'string') {
          rawNames.push(...nameValue.split(/\r?\n/));
        }
        if (typeof commonName === 'string') {
          rawNames.push(commonName);
        }
        for (const candidate of rawNames) {
          const clean = sanitizeSubdomainCandidate(candidate, domain);
          if (clean) found.add(clean);
        }
      }
      return [...found];
    }
  } catch {
    // Response may have been truncated at the 2 MB safety cap — salvage valid names via regex.
    return extractDomainsFromText(text, domain);
  }
  return [...found];
}

async function queryCertSpotter(domain: string, timeoutMs: number): Promise<string[]> {
  const url =
    `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}` +
    '&include_subdomains=true&expand=dns_names';
  const text = await readResponseWithCap(url, timeoutMs, CT_MAX_BYTES);
  if (!text) return [];

  const found = new Set<string>();
  try {
    const parsed = JSON.parse(text) as unknown;
    if (Array.isArray(parsed)) {
      for (const row of parsed) {
        if (!row || typeof row !== 'object') continue;
        const dnsNames = (row as { dns_names?: unknown }).dns_names;
        if (Array.isArray(dnsNames)) {
          for (const name of dnsNames) {
            if (typeof name === 'string') {
              const clean = sanitizeSubdomainCandidate(name, domain);
              if (clean) found.add(clean);
            }
          }
        }
      }
      return [...found];
    }
  } catch {
    return extractDomainsFromText(text, domain);
  }
  return [...found];
}

async function discoverFromCtLogs(domain: string): Promise<string[]> {
  const startedAt = Date.now();
  const crtResults = await queryCrtSh(domain, CT_TIMEOUT_MS);
  if (crtResults.length > 0) {
    return crtResults;
  }

  const elapsed = Date.now() - startedAt;
  const remaining = CT_TIMEOUT_MS - elapsed;
  if (remaining < 400) {
    return [];
  }
  return queryCertSpotter(domain, remaining);
}

async function discoverTrack1Prefixes(domain: string): Promise<string[]> {
  // Wildcard DNS check with a random non-existent label
  const nonce = crypto.randomBytes(6).toString('hex');
  const wildcardPromise = lookupIps(`quantafeed-nx-${nonce}.${domain}`, 1000);

  const candidatePromises = TRACK1_PREFIXES.map(async (prefix) => {
    const host = `${prefix}.${domain}`;
    const ips = await lookupIps(host, DNS_LOOKUP_TIMEOUT_MS);
    return { host, ips };
  });

  const [wildcardIps, results] = await Promise.all([
    wildcardPromise,
    Promise.all(candidatePromises),
  ]);

  const wildcardSig = wildcardIps.length > 0 ? wildcardIps.join(',') : null;
  const liveHosts: string[] = [];

  for (const item of results) {
    if (item.ips.length === 0) continue;
    // Skip wildcard-synthesized hosts unless it's 'www'
    if (wildcardSig && item.ips.join(',') === wildcardSig && !item.host.startsWith('www.')) {
      continue;
    }
    liveHosts.push(item.host);
  }

  return liveHosts;
}

/**
 * Discovers live, security-prioritized subdomains using 2 parallel tracks:
 *   1. Instant high-value prefix DNS resolution (1.5s cap each)
 *   2. Certificate Transparency logs (crt.sh -> CertSpotter fallback, 3.5s cap, 2MB cap)
 *
 * Results are ranked with security-critical prefixes (`auth`, `sso`, `login`,
 * `api`, `vpn`, `admin`, `mail`, `app`) first, capped at `maxSubdomains` (default 8),
 * and cached in memory for 10 minutes.
 */
export async function discoverSubdomains(
  domain: string,
  options?: SubdomainDiscoveryOptions,
): Promise<string[]> {
  const normalized = domain.trim().toLowerCase().replace(/\.$/, '');
  const maxSubdomains = Math.max(1, Math.min(options?.maxSubdomains ?? 8, 30));

  const now = Date.now();
  const cached = discoveryCache.get(normalized);
  if (cached && cached.expiresAt > now) {
    return cached.hosts.slice(0, maxSubdomains);
  }

  const [track1, track2] = await Promise.all([
    discoverTrack1Prefixes(normalized),
    options?.skipCtLogs ? Promise.resolve<string[]>([]) : discoverFromCtLogs(normalized),
  ]);

  const track1Set = new Set(track1);
  const mergedSet = new Set<string>([...track1, ...track2]);

  const ranked = [...mergedSet].sort((a, b) => {
    const diff = scoreSubdomainPriority(a, normalized) - scoreSubdomainPriority(b, normalized);
    if (diff !== 0) return diff;
    return a.localeCompare(b);
  });

  // Track 1 hosts are already verified live; verify top CT-only candidates via fast DNS lookup
  const ctToVerify = ranked.filter((h) => !track1Set.has(h)).slice(0, maxSubdomains * 2);
  const verifiedCtResults = await Promise.all(
    ctToVerify.map(async (host) => {
      const ips = await lookupIps(host, 1200);
      return ips.length > 0 ? host : null;
    }),
  );

  const liveSet = new Set<string>(track1);
  for (const host of verifiedCtResults) {
    if (host) liveSet.add(host);
  }

  const finalRanked = [...liveSet].sort((a, b) => {
    const diff = scoreSubdomainPriority(a, normalized) - scoreSubdomainPriority(b, normalized);
    if (diff !== 0) return diff;
    return a.localeCompare(b);
  });

  if (discoveryCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = discoveryCache.keys().next().value;
    if (oldestKey !== undefined) {
      discoveryCache.delete(oldestKey);
    }
  }
  discoveryCache.set(normalized, {
    hosts: finalRanked,
    expiresAt: now + CACHE_TTL_MS,
  });

  return finalRanked.slice(0, maxSubdomains);
}

/**
 * Clears the in-memory subdomain discovery cache (useful for tests).
 */
export function clearSubdomainCache(): void {
  discoveryCache.clear();
}
