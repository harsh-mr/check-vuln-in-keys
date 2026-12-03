/**
 * SaaS Third-Party Supply-Chain Discovery & Live Operational Endpoint Prober.
 *
 * Collects DNS TXT/MX/NS/CNAME signals for a target domain, matches them against
 * the curated 30-vendor signature database, and probes each vendor's ACTUAL
 * operational endpoint (API/Auth/Webhook) with a 15-minute in-memory TTL cache.
 */

import * as dns from 'node:dns';
import type { SaasVendorFinding, TlsEndpointResult } from '../types.js';
import { probeTlsEndpoint } from '../probes/index.js';
import { buildVendorInquiryDraft } from '../policy/nsa-pp26-4956.js';
import {
  matchSaasVendorsFromDns,
  type DnsSignals,
  type SaasVendorSignature,
} from './saas-db.js';
import { resolveCnameTarget } from './subdomains.js';

const VENDOR_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const VENDOR_ERROR_CACHE_TTL_MS = 60 * 1000; // 1 minute on transient failure
const MAX_VENDOR_CACHE_ENTRIES = 250;
const DNS_TIMEOUT_MS = 1800;

interface VendorTlsCacheEntry {
  result: TlsEndpointResult;
  expiresAt: number;
}

const vendorTlsCache = new Map<string, VendorTlsCacheEntry>();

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

/**
 * Collects DNS TXT, MX, NS, and selected CNAME signals for SaaS stack detection.
 */
export async function collectDnsSignals(
  domain: string,
  extraHosts?: string[],
): Promise<DnsSignals> {
  const normalized = domain.trim().toLowerCase().replace(/\.$/, '');
  const cnameCandidates = [...new Set([normalized, `www.${normalized}`, ...(extraHosts ?? [])])].slice(
    0,
    8,
  );

  const [txtRaw, mxRaw, nsRaw, cnamesRaw] = await Promise.all([
    withTimeout(dns.promises.resolveTxt(normalized), DNS_TIMEOUT_MS),
    withTimeout(dns.promises.resolveMx(normalized), DNS_TIMEOUT_MS),
    withTimeout(dns.promises.resolveNs(normalized), DNS_TIMEOUT_MS),
    Promise.all(cnameCandidates.map((h) => resolveCnameTarget(h))),
  ]);

  const txt = (txtRaw ?? []).map((chunks) => chunks.join(''));
  const mx = (mxRaw ?? []).map((m) => m.exchange.toLowerCase().replace(/\.$/, ''));
  const ns = (nsRaw ?? []).map((n) => n.toLowerCase().replace(/\.$/, ''));
  const cnames = cnamesRaw.filter((c): c is string => Boolean(c));

  return { txt, mx, ns, cnames };
}

/**
 * Probes a single SaaS vendor's operational TLS endpoint (using a 15-min cache)
 * and builds an empirical, non-alarmist vendor inquiry email draft.
 */
export async function probeVendorEndpoint(
  signature: SaasVendorSignature,
  domain: string,
  detectedVia: string[],
  timeoutMs = 4000,
): Promise<SaasVendorFinding> {
  const now = Date.now();
  const cached = vendorTlsCache.get(signature.operationalHost);

  let tlsResult: TlsEndpointResult;
  if (cached && cached.expiresAt > now) {
    tlsResult = cached.result;
  } else {
    tlsResult = await probeTlsEndpoint(signature.operationalHost, {
      port: 443,
      role: 'vendor',
      timeoutMs,
    });

    if (vendorTlsCache.size >= MAX_VENDOR_CACHE_ENTRIES) {
      const oldestKey = vendorTlsCache.keys().next().value;
      if (oldestKey !== undefined) {
        vendorTlsCache.delete(oldestKey);
      }
    }
    vendorTlsCache.set(signature.operationalHost, {
      result: tlsResult,
      expiresAt: now + (tlsResult.error ? VENDOR_ERROR_CACHE_TTL_MS : VENDOR_CACHE_TTL_MS),
    });
  }

  const vendorInquiryDraft = buildVendorInquiryDraft(
    signature.name,
    signature.operationalHost,
    domain,
    tlsResult,
  );

  return {
    id: signature.id,
    name: signature.name,
    category: signature.category,
    detectedVia,
    operationalHost: signature.operationalHost,
    tlsResult,
    verdict: tlsResult.verdict,
    vendorInquiryDraft,
  };
}

export interface SaasDiscoveryOptions {
  signals?: DnsSignals;
  extraCnameHosts?: string[];
  maxVendors?: number;
  concurrency?: number;
  timeoutMs?: number;
  onVendor?: (finding: SaasVendorFinding) => void;
  /** Return true to stop starting new vendor probes (scan cancelled or out of budget). */
  isCancelled?: () => boolean;
}

/**
 * Discovers SaaS vendors used by `domain` via DNS signatures and live-probes
 * each detected vendor's operational endpoint with bounded concurrency.
 */
export async function discoverAndProbeSaasStack(
  domain: string,
  options?: SaasDiscoveryOptions,
): Promise<SaasVendorFinding[]> {
  const normalized = domain.trim().toLowerCase().replace(/\.$/, '');
  const signals =
    options?.signals ?? (await collectDnsSignals(normalized, options?.extraCnameHosts));
  const matched = matchSaasVendorsFromDns(signals).slice(0, options?.maxVendors ?? 12);

  if (matched.length === 0) {
    return [];
  }

  const concurrency = Math.max(1, Math.min(options?.concurrency ?? 6, 10));
  const timeoutMs = options?.timeoutMs ?? 4000;
  const results: SaasVendorFinding[] = [];
  let cursor = 0;

  async function worker(): Promise<void> {
    while (cursor < matched.length) {
      if (options?.isCancelled?.()) break;
      const index = cursor++;
      const item = matched[index];
      if (!item) break;
      try {
        const finding = await probeVendorEndpoint(
          item.signature,
          normalized,
          item.detectedVia,
          timeoutMs,
        );
        if (options?.isCancelled?.()) break;
        results.push(finding);
        options?.onVendor?.(finding);
      } catch {
        // Never allow a single vendor error to abort stack discovery
      }
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, matched.length) }, () => worker());
  await Promise.all(workers);

  return results;
}

/**
 * Clears the in-memory 15-minute SaaS vendor TLS probe cache (useful for tests).
 */
export function clearVendorProbeCache(): void {
  vendorTlsCache.clear();
}
