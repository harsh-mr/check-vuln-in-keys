/**
 * Streaming Domain Exposure Orchestrator, CDN Illusion Calculator & Quick Host Prober.
 *
 * Features:
 *  - Parallel non-blocking streaming via AsyncGenerator<ScanEvent, ExposureReport>
 *  - Hard 14s global scan budget with 6-way concurrency caps
 *  - 10-minute in-memory TTL caches for both full domain reports & quick host probes
 *  - Smooth demo streaming for `options.demo` or `acme.example`
 *  - Side-by-side `compareDomains(domainA, domainB)`
 */

import * as crypto from 'node:crypto';
import type {
  CdnIllusionSummary,
  CompareReport,
  EmailDnsAudit,
  ExposureReport,
  ExposureReportStats,
  ExposureSeverity,
  IdentityTokenAudit,
  LocalAndRepoAudit,
  PqcVerdict,
  QuickHostResult,
  RemediationDiff,
  SaasVendorFinding,
  ScanEvent,
  ThreatClock,
  TlsEndpointResult,
} from './types.js';
import { normalizeDomainInput, probeTlsEndpoint } from './probes/index.js';
import {
  detectCdnProvider,
  getCnsa2DaysRemaining,
  worstVerdict,
} from './policy/nsa-pp26-4956.js';
import {
  auditEmailAndDns,
  auditIdentityTokens,
  collectDnsSignals,
  detectCnameCdn,
  discoverAndProbeSaasStack,
  discoverSubdomains,
} from './discovery/index.js';
import { getDemoReport } from './demo/fixtures.js';

const REPORT_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const QUICK_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const QUICK_ERROR_CACHE_TTL_MS = 60 * 1000; // 1 minute
const MAX_REPORT_CACHE_ENTRIES = 200;
const MAX_QUICK_CACHE_ENTRIES = 1000;
const GLOBAL_SCAN_BUDGET_MS = 14_000;
const SUBDOMAIN_CONCURRENCY = 6;
const DEMO_TICK_MS = 60;

interface CachedReportEntry {
  report: ExposureReport;
  maxSubdomains: number;
  expiresAt: number;
}

interface CachedQuickEntry {
  result: QuickHostResult;
  expiresAt: number;
}

const domainReportCache = new Map<string, CachedReportEntry>();
const quickHostCache = new Map<string, CachedQuickEntry>();

const SEVERITY_ORDER: Record<ExposureSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  info: 3,
  pass: 4,
};

const CLOCK_ORDER: Record<ThreatClock, number> = {
  immediate_ecc256: 0,
  hndl_kex: 1,
  cnsa2_2027: 2,
  pki_staged: 3,
  none: 4,
};

function isPqcProtectedVerdict(verdict: PqcVerdict): boolean {
  return verdict === 'CNSA_2_READY' || verdict === 'RFC_10024_HYBRID';
}

function shortVerdictLabel(verdict: PqcVerdict): string {
  switch (verdict) {
    case 'CNSA_2_READY':
      return 'CNSA 2.0 Ready';
    case 'RFC_10024_HYBRID':
      return 'RFC 10024 Hybrid';
    case 'CNSA_1_INTERIM':
      return 'CNSA 1.0 Interim';
    case 'PP_26_4956_EXPOSED':
      return 'Classical ECC';
    case 'INCONCLUSIVE':
    default:
      return 'Inconclusive';
  }
}

/**
 * Computes the empirical CDN Illusion summary comparing Edge posture (apex)
 * against discovered subdomains and SaaS vendor operational endpoints.
 */
export function computeCdnIllusion(
  apex: TlsEndpointResult,
  subdomains: TlsEndpointResult[],
  saasVendors: SaasVendorFinding[],
): CdnIllusionSummary {
  const allEndpoints = [apex, ...subdomains];
  const totalEndpoints = allEndpoints.length;
  const pqcEndpoints = allEndpoints.filter((e) => isPqcProtectedVerdict(e.verdict)).length;
  const exposedEndpoints = allEndpoints.filter((e) => e.verdict === 'PP_26_4956_EXPOSED').length;

  const exposedSubdomains = subdomains.filter((s) => s.verdict === 'PP_26_4956_EXPOSED').length;

  const totalVendors = saasVendors.length;
  const pqcVendors = saasVendors.filter((v) => isPqcProtectedVerdict(v.verdict)).length;
  const exposedVendors = saasVendors.filter((v) => v.verdict === 'PP_26_4956_EXPOSED').length;

  const edgeVerdict = apex.verdict;
  const edgeGroupName = apex.wire?.negotiatedGroup?.name ?? shortVerdictLabel(edgeVerdict);
  const edgeActor = apex.cdnProvider ? `${apex.cdnProvider} edge` : 'Apex edge';
  const edgeLabel = apex.cdnProvider
    ? `${apex.cdnProvider} Edge (${edgeGroupName})`
    : `Apex (${edgeGroupName})`;

  // A company's own surface verdict reflects ITS OWN infrastructure (apex + subdomains).
  // Third-party SaaS vendors are surfaced clearly alongside it, never misbranding a company
  // like google.com (6/6 MLKEM1024) as "Exposed" solely over a DocuSign TXT verification record.
  const surfaceVerdict = worstVerdict([
    apex.verdict,
    ...subdomains.map((s) => s.verdict),
  ]);

  const hasIllusion = isPqcProtectedVerdict(edgeVerdict) && exposedSubdomains > 0;

  let surfaceLabel: string;
  if (exposedSubdomains > 0 && exposedVendors > 0) {
    surfaceLabel = `${exposedSubdomains}/${subdomains.length} Subdomains & ${exposedVendors}/${totalVendors} SaaS Exposed`;
  } else if (exposedSubdomains > 0) {
    surfaceLabel = `${exposedSubdomains}/${subdomains.length} Subdomains Exposed`;
  } else if (isPqcProtectedVerdict(surfaceVerdict) && exposedVendors > 0) {
    surfaceLabel = `${pqcEndpoints}/${totalEndpoints} Own Endpoints PQC · ${exposedVendors} Vendor Note`;
  } else if (isPqcProtectedVerdict(surfaceVerdict)) {
    surfaceLabel = `${pqcEndpoints}/${totalEndpoints} Endpoints PQC Ready`;
  } else {
    surfaceLabel = shortVerdictLabel(surfaceVerdict);
  }

  let headline: string;
  if (hasIllusion) {
    const gapParts: string[] = [
      `${exposedSubdomains} of ${subdomains.length} subdomains`,
    ];
    if (exposedVendors > 0) {
      gapParts.push(`${exposedVendors} of ${totalVendors} SaaS vendors`);
    }
    headline = `CDN Illusion Detected: ${edgeActor} negotiates ${edgeGroupName}, but ${gapParts.join(' and ')} remain on quantum-vulnerable classical cryptography.`;
  } else if (isPqcProtectedVerdict(edgeVerdict)) {
    const vendorSuffix =
      exposedVendors > 0
        ? ` Note: ${exposedVendors} of ${totalVendors} connected third-party SaaS vendor(s) still use classical cryptography on their own servers.`
        : '';
    headline = `Consistent Post-Quantum Posture: ${edgeActor} (${edgeGroupName}) and all ${pqcEndpoints} live scanned endpoint(s) are quantum-protected.${vendorSuffix}`;
  } else if (edgeVerdict === 'PP_26_4956_EXPOSED') {
    headline = `Full-Surface Classical Exposure: ${edgeActor} negotiates ${edgeGroupName} and ${exposedEndpoints} of ${totalEndpoints} scanned endpoints lack post-quantum key exchange.`;
  } else if (edgeVerdict === 'CNSA_1_INTERIM') {
    headline = `CNSA 1.0 Interim Posture: ${edgeActor} negotiates ${edgeGroupName} (384-bit classical interim) without ML-KEM hybrid key exchange yet.`;
  } else {
    headline = `Scan completed across ${totalEndpoints} endpoint(s) and ${totalVendors} SaaS vendor(s); apex posture was inconclusive.`;
  }

  return {
    hasIllusion,
    cdnDetected: apex.cdnProvider,
    edgeVerdict,
    edgeLabel,
    surfaceVerdict,
    surfaceLabel,
    totalEndpoints,
    pqcEndpoints,
    exposedEndpoints,
    totalVendors,
    pqcVendors,
    exposedVendors,
    headline,
  };
}

/**
 * Counts verdict totals across all checked surfaces in an ExposureReport.
 */
export function computeReportStats(
  apex: TlsEndpointResult,
  subdomains: TlsEndpointResult[],
  emailDns: EmailDnsAudit,
  saasVendors: SaasVendorFinding[],
  localAudit?: LocalAndRepoAudit,
  identity?: IdentityTokenAudit,
): ExposureReportStats {
  const verdicts: PqcVerdict[] = [
    apex.verdict,
    ...subdomains.map((s) => s.verdict),
    emailDns.verdict,
    ...saasVendors.map((v) => v.verdict),
    ...(localAudit ? [localAudit.verdict] : []),
    // Only count login tokens when a sign-in provider was actually found.
    ...(identity && identity.providers.length > 0 ? [identity.verdict] : []),
  ];

  const stats: ExposureReportStats = {
    totalChecked: verdicts.length,
    cnsa2Ready: 0,
    hybridReady: 0,
    interim: 0,
    exposed: 0,
    inconclusive: 0,
  };

  for (const v of verdicts) {
    switch (v) {
      case 'CNSA_2_READY':
        stats.cnsa2Ready++;
        break;
      case 'RFC_10024_HYBRID':
        stats.hybridReady++;
        break;
      case 'CNSA_1_INTERIM':
        stats.interim++;
        break;
      case 'PP_26_4956_EXPOSED':
        stats.exposed++;
        break;
      case 'INCONCLUSIVE':
      default:
        stats.inconclusive++;
        break;
    }
  }

  return stats;
}

/**
 * Deduplicates and prioritizes remediations across apex, subdomains, email/DNS,
 * SaaS vendors, and optional local/repo audits.
 */
export function aggregatePriorityRemediations(
  apex: TlsEndpointResult,
  subdomains: TlsEndpointResult[],
  emailDns: EmailDnsAudit,
  saasVendors: SaasVendorFinding[],
  localAudit?: LocalAndRepoAudit,
  identity?: IdentityTokenAudit,
): RemediationDiff[] {
  const raw: RemediationDiff[] = [
    ...apex.remediations,
    ...subdomains.flatMap((s) => s.remediations),
    ...emailDns.remediations,
    ...(identity ? identity.remediations : []),
    ...saasVendors.flatMap((v) => v.tlsResult.remediations),
    ...(localAudit
      ? localAudit.codeFindings
          .filter((f) => f.category !== 'compatibility')
          .map((f) => f.remediation)
      : []),
    ...(localAudit
      ? localAudit.sshKeys
          .map((k) => k.remediation)
          .filter((r): r is RemediationDiff => Boolean(r))
      : []),
  ];

  const deduped = new Map<string, RemediationDiff>();
  for (const item of raw) {
    const key = `${item.id}::${item.stack}`;
    if (!deduped.has(key)) {
      deduped.set(key, item);
    }
  }

  return [...deduped.values()]
    .sort((a, b) => {
      const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      if (sevDiff !== 0) return sevDiff;
      return CLOCK_ORDER[a.clock] - CLOCK_ORDER[b.clock];
    })
    .slice(0, 20);
}

/**
 * Overall domain verdict = worst definitive verdict across the company's own TLS
 * surface (apex + discovered subdomains), with one guard: if the apex itself could
 * not be measured, the domain can never be reported as passing on the strength of a
 * lone subdomain.
 */
export function computeOverallVerdict(
  apex: TlsEndpointResult,
  subdomains: TlsEndpointResult[],
): PqcVerdict {
  const worst = worstVerdict([apex.verdict, ...subdomains.map((s) => s.verdict)]);
  if (apex.verdict === 'INCONCLUSIVE' && isPqcProtectedVerdict(worst)) {
    return 'INCONCLUSIVE';
  }
  return worst;
}

class AsyncEventChannel<T> implements AsyncIterable<T> {
  private readonly buffer: T[] = [];
  private readonly waiters: Array<(res: IteratorResult<T>) => void> = [];
  private closed = false;

  push(item: T): void {
    if (this.closed) return;
    const waiter = this.waiters.shift();
    if (waiter) {
      waiter({ value: item, done: false });
    } else {
      this.buffer.push(item);
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift();
      waiter?.({ value: undefined as unknown as T, done: true });
    }
  }

  [Symbol.asyncIterator](): AsyncIterator<T> {
    return {
      next: (): Promise<IteratorResult<T>> => {
        if (this.buffer.length > 0) {
          return Promise.resolve({ value: this.buffer.shift()!, done: false });
        }
        if (this.closed) {
          return Promise.resolve({ value: undefined as unknown as T, done: true });
        }
        return new Promise<IteratorResult<T>>((resolve) => {
          this.waiters.push(resolve);
        });
      },
    };
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function detectDemoAlias(rawDomain: string, demoFlag?: boolean): string | null {
  const cleaned = rawDomain
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    ?.split(':')[0] ?? '';

  if (demoFlag) {
    if (cleaned === 'cloudflare' || cleaned === 'cloudflare.com') return 'cloudflare';
    if (cleaned === 'gov-cnsa' || cleaned === 'cnsa-ref.example' || cleaned === 'cnsa') {
      return 'gov-cnsa';
    }
    return 'acme';
  }

  if (cleaned === 'acme.example' || cleaned === 'acme') return 'acme';
  if (cleaned === 'cnsa-ref.example' || cleaned === 'gov-cnsa') return 'gov-cnsa';
  return null;
}

async function enrichTlsEndpointWithCdn(
  endpoint: TlsEndpointResult,
  cnameCdn: string | undefined,
): Promise<TlsEndpointResult> {
  const cdn =
    endpoint.cdnProvider ??
    cnameCdn ??
    detectCdnProvider(endpoint.host, {
      cname: cnameCdn,
      issuer: endpoint.cert?.leaf.issuer,
    });
  if (cdn && cdn !== endpoint.cdnProvider) {
    return { ...endpoint, cdnProvider: cdn };
  }
  return endpoint;
}

function buildFallbackApex(domain: string): TlsEndpointResult {
  return {
    host: domain,
    port: 443,
    role: 'apex',
    verdict: 'INCONCLUSIVE',
    severity: 'info',
    error: 'Apex probe did not complete within global scan budget',
    errorCode: 'timeout',
    summary: `TLS probe for ${domain}:443 timed out before completing.`,
    remediations: [],
  };
}

function buildFallbackEmailDns(domain: string): EmailDnsAudit {
  return {
    domain,
    dnssec: {
      enabled: false,
      authenticatedData: false,
      algorithms: [],
      verdict: 'INCONCLUSIVE',
      summary: 'DNSSEC lookup did not complete within scan budget.',
    },
    mtaSts: {
      hasRecord: false,
      policyFetched: false,
      verdict: 'INCONCLUSIVE',
      summary: 'MTA-STS check did not complete within scan budget.',
    },
    dane: {
      hasTlsa: false,
      records: [],
      verdict: 'INCONCLUSIVE',
      summary: 'DANE/TLSA check skipped.',
    },
    dkim: [],
    mxHosts: [],
    port25Status: 'timeout',
    verdict: 'INCONCLUSIVE',
    summary: 'Email & DNS audit timed out within global scan budget.',
    remediations: [],
  };
}

/**
 * Streams real-time ScanEvents while auditing a domain's full post-quantum
 * exposure surface (Apex TLS, Subdomains, Email/DNSSEC, SaaS Vendors, and
 * login-token signing keys).
 *
 * Returns the complete `ExposureReport` as the generator return value (and emits
 * it in the final `{ type: 'complete', report }` event).
 */
export async function* streamDomainScan(
  rawDomain: string,
  options?: { demo?: boolean; maxSubdomains?: number },
): AsyncGenerator<ScanEvent, ExposureReport, void> {
  const demoAlias = detectDemoAlias(rawDomain, options?.demo);
  if (demoAlias) {
    const report = getDemoReport(demoAlias);
    const now = () => new Date().toISOString();

    yield { type: 'started', domain: report.domain, startedAt: now() };
    await delay(DEMO_TICK_MS);
    yield {
      type: 'telemetry',
      message: `Loaded offline demo profile (${report.domain}) — streaming realistic telemetry`,
      ts: now(),
    };
    await delay(DEMO_TICK_MS);
    yield { type: 'apex', data: report.apex };
    await delay(DEMO_TICK_MS);
    yield { type: 'email_dns', data: report.emailDns };
    for (const sub of report.subdomains) {
      await delay(DEMO_TICK_MS);
      yield { type: 'subdomain', data: sub };
    }
    for (const vendor of report.saasVendors) {
      await delay(DEMO_TICK_MS);
      yield { type: 'saas_vendor', data: vendor };
    }
    if (report.identity) {
      await delay(DEMO_TICK_MS);
      yield { type: 'identity', data: report.identity };
    }
    await delay(DEMO_TICK_MS);
    yield { type: 'complete', report };
    return report;
  }

  let domain: string;
  try {
    domain = normalizeDomainInput(rawDomain);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Invalid domain input.';
    yield { type: 'error', message };
    throw err;
  }

  const maxSubdomains = Math.max(1, Math.min(options?.maxSubdomains ?? 8, 20));
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();

  // Check 10-minute in-memory cache
  const cached = domainReportCache.get(domain);
  if (cached && cached.expiresAt > startedMs && cached.maxSubdomains >= maxSubdomains) {
    const cachedReport = structuredClone(cached.report);
    cachedReport.cnsa2DaysRemaining = getCnsa2DaysRemaining();

    yield { type: 'started', domain, startedAt };
    yield {
      type: 'telemetry',
      message: `Serving cached live scan for ${domain} (10-min TTL cache hit)`,
      ts: new Date().toISOString(),
    };
    yield { type: 'apex', data: cachedReport.apex };
    yield { type: 'email_dns', data: cachedReport.emailDns };
    for (const sub of cachedReport.subdomains) {
      yield { type: 'subdomain', data: sub };
    }
    for (const vendor of cachedReport.saasVendors) {
      yield { type: 'saas_vendor', data: vendor };
    }
    if (cachedReport.identity) {
      yield { type: 'identity', data: cachedReport.identity };
    }
    yield { type: 'complete', report: cachedReport };
    return cachedReport;
  }

  yield { type: 'started', domain, startedAt };
  yield {
    type: 'telemetry',
    message: `Starting parallel TLS 1.3 RFC 10024 wire probe, Email/DNSSEC audit, and subdomain discovery for ${domain}`,
    ts: new Date().toISOString(),
  };

  const deadlineAt = startedMs + GLOBAL_SCAN_BUDGET_MS;
  const remainingMs = () => Math.max(0, deadlineAt - Date.now());

  const channel = new AsyncEventChannel<ScanEvent>();

  let apexResult: TlsEndpointResult | undefined;
  let emailDnsResult: EmailDnsAudit | undefined;
  let identityResult: IdentityTokenAudit | undefined;
  const subdomainResults: TlsEndpointResult[] = [];
  const saasResults: SaasVendorFinding[] = [];
  // Set once the report is finalized (budget hit, all tracks done, or the consumer
  // stopped iterating). Workers check it so no new probes start after that point and
  // late results never leak into an already-returned (and cached) report.
  let cancelled = false;
  let budgetExceeded = false;

  // Track 1: Apex TLS probe + CNAME CDN detection (completes ASAP, typically <0.8s)
  // Falls back to www.<domain> when a bare apex has no A/AAAA record (common on .gov.in / banks)
  const apexTask = (async () => {
    let [rawApex, cnameCdn] = await Promise.all([
      probeTlsEndpoint(domain, { role: 'apex', timeoutMs: 4500 }),
      detectCnameCdn(domain),
    ]);
    if (rawApex.errorCode === 'dns_failed' && !domain.startsWith('www.')) {
      const wwwHost = `www.${domain}`;
      const [wwwApex, wwwCdn] = await Promise.all([
        probeTlsEndpoint(wwwHost, { role: 'apex', timeoutMs: 4500 }),
        detectCnameCdn(wwwHost),
      ]);
      if (wwwApex.errorCode !== 'dns_failed') {
        rawApex = wwwApex;
        cnameCdn = wwwCdn ?? cnameCdn;
        channel.push({
          type: 'telemetry',
          message: `Bare domain ${domain} has no DNS A/AAAA record — resolved via ${wwwHost}`,
          ts: new Date().toISOString(),
        });
      }
    }
    const enriched = await enrichTlsEndpointWithCdn(rawApex, cnameCdn);
    apexResult = enriched;
    channel.push({
      type: 'telemetry',
      message: `Apex ${enriched.host} probed in ${enriched.wire?.latencyMs ?? Date.now() - startedMs}ms -> ${enriched.wire?.negotiatedGroup?.name ?? enriched.verdict}`,
      ts: new Date().toISOString(),
    });
    channel.push({ type: 'apex', data: enriched });
  })().catch(() => {
    apexResult = buildFallbackApex(domain);
    channel.push({ type: 'apex', data: apexResult });
  });

  // Track 2: Port-25-independent Email & DNSSEC audit
  const emailDnsTask = (async () => {
    const audit = await auditEmailAndDns(domain);
    emailDnsResult = audit;
    channel.push({ type: 'email_dns', data: audit });
  })().catch(() => {
    emailDnsResult = buildFallbackEmailDns(domain);
    channel.push({ type: 'email_dns', data: emailDnsResult });
  });

  // Track 3: 2-Track Subdomain Discovery + 6-way concurrent TLS probing
  const subdomainsTask = (async () => {
    const discovered = await discoverSubdomains(domain, { maxSubdomains });
    channel.push({
      type: 'telemetry',
      message: `Discovered ${discovered.length} live subdomain(s) for ${domain}; probing TLS 1.3 key exchange...`,
      ts: new Date().toISOString(),
    });

    if (discovered.length === 0) return;

    let cursor = 0;
    const workerCount = Math.min(SUBDOMAIN_CONCURRENCY, discovered.length);

    async function subWorker(): Promise<void> {
      while (cursor < discovered.length) {
        if (cancelled) break;
        const idx = cursor++;
        const host = discovered[idx];
        if (!host) break;
        const budget = remainingMs();
        if (budget < 500) break;

        try {
          const [rawSub, cnameCdn] = await Promise.all([
            probeTlsEndpoint(host, {
              role: 'subdomain',
              timeoutMs: Math.min(4000, budget - 200),
            }),
            detectCnameCdn(host),
          ]);
          const enriched = await enrichTlsEndpointWithCdn(rawSub, cnameCdn);
          if (cancelled) break;
          subdomainResults.push(enriched);
          channel.push({ type: 'subdomain', data: enriched });
        } catch {
          // Ignore individual subdomain crash
        }
      }
    }

    await Promise.all(Array.from({ length: workerCount }, () => subWorker()));
  })().catch(() => {});

  // Track 4: SaaS stack DNS signature discovery + cached operational endpoint probing
  const saasTask = (async () => {
    const signals = await collectDnsSignals(domain);
    const budget = remainingMs();
    if (budget < 600) return;

    await discoverAndProbeSaasStack(domain, {
      signals,
      maxVendors: 10,
      concurrency: SUBDOMAIN_CONCURRENCY,
      timeoutMs: Math.min(4000, budget - 200),
      isCancelled: () => cancelled,
      onVendor: (vendor) => {
        if (cancelled) return;
        saasResults.push(vendor);
        channel.push({ type: 'saas_vendor', data: vendor });
      },
    });
  })().catch(() => {});

  // Track 5: Login token signing keys (OIDC / OAuth discovery + JWKS grading)
  const identityTask = (async () => {
    const audit = await auditIdentityTokens(domain, {
      timeoutMs: Math.max(0, remainingMs() - 500),
      isCancelled: () => cancelled,
    });
    if (cancelled) return;
    identityResult = audit;
    if (audit.providers.length > 0) {
      channel.push({
        type: 'telemetry',
        message: `Found ${audit.providers.length} sign-in provider(s); graded ${audit.providers.reduce((n, p) => n + p.keys.length, 0)} login-token signing key(s)`,
        ts: new Date().toISOString(),
      });
    }
    channel.push({ type: 'identity', data: audit });
  })().catch(() => {});

  // Enforce hard 14s global scan budget so no scan can ever hang
  let budgetTimer: ReturnType<typeof setTimeout> | undefined;
  const budgetPromise = new Promise<void>((resolve) => {
    budgetTimer = setTimeout(() => {
      budgetExceeded = true;
      channel.push({
        type: 'telemetry',
        message: 'Reached 14s global scan budget — finalizing report with collected findings.',
        ts: new Date().toISOString(),
      });
      resolve();
    }, GLOBAL_SCAN_BUDGET_MS);
  });

  const allDone = Promise.allSettled([
    apexTask,
    emailDnsTask,
    subdomainsTask,
    saasTask,
    identityTask,
  ]).then(
    () => undefined,
  );

  void Promise.race([allDone, budgetPromise]).finally(() => {
    if (budgetTimer) clearTimeout(budgetTimer);
    channel.close();
  });

  try {
    for await (const event of channel) {
      yield event;
    }
  } finally {
    // Runs on normal completion AND when the consumer stops early (client disconnect).
    cancelled = true;
    if (budgetTimer) clearTimeout(budgetTimer);
    channel.close();
  }

  // Snapshot results: background probes may still settle after this point.
  const finalSubdomains = [...subdomainResults];
  const finalSaas = [...saasResults];
  const finalApex = apexResult ?? buildFallbackApex(domain);
  const finalEmailDns = emailDnsResult ?? buildFallbackEmailDns(domain);
  const finalIdentity = identityResult;
  const cdnIllusion = computeCdnIllusion(finalApex, finalSubdomains, finalSaas);
  const overallVerdict = computeOverallVerdict(finalApex, finalSubdomains);
  const priorityRemediations = aggregatePriorityRemediations(
    finalApex,
    finalSubdomains,
    finalEmailDns,
    finalSaas,
    undefined,
    finalIdentity,
  );
  const stats = computeReportStats(
    finalApex,
    finalSubdomains,
    finalEmailDns,
    finalSaas,
    undefined,
    finalIdentity,
  );

  const report: ExposureReport = {
    id: crypto.randomUUID(),
    domain,
    scannedAt: new Date().toISOString(),
    mode: 'live',
    durationMs: Date.now() - startedMs,
    overallVerdict,
    cnsa2DaysRemaining: getCnsa2DaysRemaining(),
    cdnIllusion,
    apex: finalApex,
    subdomains: finalSubdomains,
    emailDns: finalEmailDns,
    saasVendors: finalSaas,
    ...(finalIdentity ? { identity: finalIdentity } : {}),
    priorityRemediations,
    stats,
    ...(budgetExceeded ? { partial: true } : {}),
  };

  // Never cache a budget-truncated scan: the next request should get a full attempt.
  if (!budgetExceeded) {
    if (domainReportCache.size >= MAX_REPORT_CACHE_ENTRIES) {
      const oldestKey = domainReportCache.keys().next().value;
      if (oldestKey !== undefined) {
        domainReportCache.delete(oldestKey);
      }
    }
    domainReportCache.set(domain, {
      report: structuredClone(report),
      maxSubdomains,
      expiresAt: Date.now() + REPORT_CACHE_TTL_MS,
    });
  }

  yield { type: 'complete', report };
  return report;
}

/**
 * Convenience wrapper around `streamDomainScan` that runs to completion and
 * returns the final `ExposureReport`.
 */
export async function scanDomain(
  domain: string,
  options?: { demo?: boolean; maxSubdomains?: number },
): Promise<ExposureReport> {
  const gen = streamDomainScan(domain, options);
  while (true) {
    const step = await gen.next();
    if (step.done) {
      return step.value;
    }
  }
}

/**
 * Fast, 10-minute cached single-host TLS 1.3 PQC probe tailored for the
 * Chrome Extension and `/badge/:domain.svg` endpoint.
 */
export async function quickProbeHost(
  rawHost: string,
  options?: { bypassCache?: boolean },
): Promise<QuickHostResult> {
  const host = normalizeDomainInput(rawHost);
  const now = Date.now();

  if (!options?.bypassCache) {
    const cached = quickHostCache.get(host);
    if (cached && cached.expiresAt > now) {
      return {
        ...cached.result,
        cached: true,
      };
    }
  }

  const startedMs = Date.now();
  const [rawResult, cnameCdn] = await Promise.all([
    probeTlsEndpoint(host, { role: 'apex', timeoutMs: 3500 }),
    detectCnameCdn(host),
  ]);
  const tlsResult = await enrichTlsEndpointWithCdn(rawResult, cnameCdn);
  const elapsedMs = Date.now() - startedMs;

  const quick: QuickHostResult = {
    host,
    verdict: tlsResult.verdict,
    negotiatedGroup: tlsResult.wire?.negotiatedGroup?.name,
    negotiatedVersion: tlsResult.wire?.negotiatedVersion,
    cdnProvider: tlsResult.cdnProvider,
    isHybridPqc: isPqcProtectedVerdict(tlsResult.verdict),
    isCnsa2: tlsResult.verdict === 'CNSA_2_READY',
    latencyMs: tlsResult.wire?.latencyMs ?? elapsedMs,
    cached: false,
    checkedAt: new Date().toISOString(),
    summary: tlsResult.summary,
    error: tlsResult.error,
  };

  if (quickHostCache.size >= MAX_QUICK_CACHE_ENTRIES) {
    const oldestKey = quickHostCache.keys().next().value;
    if (oldestKey !== undefined) {
      quickHostCache.delete(oldestKey);
    }
  }
  quickHostCache.set(host, {
    result: quick,
    expiresAt: Date.now() + (quick.error ? QUICK_ERROR_CACHE_TTL_MS : QUICK_CACHE_TTL_MS),
  });

  return quick;
}

/**
 * Audits two domains in parallel and returns a side-by-side CompareReport.
 */
export async function compareDomains(
  domainA: string,
  domainB: string,
): Promise<CompareReport> {
  const [left, right] = await Promise.all([scanDomain(domainA), scanDomain(domainB)]);
  return {
    left,
    right,
    comparedAt: new Date().toISOString(),
  };
}

/**
 * Clears in-memory orchestrator caches (useful for tests).
 */
export function clearOrchestratorCaches(): void {
  domainReportCache.clear();
  quickHostCache.clear();
}
