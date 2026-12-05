#!/usr/bin/env tsx
/**
 * Batch "State of the CDN Illusion" live scanner.
 *
 * Uses @quantafeed/core's real RFC 10024 TLS 1.3 wire prober (`quickProbeHost`)
 * to measure apex homepages vs. operational subdomains (`api.`, `auth.`, `login.`,
 * `app.`, `mail.`, `docs.`) across major Tech, AI, Cloud, Fintech & Gov domains.
 *
 * Usage:
 *   pnpm run scan:report
 *   pnpm run scan:report -- --limit 50 --out apps/web/public/data/cdn-illusion-2026.json
 */

import fs from 'node:fs';
import path from 'node:path';
import { quickProbeHost, type PqcVerdict, type QuickHostResult } from '../packages/core/src/index.js';

export interface DomainCohortItem {
  domain: string;
  name: string;
  category: 'AI' | 'Cloud' | 'DevTools' | 'Finance' | 'Enterprise' | 'Gov & Standards';
}

export interface SubdomainMeasurement {
  host: string;
  verdict: PqcVerdict;
  group?: string;
  latencyMs: number;
}

export interface CdnIllusionEntry {
  domain: string;
  name: string;
  category: DomainCohortItem['category'];
  apexVerdict: PqcVerdict;
  apexGroup: string;
  apexLatencyMs: number;
  subdomainsChecked: number;
  subdomainsExposed: number;
  subdomainsProtected: number;
  hasCdnIllusion: boolean;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' | '—';
  score: number;
  subdomains: SubdomainMeasurement[];
  opensslCmd: string;
}

export interface CdnIllusionDataset {
  generatedAt: string;
  advisory: string;
  methodology: string;
  totals: {
    domainsScanned: number;
    apexVerified: number;
    apexPqcReady: number;
    apexPqcPct: number;
    cdnIllusionCount: number;
    cdnIllusionPctOfPqcApex: number;
    fullyPqcReadyCount: number;
    fullyPqcReadyPct: number;
    totalOperationalEndpointsChecked: number;
    exposedOperationalEndpoints: number;
  };
  entries: CdnIllusionEntry[];
}

const DEFAULT_COHORT: readonly DomainCohortItem[] = [
  // AI Platforms
  { domain: 'openai.com', name: 'OpenAI', category: 'AI' },
  { domain: 'anthropic.com', name: 'Anthropic', category: 'AI' },
  { domain: 'huggingface.co', name: 'Hugging Face', category: 'AI' },
  { domain: 'perplexity.ai', name: 'Perplexity', category: 'AI' },
  { domain: 'mistral.ai', name: 'Mistral AI', category: 'AI' },
  { domain: 'cohere.com', name: 'Cohere', category: 'AI' },
  { domain: 'cursor.com', name: 'Cursor', category: 'AI' },
  { domain: 'replicate.com', name: 'Replicate', category: 'AI' },

  // Cloud & Edge
  { domain: 'google.com', name: 'Google', category: 'Cloud' },
  { domain: 'cloudflare.com', name: 'Cloudflare', category: 'Cloud' },
  { domain: 'fastly.com', name: 'Fastly', category: 'Cloud' },
  { domain: 'vercel.com', name: 'Vercel', category: 'Cloud' },
  { domain: 'netlify.com', name: 'Netlify', category: 'Cloud' },
  { domain: 'digitalocean.com', name: 'DigitalOcean', category: 'Cloud' },
  { domain: 'render.com', name: 'Render', category: 'Cloud' },
  { domain: 'fly.io', name: 'Fly.io', category: 'Cloud' },
  { domain: 'supabase.com', name: 'Supabase', category: 'Cloud' },
  { domain: 'akamai.com', name: 'Akamai', category: 'Cloud' },

  // Developer Platforms & Registries
  { domain: 'github.com', name: 'GitHub', category: 'DevTools' },
  { domain: 'gitlab.com', name: 'GitLab', category: 'DevTools' },
  { domain: 'npmjs.com', name: 'npm', category: 'DevTools' },
  { domain: 'pypi.org', name: 'PyPI', category: 'DevTools' },
  { domain: 'docker.com', name: 'Docker', category: 'DevTools' },
  { domain: 'sentry.io', name: 'Sentry', category: 'DevTools' },
  { domain: 'datadoghq.com', name: 'Datadog', category: 'DevTools' },
  { domain: 'linear.app', name: 'Linear', category: 'DevTools' },
  { domain: 'postman.com', name: 'Postman', category: 'DevTools' },
  { domain: 'snyk.io', name: 'Snyk', category: 'DevTools' },

  // Finance & Payments
  { domain: 'stripe.com', name: 'Stripe', category: 'Finance' },
  { domain: 'coinbase.com', name: 'Coinbase', category: 'Finance' },
  { domain: 'paypal.com', name: 'PayPal', category: 'Finance' },
  { domain: 'plaid.com', name: 'Plaid', category: 'Finance' },
  { domain: 'wise.com', name: 'Wise', category: 'Finance' },
  { domain: 'shopify.com', name: 'Shopify', category: 'Finance' },
  { domain: 'kraken.com', name: 'Kraken', category: 'Finance' },
  { domain: 'robinhood.com', name: 'Robinhood', category: 'Finance' },

  // Enterprise & Identity
  { domain: 'microsoft.com', name: 'Microsoft', category: 'Enterprise' },
  { domain: 'apple.com', name: 'Apple', category: 'Enterprise' },
  { domain: 'okta.com', name: 'Okta', category: 'Enterprise' },
  { domain: 'auth0.com', name: 'Auth0', category: 'Enterprise' },
  { domain: 'slack.com', name: 'Slack', category: 'Enterprise' },
  { domain: 'notion.so', name: 'Notion', category: 'Enterprise' },
  { domain: 'figma.com', name: 'Figma', category: 'Enterprise' },
  { domain: 'zoom.us', name: 'Zoom', category: 'Enterprise' },
  { domain: 'atlassian.com', name: 'Atlassian', category: 'Enterprise' },
  { domain: 'discord.com', name: 'Discord', category: 'Enterprise' },

  // Gov, Standards & Public Infra
  { domain: 'nist.gov', name: 'NIST', category: 'Gov & Standards' },
  { domain: 'cisa.gov', name: 'CISA', category: 'Gov & Standards' },
  { domain: 'ietf.org', name: 'IETF', category: 'Gov & Standards' },
  { domain: 'wikipedia.org', name: 'Wikipedia', category: 'Gov & Standards' },
];

const OPERATIONAL_PREFIXES = ['api', 'auth', 'login', 'app', 'mail', 'docs'] as const;

function isPqcProtected(v: PqcVerdict): boolean {
  return v === 'CNSA_2_READY' || v === 'RFC_10024_HYBRID';
}

function isExposed(v: PqcVerdict): boolean {
  return v === 'PP_26_4956_EXPOSED' || v === 'CNSA_1_INTERIM';
}

function gradeFromScore(score: number, verified: boolean): CdnIllusionEntry['grade'] {
  if (!verified) return '—';
  if (score >= 92) return 'A+';
  if (score >= 82) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 38) return 'D';
  return 'F';
}

function scoreEntry(
  apexVerdict: PqcVerdict,
  subsChecked: number,
  subsProtected: number,
  subsExposed: number,
): number {
  if (apexVerdict === 'INCONCLUSIVE') return 0;
  let score = 0;
  if (apexVerdict === 'CNSA_2_READY') score += 55;
  else if (apexVerdict === 'RFC_10024_HYBRID') score += 50;
  else if (apexVerdict === 'CNSA_1_INTERIM') score += 30;
  else score += 16;

  if (subsChecked > 0) {
    const ratio = subsProtected / subsChecked;
    score += Math.round(ratio * 45);
    if (subsExposed > 0 && isPqcProtected(apexVerdict)) {
      score = Math.min(score, 84);
    }
  } else {
    // Only apex verified; cap below A+ until operational subdomains exist/pass
    score += isPqcProtected(apexVerdict) ? 34 : 15;
  }
  return Math.max(0, Math.min(100, score));
}

async function safeProbe(host: string): Promise<QuickHostResult | null> {
  try {
    const res = await quickProbeHost(host, 443, { timeoutMs: 3200, skipCache: true });
    if (res.verdict === 'INCONCLUSIVE' && !res.negotiatedGroup) {
      return null;
    }
    return res;
  } catch {
    return null;
  }
}

async function scanCohortItem(item: DomainCohortItem): Promise<CdnIllusionEntry> {
  const apexProbe =
    (await safeProbe(item.domain)) ??
    (await safeProbe(`www.${item.domain}`));

  const subResults = await Promise.all(
    OPERATIONAL_PREFIXES.map(async (prefix) => {
      const host = `${prefix}.${item.domain}`;
      const res = await safeProbe(host);
      if (!res) return null;
      return {
        host,
        verdict: res.verdict,
        group: res.negotiatedGroup,
        latencyMs: res.latencyMs,
      } satisfies SubdomainMeasurement;
    }),
  );

  const subdomains = subResults.filter((x): x is SubdomainMeasurement => x !== null);
  const apexVerdict: PqcVerdict = apexProbe?.verdict ?? 'INCONCLUSIVE';
  const apexGroup = apexProbe?.negotiatedGroup ?? (apexVerdict === 'INCONCLUSIVE' ? 'Unverified' : 'Classical');
  const subdomainsChecked = subdomains.length;
  const subdomainsProtected = subdomains.filter((s) => isPqcProtected(s.verdict)).length;
  const subdomainsExposed = subdomains.filter((s) => isExposed(s.verdict)).length;
  const hasCdnIllusion = isPqcProtected(apexVerdict) && subdomainsExposed > 0;
  const score = scoreEntry(apexVerdict, subdomainsChecked, subdomainsProtected, subdomainsExposed);
  const grade = gradeFromScore(score, apexVerdict !== 'INCONCLUSIVE');

  return {
    domain: item.domain,
    name: item.name,
    category: item.category,
    apexVerdict,
    apexGroup,
    apexLatencyMs: apexProbe?.latencyMs ?? 0,
    subdomainsChecked,
    subdomainsExposed,
    subdomainsProtected,
    hasCdnIllusion,
    grade,
    score,
    subdomains,
    opensslCmd: `openssl s_client -connect ${item.domain}:443 -servername ${item.domain} -tls1_3 -groups X25519MLKEM768 </dev/null`,
  };
}

async function runWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;

  async function next(): Promise<void> {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await worker(items[idx]!);
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, () => next()));
  return results;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let limit = DEFAULT_COHORT.length;
  let outPath = path.resolve(process.cwd(), 'apps/web/public/data/cdn-illusion-2026.json');

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--limit' && args[i + 1]) {
      limit = Math.max(1, Number(args[i + 1]) || DEFAULT_COHORT.length);
      i += 1;
    } else if (args[i] === '--out' && args[i + 1]) {
      outPath = path.resolve(process.cwd(), args[i + 1]!);
      i += 1;
    }
  }

  const cohort = DEFAULT_COHORT.slice(0, limit);
  console.log(`Scanning ${cohort.length} major domains (apex + ${OPERATIONAL_PREFIXES.join('/')} operational subdomains)...`);

  const entries = await runWithConcurrency(cohort, 8, async (item) => {
    const res = await scanCohortItem(item);
    const flag = res.hasCdnIllusion ? 'CDN ILLUSION' : res.apexVerdict;
    console.log(
      `  ${res.domain.padEnd(20)} | ${res.grade.padEnd(2)} (${String(res.score).padStart(3)}) | Apex: ${res.apexGroup.padEnd(18)} | Subs exposed: ${res.subdomainsExposed}/${res.subdomainsChecked} | ${flag}`,
    );
    return res;
  });

  // Sort: verified first, then highest score, then fewer exposed subdomains
  entries.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    if (a.subdomainsExposed !== b.subdomainsExposed) return a.subdomainsExposed - b.subdomainsExposed;
    return a.domain.localeCompare(b.domain);
  });

  const apexVerified = entries.filter((e) => e.apexVerdict !== 'INCONCLUSIVE').length;
  const apexPqcReady = entries.filter((e) => isPqcProtected(e.apexVerdict)).length;
  const cdnIllusionCount = entries.filter((e) => e.hasCdnIllusion).length;
  const fullyPqcReadyCount = entries.filter(
    (e) => isPqcProtected(e.apexVerdict) && e.subdomainsExposed === 0,
  ).length;
  const totalOperationalEndpointsChecked = entries.reduce((s, e) => s + e.subdomainsChecked, 0);
  const exposedOperationalEndpoints = entries.reduce((s, e) => s + e.subdomainsExposed, 0);

  const dataset: CdnIllusionDataset = {
    generatedAt: new Date().toISOString(),
    advisory: 'NSA Cybersecurity Advisory PP-26-4956 (Dec 2, 2026) · IETF RFC 10024',
    methodology:
      'Live raw-wire TLS 1.3 ClientHello probes offering MLKEM1024 (0x0202), SecP384r1MLKEM1024 (0x11ed), and X25519MLKEM768 (0x11ec) against each domain apex and live operational subdomains (api, auth, login, app, mail, docs).',
    totals: {
      domainsScanned: entries.length,
      apexVerified,
      apexPqcReady,
      apexPqcPct: apexVerified > 0 ? Math.round((apexPqcReady / apexVerified) * 100) : 0,
      cdnIllusionCount,
      cdnIllusionPctOfPqcApex:
        apexPqcReady > 0 ? Math.round((cdnIllusionCount / apexPqcReady) * 100) : 0,
      fullyPqcReadyCount,
      fullyPqcReadyPct: apexVerified > 0 ? Math.round((fullyPqcReadyCount / apexVerified) * 100) : 0,
      totalOperationalEndpointsChecked,
      exposedOperationalEndpoints,
    },
    entries,
  };

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(dataset, null, 2)}\n`, 'utf8');
  console.log(`\nSaved live dataset to ${outPath}`);
  console.log(JSON.stringify(dataset.totals, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
