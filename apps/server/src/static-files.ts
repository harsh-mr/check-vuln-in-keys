import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Context } from 'hono';
import {
  FIX_PAGES,
  FIX_PAGES_BY_SLUG,
  NETWORK_TEST_SEO_SPEC,
  TOOL_PAGES,
  TOOL_PAGES_BY_SLUG,
  type FaqItem,
} from './seo-catalog.js';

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

const CANONICAL_ORIGIN = 'https://www.quantafeed.com';

interface CdnIllusionSubEntry {
  host: string;
  verdict: string;
  group?: string;
}

interface CdnIllusionEntry {
  domain: string;
  name: string;
  category: string;
  apexVerdict: string;
  apexGroup: string;
  subdomainsChecked: number;
  subdomainsExposed: number;
  subdomainsProtected: number;
  hasCdnIllusion: boolean;
  grade: string;
  score: number;
  subdomains: CdnIllusionSubEntry[];
  opensslCmd: string;
}

interface CdnIllusionDataset {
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

const datasetCache = new Map<string, CdnIllusionDataset | null>();

function loadCdnIllusionDataset(rootDir: string): CdnIllusionDataset | null {
  if (datasetCache.has(rootDir)) {
    return datasetCache.get(rootDir) ?? null;
  }
  const candidates = [
    path.join(rootDir, 'data', 'cdn-illusion-2026.json'),
    path.resolve(process.cwd(), 'apps/web/public/data/cdn-illusion-2026.json'),
  ];
  for (const file of candidates) {
    try {
      if (fs.existsSync(file) && fs.statSync(file).isFile()) {
        const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as CdnIllusionDataset;
        if (parsed && Array.isArray(parsed.entries)) {
          datasetCache.set(rootDir, parsed);
          return parsed;
        }
      }
    } catch {
      // Ignore unreadable dataset file.
    }
  }
  datasetCache.set(rootDir, null);
  return null;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function safeJsonLd(obj: unknown): string {
  return JSON.stringify(obj).replaceAll('<', '\\u003c').replaceAll('>', '\\u003e');
}

function sanitizeHostParam(raw: string | undefined): string | null {
  if (!raw) return null;
  const cleaned = raw
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]!
    .split(':')[0]!
    .replace(/\.$/, '')
    .toLowerCase();
  if (!cleaned || cleaned.length > 253) return null;
  if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(cleaned) || !cleaned.includes('.')) {
    return null;
  }
  return cleaned;
}

function isDuplicateOriginHost(hostHeader: string | undefined): boolean {
  if (!hostHeader) return false;
  const host = hostHeader.trim().toLowerCase().replace(/:\d+$/, '');
  return host.endsWith('.onrender.com');
}

interface RouteSeoSpec {
  title: string;
  description: string;
  canonical: string;
  ogImage?: string;
  noindex?: boolean;
  jsonLd?: unknown;
  bodyHtml: string;
}

function buildBreadcrumbJsonLd(items: Array<{ name: string; url: string }>) {
  return {
    '@type': 'BreadcrumbList',
    itemListElement: items.map((item, i) => ({
      '@type': 'ListItem',
      position: i + 1,
      name: item.name,
      item: item.url,
    })),
  };
}

function buildFaqJsonLd(faqs: readonly FaqItem[]) {
  return {
    '@type': 'FAQPage',
    mainEntity: faqs.map((f) => ({
      '@type': 'Question',
      name: f.q,
      acceptedAnswer: {
        '@type': 'Answer',
        text: f.a,
      },
    })),
  };
}

function renderFaqHtml(faqs: readonly FaqItem[]): string {
  if (faqs.length === 0) return '';
  const items = faqs
    .map(
      (f) =>
        `<dt style="font-weight:600;margin-top:12px;">${escapeHtml(f.q)}</dt><dd style="margin:4px 0 12px 0;color:#B4B4BE;">${escapeHtml(f.a)}</dd>`,
    )
    .join('');
  return `<h2>Frequently Asked Questions</h2><dl>${items}</dl>`;
}

function renderGlobalNavFooterHtml(): string {
  const toolLinks = TOOL_PAGES.slice(0, 8)
    .map((t) => `<a href="${t.path}" style="color:#E4E4EA;">${escapeHtml(t.name)}</a>`)
    .join(' · ');
  return `<nav aria-label="QuantaFeed tools and guides" style="margin-top:24px;padding-top:16px;border-top:1px solid #2A2A30;font-size:14px;">
  <p><strong>Free Security &amp; PQC Tools:</strong> ${toolLinks}</p>
  <p><a href="/" style="color:#E4E4EA;">Full Scanner</a> · <a href="/network" style="color:#E4E4EA;">Test Your Network</a> · <a href="/verify" style="color:#E4E4EA;">Pre-Cutover Verifiers</a> · <a href="/leaderboard" style="color:#E4E4EA;">Leaderboard</a> · <a href="/reports/state-of-the-cdn-illusion-2026" style="color:#E4E4EA;">CDN Illusion 2026 Report</a> · <a href="/compare/pqc-scanners-2026" style="color:#E4E4EA;">Compare PQC Scanners</a> · <a href="/guides/nsa-pp-26-4956-december-2026" style="color:#E4E4EA;">NSA PP-26-4956 Guide</a> · <a href="/guides/pqc-size-limits-what-breaks" style="color:#E4E4EA;">PQC Size Limits Guide</a> · <a href="/llms.txt" style="color:#E4E4EA;">llms.txt</a></p>
</nav>`;
}

function buildRouteSeo(c: Context, normalizedRoot: string): RouteSeoSpec {
  const reqPath = c.req.path.replace(/\/+$/, '') || '/';
  const viewParam = c.req.query('view')?.trim().toLowerCase();
  const domainQuery = sanitizeHostParam(c.req.query('domain'));
  const compareRaw = c.req.query('compare')?.trim();
  const dataset = loadCdnIllusionDataset(normalizedRoot);

  // 1. Dedicated Micro-Tool Pages (/tools/:slug)
  if (reqPath.startsWith('/tools/')) {
    const slug = reqPath.slice('/tools/'.length).toLowerCase();
    const tool = TOOL_PAGES_BY_SLUG.get(slug);
    if (tool) {
      const canonical = `${CANONICAL_ORIGIN}${tool.path}`;
      const checksHtml = tool.whatItChecks
        .map((line) => `<li>${escapeHtml(line)}</li>`)
        .join('');
      const relatedFixesHtml = tool.relatedFixSlugs
        .map((fsSlug) => FIX_PAGES_BY_SLUG.get(fsSlug))
        .filter((f): f is NonNullable<typeof f> => Boolean(f))
        .map((f) => `<li><a href="${f.path}" style="color:#E4E4EA;">${escapeHtml(f.h1)}</a></li>`)
        .join('');

      return {
        title: tool.title,
        description: tool.description,
        canonical,
        jsonLd: {
          '@context': 'https://schema.org',
          '@graph': [
            buildBreadcrumbJsonLd([
              { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
              { name: 'Tools', url: `${CANONICAL_ORIGIN}/tools/ssl-tls-checker` },
              { name: tool.name, url: canonical },
            ]),
            {
              '@type': 'SoftwareApplication',
              name: `QuantaFeed ${tool.name}`,
              url: canonical,
              applicationCategory: 'SecurityApplication',
              operatingSystem: 'Web, Linux, macOS, Windows',
              isAccessibleForFree: true,
              offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
              description: tool.description,
            },
            ...(tool.faqs.length > 0 ? [buildFaqJsonLd(tool.faqs)] : []),
          ],
        },
        bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:20px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Free Security Tool · Last verified Dec 2026</header>
  <h1>${escapeHtml(tool.h1)}</h1>
  <p>${escapeHtml(tool.lead)}</p>
  <h2>What This Free Tool Checks</h2>
  <ul>${checksHtml}</ul>
  <h2>Run From the Terminal (Offline &amp; CI-Ready)</h2>
  <pre style="background:#0E0E10;padding:12px 16px;border-radius:8px;overflow:auto;"><code>${escapeHtml(tool.cliExample)}</code></pre>
  ${relatedFixesHtml ? `<h2>Copy-Paste Remediation Guides</h2><ul>${relatedFixesHtml}</ul>` : ''}
  ${renderFaqHtml(tool.faqs)}
  ${renderGlobalNavFooterHtml()}
</main>`,
      };
    }
  }

  // 2. Per-Rule Remediation Pages (/fix/:slug)
  if (reqPath.startsWith('/fix/')) {
    const slug = reqPath.slice('/fix/'.length).toLowerCase();
    const fix = FIX_PAGES_BY_SLUG.get(slug);
    if (fix) {
      const canonical = `${CANONICAL_ORIGIN}${fix.path}`;
      const relatedTool = TOOL_PAGES_BY_SLUG.get(fix.relatedToolSlug);
      return {
        title: fix.title,
        description: fix.description,
        canonical,
        jsonLd: {
          '@context': 'https://schema.org',
          '@graph': [
            buildBreadcrumbJsonLd([
              { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
              { name: 'Fix Playbook', url: `${CANONICAL_ORIGIN}/guides/nsa-pp-26-4956-december-2026` },
              { name: fix.stack, url: canonical },
            ]),
            {
              '@type': 'TechArticle',
              headline: fix.h1,
              description: fix.description,
              datePublished: '2026-12-04',
              dateModified: '2026-12-04',
              author: { '@type': 'Organization', name: 'QuantaFeed' },
              mainEntityOfPage: canonical,
            },
            ...(fix.faqs.length > 0 ? [buildFaqJsonLd(fix.faqs)] : []),
          ],
        },
        bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:20px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Fix Playbook · ${escapeHtml(fix.stack)}</header>
  <h1>${escapeHtml(fix.h1)}</h1>
  <p><strong>Finding / Symptom:</strong> ${escapeHtml(fix.symptom)}</p>
  <p>${escapeHtml(fix.summary)}</p>
  <h2>Copy-Paste Configuration Fix</h2>
  <pre style="background:#0E0E10;padding:14px 16px;border-radius:8px;overflow:auto;"><code>${escapeHtml(fix.configSnippet)}</code></pre>
  <h2>Verify Live</h2>
  <pre style="background:#0E0E10;padding:12px 16px;border-radius:8px;overflow:auto;"><code>${escapeHtml(fix.verifyCmd)}</code></pre>
  ${relatedTool ? `<p>Test your stack live: <a href="${relatedTool.path}" style="color:#E4E4EA;">${escapeHtml(relatedTool.name)}</a></p>` : ''}
  ${renderFaqHtml(fix.faqs)}
  ${renderGlobalNavFooterHtml()}
</main>`,
      };
    }
  }

  // 3. Authoritative PQC & TLS Scanner Comparison (/compare/pqc-scanners-2026)
  if (reqPath === '/compare/pqc-scanners-2026') {
    const canonical = `${CANONICAL_ORIGIN}/compare/pqc-scanners-2026`;
    const compareFaqs: FaqItem[] = [
      {
        q: 'Which free PQC scanner checks beyond just the homepage TLS handshake?',
        a: 'QuantaFeed probes the apex homepage, Certificate Transparency subdomains (api.*, auth.*, mail.*), DNSSEC/MTA-STS/DKIM, OIDC/JWKS login signing keys, GitHub SSH keys, and local codebases with CycloneDX 1.6 CBOM export.',
      },
      {
        q: 'Does Qualys SSL Labs test post-quantum ML-KEM or SSH?',
        a: 'SSL Labs is the gold standard for deep classical SSL/TLS cipher grading, while QuantaFeed focuses on post-quantum RFC 10024 ML-KEM wire probing, hidden subdomain exposure (The CDN Illusion), OIDC/JWKS, SSH KEXINIT, and copy-paste remediation.',
      },
    ];
    return {
      title: 'Best Free Post-Quantum Cryptography (PQC) & TLS Scanners Compared (2026) — QuantaFeed',
      description:
        'Side-by-side technical comparison of QuantaFeed vs. Qualys SSL Labs, SecurityHeaders, Ciphersound, DigiCert PQC Checker, QuReady, and QRAMM across ML-KEM TLS, subdomains, SSH, JWKS, and CycloneDX CBOM.',
      canonical,
      jsonLd: {
        '@context': 'https://schema.org',
        '@graph': [
          buildBreadcrumbJsonLd([
            { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
            { name: 'Compare PQC Scanners (2026)', url: canonical },
          ]),
          {
            '@type': 'Article',
            headline: 'Best Free Post-Quantum Cryptography (PQC) & TLS Scanners Compared (2026)',
            datePublished: '2026-12-04',
            dateModified: '2026-12-04',
            author: { '@type': 'Organization', name: 'QuantaFeed' },
          },
          buildFaqJsonLd(compareFaqs),
        ],
      },
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:20px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · 2026 Technical Comparison</header>
  <h1>Best Free Post-Quantum Cryptography (PQC) &amp; TLS Scanners Compared (2026)</h1>
  <p>Most free post-quantum checkers only inspect a single homepage TLS handshake—which passes automatically on Cloudflare or Fastly while operational APIs, login signers, email, and SSH keys remain exposed. Here is how the major free scanners compare in December 2026.</p>
  <table style="width:100%;border-collapse:collapse;margin:20px 0;">
    <thead>
      <tr>
        <th style="text-align:left;padding:8px;border-bottom:1px solid #333;">Tool</th>
        <th style="text-align:left;padding:8px;border-bottom:1px solid #333;">RFC 10024 ML-KEM</th>
        <th style="text-align:left;padding:8px;border-bottom:1px solid #333;">CT Subdomains</th>
        <th style="text-align:left;padding:8px;border-bottom:1px solid #333;">SSH &amp; JWKS</th>
        <th style="text-align:left;padding:8px;border-bottom:1px solid #333;">CycloneDX CBOM &amp; CLI</th>
        <th style="text-align:left;padding:8px;border-bottom:1px solid #333;">Open Source</th>
      </tr>
    </thead>
    <tbody>
      <tr><td style="padding:8px;"><strong>QuantaFeed</strong></td><td style="padding:8px;">Yes (raw wire)</td><td style="padding:8px;">Yes (CDN Illusion)</td><td style="padding:8px;">Yes (SSH + OIDC/JWKS)</td><td style="padding:8px;">Yes (npx + CBOM 1.6)</td><td style="padding:8px;">Yes (MIT)</td></tr>
      <tr><td style="padding:8px;">Qualys SSL Labs</td><td style="padding:8px;">Partial</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td></tr>
      <tr><td style="padding:8px;">Ciphersound</td><td style="padding:8px;">Yes (TLS)</td><td style="padding:8px;">Limited (account)</td><td style="padding:8px;">No (TLS-only)</td><td style="padding:8px;">CLI (signup)</td><td style="padding:8px;">No</td></tr>
      <tr><td style="padding:8px;">DigiCert PQC Checker</td><td style="padding:8px;">Yes (single host)</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td></tr>
      <tr><td style="padding:8px;">QuReady</td><td style="padding:8px;">Yes (single host)</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td></tr>
      <tr><td style="padding:8px;">QRAMM TLS Analyzer</td><td style="padding:8px;">Yes (CLI)</td><td style="padding:8px;">No</td><td style="padding:8px;">No</td><td style="padding:8px;">Yes (CLI)</td><td style="padding:8px;">Yes</td></tr>
    </tbody>
  </table>
  ${renderFaqHtml(compareFaqs)}
  ${renderGlobalNavFooterHtml()}
</main>`,
    };
  }

  // 4. Live "State of the CDN Illusion (2026)" Dataset Report
  if (reqPath === '/reports/state-of-the-cdn-illusion-2026' || reqPath === '/guides/the-cdn-illusion') {
    const isReport = reqPath === '/reports/state-of-the-cdn-illusion-2026';
    const canonical = `${CANONICAL_ORIGIN}${reqPath}`;
    const t = dataset?.totals;
    const illusionRows = (dataset?.entries ?? [])
      .filter((e) => e.hasCdnIllusion || e.apexVerdict === 'PP_26_4956_EXPOSED' || e.apexVerdict === 'CNSA_1_INTERIM')
      .slice(0, 20)
      .map(
        (e) =>
          `<li><a href="/report/${encodeURIComponent(e.domain)}" style="color:#E4E4EA;"><strong>${escapeHtml(e.domain)}</strong></a> (${escapeHtml(e.category)}) — Grade ${escapeHtml(e.grade)} (${e.score}/100) · Apex: ${escapeHtml(e.apexGroup)} · Operational subdomains exposed: ${e.subdomainsExposed}/${e.subdomainsChecked}</li>`,
      )
      .join('');

    return {
      title: isReport
        ? 'State of the CDN Illusion (Dec 2026): Live Post-Quantum Audit of 50 Top Tech & Gov Domains — QuantaFeed'
        : 'The CDN Illusion Explained: Why Your Homepage Passes PQC While Your Company Fails — QuantaFeed',
      description: t
        ? `Live RFC 10024 TLS 1.3 wire scan of ${t.domainsScanned} major Tech, AI, Cloud, Finance & Gov domains: ${t.apexPqcPct}% pass on their homepage, yet ${t.cdnIllusionPctOfPqcApex}% of PQC homepages expose classical operational subdomains.`
        : 'Why Cloudflare/Fastly homepages pass post-quantum checks while api.*, auth.*, mail.*, SSH, and OIDC/JWKS remain exposed to Harvest-Now-Decrypt-Later attacks.',
      canonical,
      jsonLd: {
        '@context': 'https://schema.org',
        '@graph': [
          buildBreadcrumbJsonLd([
            { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
            { name: isReport ? 'State of the CDN Illusion (2026)' : 'The CDN Illusion Guide', url: canonical },
          ]),
          {
            '@type': isReport ? 'Dataset' : 'Article',
            name: 'State of the CDN Illusion — December 2026 Post-Quantum TLS Benchmark',
            description:
              'Reproducible raw-wire TLS 1.3 RFC 10024 ML-KEM measurements across 50 major global Tech, AI, Cloud, Finance, and Government domains and their operational subdomains.',
            datePublished: '2026-12-04',
            creator: { '@type': 'Organization', name: 'QuantaFeed' },
            license: 'https://opensource.org/licenses/MIT',
          },
        ],
      },
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:20px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Live Research Report · Dec 4, 2026</header>
  <h1>${isReport ? 'State of the CDN Illusion (December 2026): 50 Top Tech &amp; Gov Domains Audited Live' : 'The CDN Illusion: Your Homepage Looks Quantum-Safe. Your Company Isn&#39;t.'}</h1>
  ${
    t
      ? `<p>Following NSA Cybersecurity Advisory PP-26-4956 (Dec 2, 2026), we probed <strong>${t.domainsScanned} major domains</strong> and <strong>${t.totalOperationalEndpointsChecked} live operational subdomains</strong> (api, auth, login, app, mail, docs) over raw TLS 1.3 wire handshakes. While <strong>${t.apexPqcReady}/${t.apexVerified} (${t.apexPqcPct}%)</strong> negotiate post-quantum ML-KEM on their homepage, <strong>${t.cdnIllusionCount} (${t.cdnIllusionPctOfPqcApex}% of PQC-ready homepages)</strong> still expose classical ECC on operational subdomains—and <strong>${t.exposedOperationalEndpoints}</strong> operational endpoints remain vulnerable.</p>`
      : `<p>Single-URL PQC checkers create a false sense of security when Cloudflare, Fastly, or Vercel negotiates X25519MLKEM768 on your homepage while api.*, auth.*, mail.*, SSH, and OIDC/JWKS remain on classical 256-bit ECC.</p>`
  }
  ${illusionRows ? `<h2>CDN Illusion &amp; Exposed Highlights (Reproducible Live)</h2><ul>${illusionRows}</ul>` : ''}
  <p>Reproduce locally: <code>npx quantafeed-pqc-scan domain stripe.com</code> · <a href="/data/cdn-illusion-2026.json" style="color:#E4E4EA;">Download raw JSON dataset</a></p>
  ${renderGlobalNavFooterHtml()}
</main>`,
    };
  }

  // 5. NSA PP-26-4956 Guide (/guides/nsa-pp-26-4956-december-2026 OR legacy /?view=guide)
  if (reqPath === '/guides/nsa-pp-26-4956-december-2026' || viewParam === 'guide') {
    const canonical = `${CANONICAL_ORIGIN}/guides/nsa-pp-26-4956-december-2026`;
    return {
      title: 'Why Post-Quantum Encryption Matters — NSA PP-26-4956 Guide — QuantaFeed',
      description:
        'Plain-English and technical breakdown of NSA Advisory PP-26-4956 (Dec 2, 2026): flagged 256-bit ECC algorithms, six immediate upgrade actions, and 2027–2035 CNSA 2.0 deadlines.',
      canonical,
      jsonLd: {
        '@context': 'https://schema.org',
        '@graph': [
          buildBreadcrumbJsonLd([
            { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
            { name: 'NSA PP-26-4956 Guide', url: canonical },
          ]),
          {
            '@type': 'TechArticle',
            headline: 'Why Post-Quantum Encryption Matters Now (NSA Advisory PP-26-4956)',
            datePublished: '2026-12-03',
            dateModified: '2026-12-04',
            author: { '@type': 'Organization', name: 'QuantaFeed' },
          },
        ],
      },
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · NSA PP-26-4956 Guide</header>
  <h1>Why Post-Quantum Encryption Matters Now (NSA Advisory PP-26-4956)</h1>
  <p>Published December 2, 2026 alongside ONCD, CISA, and UK NCSC migration guidance, NSA Advisory PP-26-4956 urges organizations to accelerate migration from 256-bit elliptic-curve cryptography (P-256, X25519, Ed25519) and RSA under 3072 bits to IETF RFC 10024 hybrid ML-KEM (X25519MLKEM768) and CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512).</p>
  <h2>Algorithm Classification</h2>
  <ul>
    <li><strong>Replace (Flagged Classical):</strong> P-256, X25519, Ed25519, RSA-2048/1024, DSA, TLS 1.2 without PQC, WireGuard without PresharedKey, JWT ES256/EdDSA.</li>
    <li><strong>Stopgap (CNSA 1.0 Interim):</strong> P-384, RSA-3072+, AES-256, SHA-384, OpenSSH sntrup761x25519.</li>
    <li><strong>Quantum-Safe Target (RFC 10024 &amp; CNSA 2.0):</strong> X25519MLKEM768 (0x11ec), SecP384r1MLKEM1024 (0x11ed), ML-KEM-1024 (0x0202), ML-DSA-87, OpenSSH 10+ mlkem768x25519-sha256.</li>
  </ul>
  <h2>6 Immediate Actions &amp; 2027–2035 Deadlines</h2>
  <ol>
    <li>Inventory cryptography across TLS, SSH, IPsec, PKI, and code signing.</li>
    <li>Enable TLS 1.3 with RFC 10024 hybrid ML-KEM on public web, API, and VPN endpoints.</li>
    <li>Prepare Post-Quantum Certificate Authorities and RSA-3072+ / P-384 roots.</li>
    <li>Rotate certificates, SSH keys, JWT signers, and software signing keys.</li>
    <li>Upgrade OpenSSL (&gt;= 3.5), OpenSSH (&gt;= 10.0), Go (&gt;= 1.24), Nginx (&gt;= 1.27.3), Caddy (&gt;= 2.10), and Envoy (&gt;= 1.33).</li>
    <li>Triage legacy hardware with CNSA 1.0 stopgaps and continuous monitoring.</li>
  </ol>
  <p>Key dates: Dec 2, 2026 (NSA PP-26-4956), Jan 1, 2027 (CNSA 2.0 new US NSS acquisitions), Dec 31, 2030 (EO 14412 PQ key exchange), Dec 31, 2031 (full CNSA 2.0), and 2035 (NIST IR 8547 classical disallowance).</p>
  ${renderGlobalNavFooterHtml()}
</main>`,
    };
  }

  // 5b. PQC Size Limits & What Breaks Guide (/guides/pqc-size-limits-what-breaks)
  if (reqPath === '/guides/pqc-size-limits-what-breaks') {
    const canonical = `${CANONICAL_ORIGIN}/guides/pqc-size-limits-what-breaks`;
    const faqs: FaqItem[] = [
      {
        q: 'Why does DNSSEC fail when keys grow past 1,232 bytes?',
        a: 'DNS Flag Day 2020 standardized EDNS0 UDP payloads at 1,232 bytes to avoid IP fragmentation. Larger RSA-4096 or future ML-DSA DNSKEY answers exceed 1,232 bytes and require authoritative nameservers to support TCP/53 fallback.',
      },
      {
        q: 'Will turning on X25519MLKEM768 TLS 1.3 break any of my users?',
        a: 'Hybrid ML-KEM expands the TLS 1.3 ClientHello to ~1,580 bytes (2 TCP segments). A small fraction of older DPI firewalls drop multi-packet ClientHellos, so servers should always keep classical X25519/P-384 fallback groups enabled.',
      },
      {
        q: 'Why do ML-DSA JWTs overflow browser cookies and HTTP headers?',
        a: 'ML-DSA-44/65/87 signatures add 3.2–6.2 KB of base64url text to every JWT, pushing tokens past the 4,096-byte browser cookie limit and risking Nginx/ALB default 8 KB request header limits.',
      },
      {
        q: 'What breaks locally on TPMs, YubiKeys, OpenSSL, embedded TLS, DB columns, or 32-bit time_t?',
        a: 'OpenSSL < 3.5 rejects ML-DSA/ML-KEM configs; YubiKey firmware < 5.7 caps PIV RSA at 2048 bits; Mbed TLS buffers < 16 KB truncate larger chains; VARCHAR(512) columns clip PQC signatures; and 32-bit time_t / MySQL TIMESTAMP overflows on Jan 19, 2038.',
      },
    ];
    return {
      title: 'Will the Post-Quantum Fix Break Something? PQC Size Limits & Compatibility Guide — QuantaFeed',
      description:
        'Field guide to DNSSEC 1,232 B UDP MTU & TCP/53, DKIM split TXT reassembly, TLS IW10 first-burst & middlebox drops, ML-DSA JWT 4 KB cookie / 8 KB header limits, embedded buffers, DB columns, 32-bit time_t, and hardware caps.',
      canonical,
      jsonLd: {
        '@context': 'https://schema.org',
        '@graph': [
          buildBreadcrumbJsonLd([
            { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
            { name: 'PQC Size Limits & What Breaks', url: canonical },
          ]),
          {
            '@type': 'TechArticle',
            headline: 'Will the Post-Quantum Fix Break Something? PQC Size Limits & Compatibility Guide',
            datePublished: '2026-12-05',
            dateModified: '2026-12-05',
            author: { '@type': 'Organization', name: 'QuantaFeed' },
          },
          buildFaqJsonLd(faqs),
        ],
      },
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · PQC Upgrade Compatibility Guide</header>
  <h1>Will the Post-Quantum Fix Break Something?</h1>
  <p>Post-quantum and CNSA 1.0/2.0 upgrades dramatically enlarge keys, certificates, DNS answers, and signed tokens. QuantaFeed checks every hard limit before rollout — without failing CI gates on advisory limits.</p>
  <h2>Key Limits Checked Automatically</h2>
  <ul>
    <li><strong>DNSSEC 1,232 B UDP MTU &amp; TCP/53:</strong> Measures exact DNSKEY and signed SOA wire bytes and tests authoritative nameservers over TCP/53.</li>
    <li><strong>DKIM Split TXT Record Health:</strong> Confirms multi-chunk RFC 1035 &lt;=255 B TXT records reassemble into a valid SPKI key and gives a verify-after-rotating command.</li>
    <li><strong>TLS First-Burst (14,600 B IW10) &amp; ML-KEM Middleboxes:</strong> Measures wire cert-chain DER bytes and checks whether a ~1.58 KB hybrid ClientHello triggers middlebox drops.</li>
    <li><strong>ML-DSA JWT Headroom:</strong> Estimates ML-DSA-44/65/87 JWT bytes against 4,096 B browser cookie and 8,192 B HTTP header limits.</li>
    <li><strong>CLI Hardware &amp; Repo Checks:</strong> Non-blocking checks for OpenSSL 3.5+, TPM 2.0, YubiKey/PIV firmware, PKCS#11 HSMs, Mbed TLS / wolfSSL / Nginx buffers, undersized DB columns, and 32-bit time_t (Y2038).</li>
  </ul>
  ${renderFaqHtml(faqs)}
  ${renderGlobalNavFooterHtml()}
</main>`,
    };
  }

  // 5c. Zero-Trust Pre-Cutover Live Verifiers (/verify)
  if (reqPath === '/verify') {
    const canonical = `${CANONICAL_ORIGIN}/verify`;
    const faqs: FaqItem[] = [
      {
        q: 'Does QuantaFeed need a tracking script, production logs, or private keys to verify an upgrade?',
        a: 'No. QuantaFeed Pre-Cutover Verifiers are strictly Zero-Trust: they only probe public staging/production TLS handshakes, public DNS TXT selectors, and public JWKS endpoints. Private keys are blocked automatically.',
      },
      {
        q: 'What does the Staging vs. Prod TLS Cutover Verifier check?',
        a: 'It confirms your staging endpoint negotiates X25519MLKEM768 or MLKEM1024, verifies classical TLS 1.3 fallback (X25519/P-256/P-384) still works for older clients, checks for middlebox drops, and validates your certificate chain against the 14,600-byte IW10 burst budget.',
      },
      {
        q: 'How does the DKIM Pre-Cutover Verifier prevent email breakage?',
        a: 'You paste only your public key to generate <=255-byte split TXT records formatted for Cloudflare, Route 53, BIND, Google Cloud DNS, or Terraform, then verify live DNS chunk reassembly and exact SHA-256 key match BEFORE switching mail signing.',
      },
      {
        q: 'How does the JWKS Zero-Logout Rollover Verifier prevent signing out active users?',
        a: 'It checks your public /.well-known/jwks.json to confirm at least two active signing keys (both old kid and new kid) are published simultaneously with zero leaked private parameters before you flip token signers.',
      },
    ];
    return {
      title: 'Safe to Switch? Zero-Trust PQC Pre-Cutover Verifiers (TLS, DKIM & JWKS) — QuantaFeed',
      description:
        'Verify your post-quantum upgrade BEFORE cutting over production: Staging vs. Prod TLS ML-KEM + classical fallback check, DKIM 255-byte public-key splitter & live selector reassembly, and JWKS dual-key zero-logout check.',
      canonical,
      jsonLd: {
        '@context': 'https://schema.org',
        '@graph': [
          buildBreadcrumbJsonLd([
            { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
            { name: 'Pre-Cutover Verifiers', url: canonical },
          ]),
          {
            '@type': 'WebApplication',
            name: 'QuantaFeed Zero-Trust Pre-Cutover Verifiers',
            url: canonical,
            applicationCategory: 'SecurityApplication',
            operatingSystem: 'Any',
            offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
          },
          buildFaqJsonLd(faqs),
        ],
      },
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Zero-Trust Pre-Cutover Verifiers</header>
  <h1>Safe to Switch? Pre-Cutover Live Verifiers</h1>
  <p>Verify TLS, DKIM, and JWKS changes against public staging/DNS endpoints before flipping production — no visitor scripts, no log uploads, and no private keys ever touch our servers.</p>
  <ul>
    <li><strong>Staging vs. Prod TLS Cutover:</strong> Confirms ML-KEM negotiation, intact classical fallback for older clients, zero middlebox drops, and 14.6 KB IW10 cert chain fit.</li>
    <li><strong>DKIM 255-Byte Public-Key Splitter &amp; Live Selector Check:</strong> Formats public keys for Cloudflare, Route 53, BIND, Google Cloud DNS, and Terraform, then verifies live DNS reassembly + SHA-256 key match.</li>
    <li><strong>JWKS Zero-Logout Dual-Key Rollover:</strong> Confirms old and new signing kids overlap cleanly with zero leaked private fields.</li>
  </ul>
  ${renderFaqHtml(faqs)}
  ${renderGlobalNavFooterHtml()}
</main>`,
    };
  }

  // 5d. Client-Side Post-Quantum Network & Device Test (/network)
  if (reqPath === '/network') {
    const canonical = `${CANONICAL_ORIGIN}${NETWORK_TEST_SEO_SPEC.path}`;
    return {
      title: NETWORK_TEST_SEO_SPEC.title,
      description: NETWORK_TEST_SEO_SPEC.description,
      canonical,
      jsonLd: {
        '@context': 'https://schema.org',
        '@graph': [
          buildBreadcrumbJsonLd([
            { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
            { name: 'Test Your Network', url: canonical },
          ]),
          {
            '@type': 'WebApplication',
            name: 'QuantaFeed Post-Quantum Network & Device Speed Test',
            url: canonical,
            applicationCategory: 'SecurityApplication',
            operatingSystem: 'Any',
            offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
          },
          buildFaqJsonLd(NETWORK_TEST_SEO_SPEC.faqs),
        ],
      },
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Client-Side Post-Quantum Network Test</header>
  <h1>${escapeHtml(NETWORK_TEST_SEO_SPEC.h1)}</h1>
  <p>${escapeHtml(NETWORK_TEST_SEO_SPEC.description)}</p>
  <ul>
    <li><strong>PQ-only TLS vs Classical Control:</strong> Detects firewalls and middleboxes that drop or refuse ~1.5 KB X25519MLKEM768 ClientHello handshakes.</li>
    <li><strong>Large Cert Flight (~16 KB), HTTP/3 (QUIC) &amp; Large DNSSEC (&gt;1,232 B):</strong> Verifies transport headroom across real client networks.</li>
    <li><strong>Local Device Speed Benchmark:</strong> Times ML-KEM-768 and ML-DSA-65 locally against native WebCrypto X25519 / ECDH P-256 and ECDSA P-256.</li>
  </ul>
  ${renderFaqHtml(NETWORK_TEST_SEO_SPEC.faqs)}
  ${renderGlobalNavFooterHtml()}
</main>`,
    };
  }

  // 6. Leaderboard (/leaderboard OR legacy /?view=leaderboard)
  if (reqPath === '/leaderboard' || viewParam === 'leaderboard') {
    const canonical = `${CANONICAL_ORIGIN}/leaderboard`;
    const rowsHtml = (dataset?.entries ?? [])
      .slice(0, 25)
      .map(
        (e) =>
          `<li><a href="/report/${encodeURIComponent(e.domain)}" style="color:#E4E4EA;">${escapeHtml(e.domain)}</a> — Grade ${escapeHtml(e.grade)} (${e.score}/100) · ${escapeHtml(e.apexGroup)} · Subdomains exposed: ${e.subdomainsExposed}/${e.subdomainsChecked}</li>`,
      )
      .join('');

    return {
      title: 'Top Sites Post-Quantum & CDN Illusion Benchmarks — QuantaFeed',
      description:
        'Benchmark how 50+ major global sites (Google, Cloudflare, OpenAI, Anthropic, Stripe, GitHub, Microsoft, Okta, CISA, NIST) score 0–100 on RFC 10024 TLS 1.3 ML-KEM.',
      canonical,
      jsonLd: {
        '@context': 'https://schema.org',
        '@graph': [
          buildBreadcrumbJsonLd([
            { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
            { name: 'Leaderboard', url: canonical },
          ]),
        ],
      },
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Top Sites Benchmarks</header>
  <h1>Top Sites Post-Quantum &amp; CDN Illusion Benchmarks</h1>
  <p>Compare how major global websites score on QuantaFeed's transparent 0–100 Quantum Safety Score across front-door TLS 1.3 ML-KEM, operational subdomains, transport hardening, and email/DNSSEC.</p>
  <ul>${
    rowsHtml ||
    `<li><a href="/report/google.com" style="color:#E4E4EA;">google.com</a> — Grade A+ · MLKEM1024</li>
     <li><a href="/report/cloudflare.com" style="color:#E4E4EA;">cloudflare.com</a> — Grade A+ · X25519MLKEM768</li>
     <li><a href="/report/stripe.com" style="color:#E4E4EA;">stripe.com</a> — Classical X25519</li>
     <li><a href="/report/github.com" style="color:#E4E4EA;">github.com</a> — Classical X25519</li>`
  }</ul>
  ${renderGlobalNavFooterHtml()}
</main>`,
    };
  }

  // 7. Clean Domain Scorecard Report (/report/:domain OR legacy /?domain=...)
  const reportMatch = reqPath.startsWith('/report/') ? reqPath.slice('/report/'.length) : undefined;
  const domain = sanitizeHostParam(reportMatch ?? domainQuery ?? undefined);
  if (domain) {
    const safe = escapeHtml(domain);
    const enc = encodeURIComponent(domain);
    const curated = dataset?.entries.find((e) => e.domain === domain);
    const canonical = `${CANONICAL_ORIGIN}/report/${enc}`;
    const ogImage = `${CANONICAL_ORIGIN}/og/${enc}.svg`;

    const curatedSummaryHtml = curated
      ? `<p><strong>Cached Dec 2026 Benchmark:</strong> Grade <strong>${escapeHtml(curated.grade)} (${curated.score}/100)</strong> · Apex Key Exchange: <code>${escapeHtml(curated.apexGroup)}</code> · Operational subdomains exposed: <strong>${curated.subdomainsExposed}/${curated.subdomainsChecked}</strong>${curated.hasCdnIllusion ? ' (<strong>CDN Illusion detected</strong>)' : ''}.</p>
  ${
    curated.subdomains.length > 0
      ? `<h2>Measured Operational Subdomains</h2><ul>${curated.subdomains
          .map(
            (s) =>
              `<li><code>${escapeHtml(s.host)}</code> — ${escapeHtml(s.group ?? s.verdict)} (${escapeHtml(s.verdict)})</li>`,
          )
          .join('')}</ul>`
      : ''
  }
  <h2>Reproduce Locally</h2>
  <pre style="background:#0E0E10;padding:12px 16px;border-radius:8px;overflow:auto;"><code>${escapeHtml(curated.opensslCmd)}</code></pre>`
      : '';

    return {
      title: `${domain} Quantum Safety Report & Fix Playbook — QuantaFeed`,
      description: curated
        ? `${domain} scored ${curated.score}/100 (Grade ${curated.grade}) on QuantaFeed’s RFC 10024 TLS 1.3 ML-KEM & NSA PP-26-4956 audit. Apex: ${curated.apexGroup}; ${curated.subdomainsExposed}/${curated.subdomainsChecked} operational subdomains exposed.`
        : `Live Post-Quantum Cryptography (RFC 10024 TLS 1.3 ML-KEM) & NSA PP-26-4956 audit for ${domain}: apex, hidden subdomains, email, SaaS vendors, 0–100 score, and zero-downtime fixes.`,
      canonical,
      ogImage,
      // Only curated Top-50 benchmarked reports are indexed to protect crawl budget from thin pages.
      noindex: !curated,
      jsonLd: {
        '@context': 'https://schema.org',
        '@graph': [
          buildBreadcrumbJsonLd([
            { name: 'QuantaFeed', url: `${CANONICAL_ORIGIN}/` },
            { name: 'Leaderboard', url: `${CANONICAL_ORIGIN}/leaderboard` },
            { name: domain, url: canonical },
          ]),
        ],
      },
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Live Post-Quantum Audit</header>
  <h1>${safe} — Quantum Safety Report &amp; Post-Quantum Fix Playbook</h1>
  <p>Auditing ${safe} for live RFC 10024 TLS 1.3 ML-KEM key exchange (X25519MLKEM768, SecP384r1MLKEM1024, MLKEM1024), hidden Certificate Transparency subdomains, DNSSEC, MTA-STS, DKIM, OIDC/JWKS login keys, and third-party SaaS endpoints against NSA Advisory PP-26-4956.</p>
  ${curatedSummaryHtml}
  <p>Machine-readable JSON report: <a href="/api/scan/domain?domain=${enc}&amp;format=json" style="color:#E4E4EA;">/api/scan/domain?domain=${safe}&amp;format=json</a> · Live SVG Badge: <a href="/badge/${enc}.svg" style="color:#E4E4EA;">/badge/${safe}.svg</a> · CLI: <code>npx quantafeed-pqc-scan domain ${safe}</code></p>
  ${renderGlobalNavFooterHtml()}
</main>`,
    };
  }

  // 8. Domain-vs-Domain Comparison (/compare/a-vs-b OR legacy /?compare=a,b)
  const compareSlug = reqPath.startsWith('/compare/') ? reqPath.slice('/compare/'.length) : undefined;
  const comparePair =
    compareSlug && compareSlug.includes('-vs-')
      ? compareSlug.split('-vs-')
      : compareRaw
        ? compareRaw.split(',')
        : null;
  if (comparePair && comparePair.length >= 2) {
    const a = sanitizeHostParam(comparePair[0]) ?? 'google.com';
    const b = sanitizeHostParam(comparePair[1]) ?? 'stripe.com';
    const safeA = escapeHtml(a);
    const safeB = escapeHtml(b);
    const canonical = `${CANONICAL_ORIGIN}/compare/${encodeURIComponent(a)}-vs-${encodeURIComponent(b)}`;
    return {
      title: `Compare ${a} vs ${b} Quantum Safety — QuantaFeed`,
      description: `Side-by-side Post-Quantum Cryptography (TLS 1.3 ML-KEM) & NSA PP-26-4956 comparison between ${a} and ${b}.`,
      canonical,
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Compare</header>
  <h1>Compare ${safeA} vs ${safeB} — Post-Quantum Cryptography Readiness</h1>
  <p>Side-by-side RFC 10024 TLS 1.3 ML-KEM, hidden subdomain, DNSSEC, MTA-STS, and 0–100 Quantum Safety Score comparison between ${safeA} and ${safeB}.</p>
  <p><a href="/report/${encodeURIComponent(a)}" style="color:#E4E4EA;">Full report for ${safeA}</a> · <a href="/report/${encodeURIComponent(b)}" style="color:#E4E4EA;">Full report for ${safeB}</a></p>
  ${renderGlobalNavFooterHtml()}
</main>`,
    };
  }

  // 9. Homepage (/) — rich crawlable hub linking all micro-tools, fix rules, and live research
  const toolListHtml = TOOL_PAGES.map(
    (t) =>
      `<li><a href="${t.path}" style="color:#E4E4EA;"><strong>${escapeHtml(t.name)}</strong></a> — ${escapeHtml(t.lead)}</li>`,
  ).join('');
  const fixListHtml = FIX_PAGES.slice(0, 8)
    .map((f) => `<li><a href="${f.path}" style="color:#E4E4EA;">${escapeHtml(f.h1)}</a> (${escapeHtml(f.stack)})</li>`)
    .join('');

  return {
    title: 'QuantaFeed — Free SSL/TLS, Post-Quantum (PQC), SSH, JWKS & CBOM Security Scanner',
    description:
      'Free open-source SSL/TLS 1.3, Post-Quantum (X25519MLKEM768), CT subdomain, SSH, OIDC/JWKS, DNSSEC, MTA-STS, DKIM, and CycloneDX 1.6 CBOM scanner with copy-paste fixes and CLI.',
    canonical: `${CANONICAL_ORIGIN}/`,
    bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:40px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><strong>QuantaFeed</strong> · Free SSL/TLS, Post-Quantum Cryptography &amp; NSA PP-26-4956 Exposure Checker</header>
  <h1>Your homepage looks quantum-safe. Your company isn&#39;t.</h1>
  <p>Check any website in 30 seconds to see whether its front door, hidden subdomains (api, auth, vpn, mail), email (DNSSEC, MTA-STS, DKIM), login token signers (OIDC/JWKS), third-party SaaS apps, GitHub keys, and local codebases use quantum-safe TLS 1.3 ML-KEM encryption — with a transparent 0–100 Quantum Safety Score (A+ to F), copy-paste fixes for Cloudflare, Nginx, AWS ALB, Caddy, Envoy, HAProxy, and Go, and 1-click CycloneDX 1.6 CBOM export.</p>
  <h2>Free Unbundled Security &amp; Post-Quantum Tools</h2>
  <ul>${toolListHtml}</ul>
  <h2>How Top Websites Score Right Now (<a href="/reports/state-of-the-cdn-illusion-2026" style="color:#E4E4EA;">Dec 2026 Live Study</a>)</h2>
  <ul>
    <li><a href="/report/google.com" style="color:#E4E4EA;">Google (google.com)</a> — Grade A+ · Pure CNSA 2.0 MLKEM1024</li>
    <li><a href="/report/cloudflare.com" style="color:#E4E4EA;">Cloudflare (cloudflare.com)</a> — Grade A+ · X25519MLKEM768</li>
    <li><a href="/report/microsoft.com" style="color:#E4E4EA;">Microsoft (microsoft.com)</a> — CDN Illusion · X25519MLKEM768 homepage, exposed operational subdomains</li>
    <li><a href="/report/okta.com" style="color:#E4E4EA;">Okta (okta.com)</a> — CDN Illusion · X25519MLKEM768 homepage, exposed operational subdomains</li>
    <li><a href="/report/stripe.com" style="color:#E4E4EA;">Stripe (stripe.com)</a> — Classical X25519 across apex &amp; operational endpoints</li>
    <li><a href="/report/github.com" style="color:#E4E4EA;">GitHub (github.com)</a> — Classical X25519 apex</li>
  </ul>
  <h2>Copy-Paste Server &amp; Crypto Fix Guides</h2>
  <ul>${fixListHtml}</ul>
  ${renderGlobalNavFooterHtml()}
</main>`,
  };
}

function injectSeoHtml(rawHtml: string, seo: RouteSeoSpec): string {
  const safeTitle = escapeHtml(seo.title);
  const safeDesc = escapeHtml(seo.description);
  const safeCanonical = escapeHtml(seo.canonical);

  let html = rawHtml;
  html = html.replace(/<title>[\s\S]*?<\/title>/i, `<title>${safeTitle}</title>`);
  html = html.replace(
    /<meta\s+name="description"\s+content="[^"]*"\s*\/>/i,
    `<meta name="description" content="${safeDesc}" />`,
  );
  html = html.replace(
    /<link\s+rel="canonical"\s+href="[^"]*"\s*\/>/i,
    `<link rel="canonical" href="${safeCanonical}" />`,
  );
  html = html.replace(
    /<meta\s+property="og:url"\s+content="[^"]*"\s*\/>/i,
    `<meta property="og:url" content="${safeCanonical}" />`,
  );
  html = html.replace(
    /<meta\s+property="og:title"\s+content="[^"]*"\s*\/>/i,
    `<meta property="og:title" content="${safeTitle}" />`,
  );
  html = html.replace(
    /<meta\s+property="og:description"\s+content="[^"]*"\s*\/>/i,
    `<meta property="og:description" content="${safeDesc}" />`,
  );
  html = html.replace(
    /<meta\s+name="twitter:title"\s+content="[^"]*"\s*\/>/i,
    `<meta name="twitter:title" content="${safeTitle}" />`,
  );
  html = html.replace(
    /<meta\s+name="twitter:description"\s+content="[^"]*"\s*\/>/i,
    `<meta name="twitter:description" content="${safeDesc}" />`,
  );

  if (seo.ogImage) {
    const safeOg = escapeHtml(seo.ogImage);
    html = html.replace(
      /<meta\s+property="og:image"\s+content="[^"]*"\s*\/>/i,
      `<meta property="og:image" content="${safeOg}" />`,
    );
    html = html.replace(
      /<meta\s+name="twitter:image"\s+content="[^"]*"\s*\/>/i,
      `<meta name="twitter:image" content="${safeOg}" />`,
    );
  }

  if (seo.noindex) {
    html = html.replace(
      /<meta\s+name="robots"\s+content="[^"]*"\s*\/>/i,
      `<meta name="robots" content="noindex, follow" />`,
    );
  }

  if (seo.jsonLd) {
    const scriptTag = `<script type="application/ld+json">${safeJsonLd(seo.jsonLd)}</script>`;
    html = html.replace('</head>', `  ${scriptTag}\n  </head>`);
  }

  html = html.replace('<div id="root"></div>', `<div id="root">${seo.bodyHtml}</div>`);
  return html;
}

/**
 * Safely serves a file from `rootDir` or falls back to `index.html` for SPA routes.
 * Never handles `/api/*`, `/badge/*`, or `/og/*` paths.
 */
export function serveStaticOrSpa(c: Context, rootDir: string): Response | null {
  const method = c.req.method.toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    return null;
  }

  const reqPath = c.req.path;
  if (
    reqPath === '/api' ||
    reqPath.startsWith('/api/') ||
    reqPath.startsWith('/badge/') ||
    reqPath.startsWith('/og/')
  ) {
    return null;
  }

  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(reqPath);
  } catch {
    return c.json({ error: 'Malformed URL path' }, 400);
  }

  const hostHeader = c.req.header('host');
  const isDuplicateHost = isDuplicateOriginHost(hostHeader);

  // Prevent search engines from indexing the raw Render origin subdomain (`*.onrender.com`)
  // as duplicate content alongside `https://www.quantafeed.com`.
  if (isDuplicateHost && decodedPath === '/robots.txt') {
    const body = method === 'HEAD' ? null : 'User-agent: *\nDisallow: /\n';
    const headers = new Headers();
    headers.set('Content-Type', 'text/plain; charset=utf-8');
    headers.set('Cache-Control', 'no-cache');
    headers.set('X-Robots-Tag', 'noindex, nofollow');
    return new Response(body, { status: 200, headers });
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
      if (isDuplicateHost) headers.set('X-Robots-Tag', 'noindex, nofollow');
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

  const mimeType = getMimeType(fileToServe);
  let seoSpec: RouteSeoSpec | null = null;
  let content: Buffer | string | null = null;
  if (mimeType.startsWith('text/html') && path.basename(fileToServe) === 'index.html') {
    seoSpec = buildRouteSeo(c, normalizedRoot);
    if (method !== 'HEAD') {
      content = injectSeoHtml(fs.readFileSync(fileToServe, 'utf8'), seoSpec);
    }
  } else if (method !== 'HEAD') {
    content = fs.readFileSync(fileToServe);
  }

  const headers = new Headers();
  headers.set('Content-Type', mimeType);
  headers.set(
    'Cache-Control',
    isHashedAsset ? 'public, max-age=31536000, immutable' : 'no-cache',
  );
  headers.set('Access-Control-Allow-Origin', '*');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');

  if (isDuplicateHost) {
    headers.set('X-Robots-Tag', 'noindex, nofollow');
  } else if (seoSpec?.noindex) {
    headers.set('X-Robots-Tag', 'noindex, follow');
  }

  if (mimeType.startsWith('text/html')) {
    headers.set('Vary', 'Accept');
    headers.set(
      'Link',
      '</llms.txt>; rel="describedby"; type="text/plain", </openapi.json>; rel="service-desc"; type="application/openapi+json", </sitemap.xml>; rel="sitemap"; type="application/xml"',
    );
  }

  return new Response(content, { status: 200, headers });
}
