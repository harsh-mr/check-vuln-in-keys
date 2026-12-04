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

const CANONICAL_ORIGIN = 'https://www.quantafeed.com';

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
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
  bodyHtml: string;
}

function buildRouteSeo(c: Context): RouteSeoSpec {
  const viewParam = c.req.query('view')?.trim().toLowerCase();
  const domain = sanitizeHostParam(c.req.query('domain'));
  const compareRaw = c.req.query('compare')?.trim();

  if (viewParam === 'guide') {
    return {
      title: 'Why Post-Quantum Encryption Matters — NSA PP-26-4956 Guide — QuantaFeed',
      description:
        'Plain-English and technical breakdown of NSA Advisory PP-26-4956 (Dec 2, 2026): flagged 256-bit ECC algorithms, six immediate upgrade actions, and 2027–2035 CNSA 2.0 deadlines.',
      canonical: `${CANONICAL_ORIGIN}/?view=guide`,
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
  <p><a href="/" style="color:#E4E4EA;">Scan a website now</a> · <a href="/?view=leaderboard" style="color:#E4E4EA;">Top sites benchmark</a> · <a href="/llms.txt" style="color:#E4E4EA;">AI Agent docs</a></p>
</main>`,
    };
  }

  if (viewParam === 'leaderboard') {
    return {
      title: 'Top Sites Post-Quantum & CDN Illusion Benchmarks — QuantaFeed',
      description:
        'Benchmark how major global sites (Google, Cloudflare, RBI, Stripe, GitHub) score 0–100 on RFC 10024 TLS 1.3 ML-KEM across their homepage, subdomains, and email.',
      canonical: `${CANONICAL_ORIGIN}/?view=leaderboard`,
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Top Sites Benchmarks</header>
  <h1>Top Sites Post-Quantum &amp; CDN Illusion Benchmarks</h1>
  <p>Compare how major global websites score on QuantaFeed's transparent 0–100 Quantum Safety Score across front-door TLS 1.3 ML-KEM, subdomains, transport hardening, and email/DNSSEC.</p>
  <ul>
    <li><a href="/?domain=google.com" style="color:#E4E4EA;">google.com</a> — Grade A+ (92/100) · MLKEM1024 (Pure CNSA 2.0 across web &amp; APIs)</li>
    <li><a href="/?domain=cloudflare.com" style="color:#E4E4EA;">cloudflare.com</a> — Grade A (89/100) · X25519MLKEM768 + DNSSEC</li>
    <li><a href="/?domain=rbi.org.in" style="color:#E4E4EA;">rbi.org.in</a> — Grade A (86/100) · Hybrid PQC edge &amp; services</li>
    <li><a href="/?domain=stripe.com" style="color:#E4E4EA;">stripe.com</a> — Grade D (38/100) · Classical X25519 apex &amp; API</li>
    <li><a href="/?domain=github.com" style="color:#E4E4EA;">github.com</a> — Grade F (31/100) · Classical 256-bit ECC</li>
  </ul>
  <p><a href="/" style="color:#E4E4EA;">Check your own website</a> · <a href="/?view=guide" style="color:#E4E4EA;">NSA PP-26-4956 Guide</a></p>
</main>`,
    };
  }

  if (domain) {
    const safe = escapeHtml(domain);
    const enc = encodeURIComponent(domain);
    return {
      title: `${domain} Quantum Safety Report & Fix Playbook — QuantaFeed`,
      description: `Live Post-Quantum Cryptography (RFC 10024 TLS 1.3 ML-KEM) & NSA PP-26-4956 audit for ${domain}: apex, hidden subdomains, email, SaaS vendors, 0–100 score, and zero-downtime fixes.`,
      canonical: `${CANONICAL_ORIGIN}/?domain=${enc}`,
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Live Post-Quantum Audit</header>
  <h1>${safe} — Quantum Safety Report &amp; Post-Quantum Fix Playbook</h1>
  <p>Auditing ${safe} for live RFC 10024 TLS 1.3 ML-KEM key exchange (X25519MLKEM768, SecP384r1MLKEM1024, MLKEM1024), hidden Certificate Transparency subdomains, DNSSEC, MTA-STS, DKIM, and third-party SaaS endpoints against NSA Advisory PP-26-4956.</p>
  <p>Machine-readable JSON report: <a href="/api/scan/domain?domain=${enc}&amp;format=json" style="color:#E4E4EA;">/api/scan/domain?domain=${safe}&amp;format=json</a> · CLI: <code>npx quantafeed-pqc-scan domain ${safe}</code></p>
  <p><a href="/" style="color:#E4E4EA;">Scan another domain</a> · <a href="/?view=guide" style="color:#E4E4EA;">Why post-quantum encryption matters</a></p>
</main>`,
    };
  }

  if (compareRaw) {
    const [rawA, rawB] = compareRaw.split(',');
    const a = sanitizeHostParam(rawA) ?? 'google.com';
    const b = sanitizeHostParam(rawB) ?? 'stripe.com';
    const safeA = escapeHtml(a);
    const safeB = escapeHtml(b);
    const encCmp = encodeURIComponent(`${a},${b}`);
    return {
      title: `Compare ${a} vs ${b} Quantum Safety — QuantaFeed`,
      description: `Side-by-side Post-Quantum Cryptography (TLS 1.3 ML-KEM) & NSA PP-26-4956 comparison between ${a} and ${b}.`,
      canonical: `${CANONICAL_ORIGIN}/?compare=${encCmp}`,
      bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:32px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><a href="/" style="color:#E4E4EA;text-decoration:none;font-weight:700;">QuantaFeed</a> · Compare</header>
  <h1>Compare ${safeA} vs ${safeB} — Post-Quantum Cryptography Readiness</h1>
  <p>Side-by-side RFC 10024 TLS 1.3 ML-KEM, hidden subdomain, DNSSEC, MTA-STS, and 0–100 Quantum Safety Score comparison between ${safeA} and ${safeB}.</p>
  <p><a href="/?domain=${encodeURIComponent(a)}" style="color:#E4E4EA;">Full report for ${safeA}</a> · <a href="/?domain=${encodeURIComponent(b)}" style="color:#E4E4EA;">Full report for ${safeB}</a></p>
</main>`,
    };
  }

  return {
    title: 'QuantaFeed — Quantum Safety Score, NSA PP-26-4956 & Post-Quantum Fix Playbook',
    description:
      'Free Post-Quantum Cryptography (PQC) & NSA PP-26-4956 scanner with a 0–100 Quantum Safety Score, top-site benchmarks, copy-paste server fixes, and 1-click AI coding agent remediation prompts.',
    canonical: `${CANONICAL_ORIGIN}/`,
    bodyHtml: `<main style="max-width:960px;margin:0 auto;padding:40px 20px;background:#141416;color:#F4F4F6;font-family:'Hanken Grotesk',system-ui,sans-serif;line-height:1.6;">
  <header style="margin-bottom:24px;"><strong>QuantaFeed</strong> · Post-Quantum Cryptography &amp; NSA PP-26-4956 Exposure Checker</header>
  <h1>Your homepage looks quantum-safe. Your company isn&#39;t.</h1>
  <p>Check any website in 30 seconds to see whether its front door, hidden subdomains (api, auth, vpn, mail), email (DNSSEC, MTA-STS, DKIM), third-party SaaS apps, GitHub keys, and local codebases use quantum-safe TLS 1.3 ML-KEM encryption — with a transparent 0–100 Quantum Safety Score, copy-paste fixes for Cloudflare, Nginx, AWS ALB, Caddy, Envoy, HAProxy, and Go, and 1-click AI coding agent remediation prompts.</p>
  <h2>How Top Websites Score Right Now</h2>
  <ul>
    <li><a href="/?domain=google.com" style="color:#E4E4EA;">Google (google.com)</a> — A+ (92/100) · MLKEM1024</li>
    <li><a href="/?domain=cloudflare.com" style="color:#E4E4EA;">Cloudflare (cloudflare.com)</a> — A (89/100) · X25519MLKEM768</li>
    <li><a href="/?domain=rbi.org.in" style="color:#E4E4EA;">RBI India (rbi.org.in)</a> — A (86/100) · Hybrid PQC</li>
    <li><a href="/?domain=stripe.com" style="color:#E4E4EA;">Stripe (stripe.com)</a> — D (38/100) · Classical X25519</li>
    <li><a href="/?domain=github.com" style="color:#E4E4EA;">GitHub (github.com)</a> — F (31/100) · Classical 256-bit ECC</li>
  </ul>
  <nav aria-label="QuantaFeed sections" style="margin-top:20px;">
    <a href="/?view=guide" style="color:#E4E4EA;">NSA PP-26-4956 Guide</a> ·
    <a href="/?view=leaderboard" style="color:#E4E4EA;">Leaderboard</a> ·
    <a href="/?compare=google.com,stripe.com" style="color:#E4E4EA;">Compare Google vs Stripe</a> ·
    <a href="/llms.txt" style="color:#E4E4EA;">AI Agents (llms.txt)</a> ·
    <a href="/openapi.json" style="color:#E4E4EA;">OpenAPI 3.1</a>
  </nav>
</main>`,
  };
}

function injectSeoHtml(rawHtml: string, c: Context): string {
  const seo = buildRouteSeo(c);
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
  html = html.replace('<div id="root"></div>', `<div id="root">${seo.bodyHtml}</div>`);
  return html;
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
  let content: Buffer | string | null = null;
  if (method !== 'HEAD') {
    if (mimeType.startsWith('text/html') && path.basename(fileToServe) === 'index.html') {
      content = injectSeoHtml(fs.readFileSync(fileToServe, 'utf8'), c);
    } else {
      content = fs.readFileSync(fileToServe);
    }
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
