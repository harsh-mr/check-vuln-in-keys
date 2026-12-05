/**
 * Zero-Trust Pre-Cutover Live Verifiers (TLS Staging vs. Prod, DKIM Selector, JWKS Dual-Key).
 *
 * Strictly non-invasive: probes ONLY public endpoints (SSRF-guarded) and public DNS/JWKS.
 * Never requests private keys, visitor telemetry, or production access logs.
 */

import crypto from 'node:crypto';
import type {
  CutoverCheckItem,
  CutoverStatus,
  DkimCutoverVerifyResult,
  JwksRolloverKeySummary,
  JwksRolloverVerifyResult,
  TlsCutoverVerifyResult,
  TlsEndpointResult,
} from '../types.js';
import {
  auditIdentityTokens,
  classifyJwks,
  safeRemoteHttpsUrl,
  type IdentityFetcher,
} from '../discovery/identity-tokens.js';
import {
  parseDkimRecord,
  resolveTxtRecordsWithChunks,
} from '../discovery/dns-email.js';
import {
  sanitizeDkimDomain,
  sanitizeDkimSelector,
} from '../discovery/dkim-migrator.js';
import { evaluateQuicAntiAmplification } from '../export/proof-diff.js';
import { pinnedHttpsGet } from '../probes/pinned-https.js';
import { normalizeDomainInput } from '../probes/ssrf-guard.js';
import { probeTlsEndpoint } from '../probes/tls-wire.js';

function statusIcon(s: CutoverCheckItem['status']): string {
  return s === 'pass' ? '✅' : s === 'warn' ? '⚠️' : '❌';
}

function overallStatusFromChecks(checks: CutoverCheckItem[]): CutoverStatus {
  if (checks.some((c) => c.status === 'fail')) return 'blocked';
  if (checks.some((c) => c.status === 'warn')) return 'warning';
  return 'safe_to_switch';
}

// ---------------------------------------------------------------------------
// 1. Staging vs. Prod TLS Pre-Cutover Verifier
// ---------------------------------------------------------------------------

export interface VerifyTlsCutoverOptions {
  port?: number;
  timeoutMs?: number;
  skipSsrfCheck?: boolean;
  /** Optional probe override for deterministic unit testing. */
  probeFn?: (host: string) => Promise<TlsEndpointResult>;
}

/**
 * Verifies a staging (or canary) HTTPS endpoint is safe to cut over to production:
 *   1. Confirms ML-KEM hybrid/CNSA 2.0 is negotiated (`X25519MLKEM768` / `MLKEM1024`).
 *   2. Confirms classical TLS 1.3 fallback (`X25519` / `P-256` / `P-384`) STILL works so older browsers don't break.
 *   3. Confirms zero middlebox drop on the large ML-KEM ClientHello.
 *   4. Checks certificate-chain wire size vs the 14,600 B IW10 first-burst budget (+ Y2038 expiry).
 *   5. Optionally compares directly against your current production endpoint for a PR proof diff.
 */
export async function verifyTlsCutover(
  rawStagingHost: string,
  rawProdHost?: string,
  options: VerifyTlsCutoverOptions = {},
): Promise<TlsCutoverVerifyResult> {
  const stagingHost = options.skipSsrfCheck
    ? rawStagingHost.trim().replace(/^https?:\/\//i, '').split('/')[0]!.toLowerCase()
    : normalizeDomainInput(rawStagingHost);

  const prodHost =
    rawProdHost && rawProdHost.trim().length > 0
      ? options.skipSsrfCheck
        ? rawProdHost.trim().replace(/^https?:\/\//i, '').split('/')[0]!.toLowerCase()
        : normalizeDomainInput(rawProdHost)
      : undefined;

  const probe =
    options.probeFn ??
    ((h: string) =>
      probeTlsEndpoint(h, {
        port: options.port ?? 443,
        role: 'subdomain',
        timeoutMs: options.timeoutMs ?? 4500,
        skipSsrfCheck: options.skipSsrfCheck,
      }));

  const [staging, prod] = await Promise.all([
    probe(stagingHost),
    prodHost ? probe(prodHost) : Promise.resolve(undefined),
  ]);

  return evaluateTlsCutover(staging, prod);
}

/**
 * Pure evaluator turning probed staging (+ optional prod) `TlsEndpointResult` into a
 * structured cutover report & PR Markdown receipt.
 */
export function evaluateTlsCutover(
  staging: TlsEndpointResult,
  prod?: TlsEndpointResult,
): TlsCutoverVerifyResult {
  const verifiedAt = new Date().toISOString();
  const checks: CutoverCheckItem[] = [];

  const wire = staging.wire;
  const negotiatedGroup = wire?.negotiatedGroup;
  const mlkemActive =
    Boolean(negotiatedGroup?.pqc) &&
    (staging.verdict === 'RFC_10024_HYBRID' || staging.verdict === 'CNSA_2_READY');
  const mlkemGroup = negotiatedGroup?.name;

  const classicalGroups = wire?.supportedClassicalGroups ?? [];
  const classicalFallbackOk = classicalGroups.length > 0;
  const classicalFallbackGroup = classicalGroups[0]?.name;

  const middleboxClean = Boolean(wire) && !wire?.middleboxDropDetected;
  const budget = staging.cert?.sizeBudget;
  const fitsIw10WithMlkem = budget?.fitsIw10WithMlkem;

  // Check 1: Reachability & ML-KEM negotiation
  if (staging.error || !wire) {
    checks.push({
      id: 'staging-reachable',
      label: 'Staging TLS handshake & ML-KEM',
      status: 'fail',
      detail: staging.error ?? `Could not complete TLS handshake with ${staging.host}.`,
    });
  } else if (mlkemActive) {
    checks.push({
      id: 'mlkem-active',
      label: 'Post-quantum ML-KEM active',
      status: 'pass',
      detail: `Negotiated ${mlkemGroup} (${negotiatedGroup?.hex ?? 'RFC 10024'}) over ${wire.negotiatedVersion} (${wire.negotiatedCipher ?? 'AEAD'}).`,
    });
  } else {
    checks.push({
      id: 'mlkem-active',
      label: 'Post-quantum ML-KEM active',
      status: 'fail',
      detail: `Staging negotiated classical ${mlkemGroup ?? wire.negotiatedVersion} instead of X25519MLKEM768 / MLKEM1024.`,
    });
  }

  // Check 2: Classical fallback (critical so older Safari/iOS/Java/Go clients don't break!)
  if (wire) {
    if (classicalFallbackOk) {
      checks.push({
        id: 'classical-fallback',
        label: 'Classical fallback intact (legacy clients safe)',
        status: 'pass',
        detail: `Classical-only TLS 1.3 client connected cleanly using ${classicalGroups.map((g) => g.name).join(', ')}.`,
      });
    } else if (wire.tls12Supported) {
      checks.push({
        id: 'classical-fallback',
        label: 'Classical fallback intact (legacy clients safe)',
        status: 'warn',
        detail:
          'Classical TLS 1.3 fallback did not negotiate (only TLS 1.2 responded) — keep X25519/secp384r1 enabled alongside ML-KEM in TLS 1.3.',
      });
    } else {
      checks.push({
        id: 'classical-fallback',
        label: 'Classical fallback intact (legacy clients safe)',
        status: 'fail',
        detail:
          'Classical-only client handshake failed! Cutting over will break browsers and API clients that do not support ML-KEM yet.',
      });
    }
  }

  // Check 3: Middlebox drop & HRR check
  if (wire) {
    if (wire.middleboxDropDetected) {
      checks.push({
        id: 'middlebox-check',
        label: 'Large ML-KEM ClientHello / middlebox check',
        status: 'fail',
        detail: `Middlebox drop detected: ${wire.clientHelloBytes ?? 1580} B hybrid ClientHello timed out/reset while classical succeeded.`,
      });
    } else if (wire.hrrTriggered) {
      checks.push({
        id: 'middlebox-check',
        label: 'Large ML-KEM ClientHello / middlebox check',
        status: 'warn',
        detail: `Accepted (${wire.clientHelloBytes ?? 1580} B ClientHello), but server triggered HelloRetryRequest (+1 RTT latency on every handshake).`,
      });
    } else {
      checks.push({
        id: 'middlebox-check',
        label: 'Large ML-KEM ClientHello / middlebox check',
        status: 'pass',
        detail: `Clean 1-RTT handshake (${wire.clientHelloBytes ?? 1580} B hybrid ClientHello accepted with no middlebox drop or HRR).`,
      });
    }
  }

  // Check 4: Certificate chain vs 14,600 B IW10 budget + Y2038
  if (budget) {
    if ((budget.y2038CertCount ?? 0) > 0) {
      checks.push({
        id: 'y2038-certs',
        label: 'Year-2038 certificate validity check',
        status: 'warn',
        detail: `${budget.y2038CertCount} certificate(s) expire after 2038-01-19 (verify legacy 32-bit time_t embedded clients if applicable).`,
      });
    }
    checks.push({
      id: 'iw10-budget',
      label: 'Certificate chain vs 14.6 KB IW10 burst budget',
      status: budget.fitsIw10WithMlkem ? 'pass' : 'warn',
      detail: budget.fitsIw10WithMlkem
        ? `${budget.chainWireBytes.toLocaleString('en-US')} B wire chain (${budget.wireCertCount} cert${budget.wireCertCount === 1 ? '' : 's'}) → ~${budget.withMlkemFirstFlightBytes.toLocaleString('en-US')} / ${budget.iw10BudgetBytes.toLocaleString('en-US')} B first flight with ML-KEM.`
        : `${budget.chainWireBytes.toLocaleString('en-US')} B wire chain pushes first flight to ~${budget.withMlkemFirstFlightBytes.toLocaleString('en-US')} B (> 14,600 B IW10) — adds an extra network round-trip.`,
    });

    const quicCheck = evaluateQuicAntiAmplification(budget.withMlkemFirstFlightBytes);
    checks.push({
      id: 'quic-anti-amp-budget',
      label: 'HTTP/3 QUIC 3× anti-amplification limit (RFC 9000 §8.1)',
      status: quicCheck.fits ? 'pass' : 'warn',
      detail: quicCheck.detail,
    });
  }

  // Optional Check 5: Staging vs Prod comparison
  let certChainByteDelta: number | undefined;
  if (prod) {
    if (prod.cert?.sizeBudget && budget) {
      certChainByteDelta = budget.chainWireBytes - prod.cert.sizeBudget.chainWireBytes;
    }
    const prodGroup = prod.wire?.negotiatedGroup?.name ?? prod.wire?.negotiatedVersion ?? 'unknown';
    const stgGroup = mlkemGroup ?? wire?.negotiatedVersion ?? 'unknown';
    const upgraded = !prod.wire?.negotiatedGroup?.pqc && mlkemActive;
    checks.push({
      id: 'staging-vs-prod',
      label: `Diff vs production (${prod.host})`,
      status: prod.error ? 'warn' : upgraded ? 'pass' : mlkemActive ? 'pass' : 'warn',
      detail: prod.error
        ? `Production host ${prod.host} could not be probed (${prod.error}).`
        : `Prod: ${prodGroup} (${prod.verdict}) → Staging: ${stgGroup} (${staging.verdict})${certChainByteDelta !== undefined ? ` · cert chain ${certChainByteDelta >= 0 ? '+' : ''}${certChainByteDelta} B` : ''}.`,
    });
  }

  const status = overallStatusFromChecks(checks);
  const summary =
    status === 'safe_to_switch'
      ? `Safe to cut over: ${staging.host} negotiates ${mlkemGroup} cleanly, preserves classical fallback (${classicalFallbackGroup ?? 'X25519'}), and stays within IW10 budget.`
      : status === 'warning'
        ? `Ready with caveats: ${staging.host} passes core checks, but review the amber warnings before cutting over.`
        : `Do NOT cut over yet: ${staging.host} failed one or more required TLS cutover checks.`;

  const mdLines: string[] = [
    `### TLS Pre-Cutover Verification — \`${staging.host}\`${prod ? ` vs \`${prod.host}\`` : ''}`,
    '',
    `> **Status:** ${status === 'safe_to_switch' ? '✅ SAFE TO SWITCH' : status === 'warning' ? '⚠️ READY WITH WARNINGS' : '❌ BLOCKED'} — ${summary}`,
    '',
    '| Check | Result | Detail |',
    '| --- | --- | --- |',
    ...checks.map((c) => `| ${c.label} | ${statusIcon(c.status)} ${c.status.toUpperCase()} | ${c.detail} |`),
    '',
    `_Verified via QuantaFeed Zero-Trust public TLS probe at ${verifiedAt.slice(0, 19).replace('T', ' ')} UTC._`,
  ];

  return {
    verifiedAt,
    stagingHost: staging.host,
    ...(prod ? { prodHost: prod.host } : {}),
    status,
    summary,
    staging,
    ...(prod ? { prod } : {}),
    classicalFallbackOk,
    ...(classicalFallbackGroup ? { classicalFallbackGroup } : {}),
    mlkemActive,
    ...(mlkemGroup ? { mlkemGroup } : {}),
    middleboxClean,
    ...(fitsIw10WithMlkem !== undefined ? { fitsIw10WithMlkem } : {}),
    ...(certChainByteDelta !== undefined ? { certChainByteDelta } : {}),
    checks,
    markdownProof: mdLines.join('\n'),
  };
}

// ---------------------------------------------------------------------------
// 2. Live DKIM Selector Pre-Cutover Verifier
// ---------------------------------------------------------------------------

export interface VerifyDkimCutoverOptions {
  expectedSha256?: string;
  /** Optional TXT chunk resolver override for deterministic unit testing. */
  resolveTxtFn?: (hostname: string) => Promise<string[][]>;
}

/**
 * Verifies a published DKIM TXT record (`<selector>._domainkey.<domain>`) live in DNS
 * BEFORE switching mail signing over:
 *   - Confirms record exists and reassembles cleanly across `<= 255 B` TXT chunks
 *   - Decodes SPKI key type & exact modulus bit length (RSA-2048 / RSA-3072 / Ed25519)
 *   - Computes SHA-256 of the decoded `p=` key bytes to confirm exact bit-for-bit match
 *     against the user's intended public key
 *   - Checks estimated wire DNS TXT packet size against the 1,232 B EDNS0 UDP ceiling
 */
export async function verifyDkimSelectorCutover(
  rawDomain: string,
  rawSelector: string,
  options: VerifyDkimCutoverOptions = {},
): Promise<DkimCutoverVerifyResult> {
  const verifiedAt = new Date().toISOString();
  const domain = sanitizeDkimDomain(rawDomain);
  if (!domain) {
    throw new Error(`Invalid domain name "${rawDomain}".`);
  }
  const selector = sanitizeDkimSelector(rawSelector);
  if (!selector) {
    throw new Error(
      `Invalid DKIM selector "${rawSelector}". Use letters, numbers, dots, underscores, or hyphens (e.g. "s202612").`,
    );
  }

  const expectedKeySha256 = options.expectedSha256?.trim().toLowerCase() || undefined;
  if (expectedKeySha256 && !/^[0-9a-f]{64}$/.test(expectedKeySha256)) {
    throw new Error('expectedSha256 must be a 64-character lowercase hex SHA-256 digest.');
  }

  const recordName = `${selector}._domainkey.${domain}`;
  const verifyCommand = `dig +short TXT ${recordName} | tr -d '" \\n' | sed -n 's/.*p=\\([^;]*\\).*/\\1/p' | fold -w 64 | (echo '-----BEGIN PUBLIC KEY-----'; cat; echo '-----END PUBLIC KEY-----') | openssl pkey -pubin -text -noout | head -n 3`;

  const resolver = options.resolveTxtFn ?? resolveTxtRecordsWithChunks;
  let txtSets: string[][] = [];
  let dnsError: string | undefined;
  try {
    txtSets = await resolver(recordName);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'ENOTFOUND' && code !== 'ENODATA') {
      dnsError = err instanceof Error ? err.message : String(err);
    }
  }

  // Pick the first TXT RR that contains a DKIM key (`p=`)
  const dkimChunks =
    txtSets.find((chunks) => /(?:^|[;\s])p\s*=/i.test(chunks.join(''))) ?? txtSets[0] ?? [];

  if (dkimChunks.length === 0) {
    const checks: CutoverCheckItem[] = [
      {
        id: 'dkim-published',
        label: 'Live DNS TXT record published',
        status: 'fail',
        detail: dnsError
          ? `DNS lookup for ${recordName} failed: ${dnsError}`
          : `No TXT record found at ${recordName} (NXDOMAIN / not propagated yet).`,
      },
    ];
    const summary = `Not ready to switch signing: ${recordName} is not published in DNS yet.`;
    return {
      verifiedAt,
      domain,
      selector,
      recordName,
      status: 'blocked',
      summary,
      found: false,
      rawChunks: [],
      chunkByteLengths: [],
      ...(expectedKeySha256 ? { expectedKeySha256 } : {}),
      checks,
      verifyCommand,
      markdownProof: buildDkimMarkdown(recordName, 'blocked', summary, checks, verifiedAt),
    };
  }

  const chunkByteLengths = dkimChunks.map((c) => Buffer.byteLength(c, 'utf8'));
  const totalTxtBytes = chunkByteLengths.reduce((sum, n) => sum + n, 0);
  const estimatedDnsResponseBytes = 80 + dkimChunks.length + totalTxtBytes;
  const parsed = parseDkimRecord(selector, recordName, dkimChunks);

  // Compute live SHA-256 of decoded `p=` key bytes when base64 is valid
  let liveKeySha256: string | undefined;
  const joined = dkimChunks.join('');
  const pMatch = /(?:^|;)\s*p\s*=\s*([^;]+)/i.exec(joined);
  const pClean = pMatch?.[1]?.replace(/\s+/g, '');
  if (pClean && /^[A-Za-z0-9+/]+={0,2}$/.test(pClean) && pClean.length % 4 !== 1) {
    const der = Buffer.from(pClean, 'base64');
    if (der.length > 0) {
      liveKeySha256 = crypto.createHash('sha256').update(der).digest('hex');
    }
  }

  const checks: CutoverCheckItem[] = [];

  if (!parsed) {
    checks.push({
      id: 'dkim-revoked-or-missing-p',
      label: 'Active DKIM public key (p= tag)',
      status: 'fail',
      detail: `TXT record exists at ${recordName}, but has an empty or missing p= key (revoked or invalid DKIM syntax).`,
    });
  } else {
    const bits = parsed.keyBits ?? 0;
    const keyTypeLower = parsed.keyType.toLowerCase();
    // Check 1: Split-TXT reassembly health
    checks.push({
      id: 'dkim-reassembly',
      label: 'Split-TXT reassembly & SPKI decode',
      status: parsed.reassemblyValid === false ? 'fail' : 'pass',
      detail:
        parsed.reassemblyValid === false
          ? parsed.healthWarning ?? `Failed to reassemble valid SPKI key across ${dkimChunks.length} chunk(s).`
          : `Reassembled cleanly across ${dkimChunks.length} TXT chunk${dkimChunks.length === 1 ? '' : 's'} (${chunkByteLengths.join(' + ')} B = ${totalTxtBytes} B) into a valid ${parsed.keyType.toUpperCase()}${bits > 0 ? `-${bits}` : ''} key.`,
    });

    // Check 2: Key strength
    if (keyTypeLower === 'rsa' && bits > 0 && bits <= 1024) {
      checks.push({
        id: 'dkim-strength',
        label: 'Key strength (NSA PP-26-4956 / deliverability)',
        status: 'fail',
        detail: `RSA-${bits} is critically weak. Publish an RSA-2048 or RSA-3072 key on a fresh selector.`,
      });
    } else if (keyTypeLower === 'rsa' && bits >= 3072) {
      checks.push({
        id: 'dkim-strength',
        label: 'Key strength (NSA PP-26-4956 / deliverability)',
        status: 'pass',
        detail: `RSA-${bits} meets the CNSA 1.0 interim floor (3072-bit+).`,
      });
    } else if (keyTypeLower === 'rsa') {
      checks.push({
        id: 'dkim-strength',
        label: 'Key strength (NSA PP-26-4956 / deliverability)',
        status: 'warn',
        detail: `RSA-${bits || 2048} is safe for all major ESPs, though below the 3072-bit CNSA 1.0 interim target.`,
      });
    } else {
      checks.push({
        id: 'dkim-strength',
        label: 'Key strength (RFC 8463 Ed25519)',
        status: 'warn',
        detail: `Ed25519 (256-bit ECC) decoded validly; keep a companion RSA-2048/3072 selector for receivers without Ed25519 support.`,
      });
    }
  }

  // Check 3: Expected public key fingerprint match (when provided)
  let matchesExpectedKey: boolean | undefined;
  if (expectedKeySha256) {
    matchesExpectedKey = liveKeySha256 === expectedKeySha256;
    checks.push({
      id: 'dkim-fingerprint',
      label: 'Exact public key SHA-256 match',
      status: matchesExpectedKey ? 'pass' : 'fail',
      detail: matchesExpectedKey
        ? `Live DNS key matches your pasted public key bit-for-bit (${expectedKeySha256.slice(0, 16)}…).`
        : liveKeySha256
          ? `Fingerprint mismatch! Live DNS has ${liveKeySha256.slice(0, 16)}… but expected ${expectedKeySha256.slice(0, 16)}… (old key cached or copy/paste error).`
          : 'Could not compute live SPKI SHA-256 due to malformed p= base64.',
    });
  }

  // Check 4: DNS UDP packet size vs 1,232 B
  checks.push({
    id: 'dkim-udp-size',
    label: 'DNS TXT response size vs 1,232 B UDP limit',
    status: estimatedDnsResponseBytes > 1232 ? 'warn' : 'pass',
    detail:
      estimatedDnsResponseBytes > 1232
        ? `Estimated TXT wire response is ~${estimatedDnsResponseBytes} B (> 1,232 B UDP limit — confirm authoritative TCP/53 works).`
        : `Estimated TXT wire response is ~${estimatedDnsResponseBytes} / 1,232 B (fits comfortably inside a single UDP packet).`,
  });

  const status = overallStatusFromChecks(checks);
  const summary =
    status === 'safe_to_switch'
      ? `Safe to cut over signing to ${recordName}: valid ${parsed?.keyType.toUpperCase()}-${parsed?.keyBits} key verified across ${dkimChunks.length} TXT chunk(s)${matchesExpectedKey ? ' with exact SHA-256 match' : ''}.`
      : status === 'warning'
        ? `${recordName} reassembles cleanly (${parsed?.keyType.toUpperCase()}-${parsed?.keyBits}), with notes to review before cutting over.`
        : `Do NOT cut over signing to ${recordName} yet — fix the failed DNS/key check first.`;

  return {
    verifiedAt,
    domain,
    selector,
    recordName,
    status,
    summary,
    found: true,
    ...(parsed ? { record: parsed } : {}),
    rawChunks: dkimChunks,
    chunkByteLengths,
    ...(liveKeySha256 ? { liveKeySha256 } : {}),
    ...(expectedKeySha256 ? { expectedKeySha256 } : {}),
    ...(matchesExpectedKey !== undefined ? { matchesExpectedKey } : {}),
    estimatedDnsResponseBytes,
    checks,
    verifyCommand,
    markdownProof: buildDkimMarkdown(recordName, status, summary, checks, verifiedAt),
  };
}

function buildDkimMarkdown(
  recordName: string,
  status: CutoverStatus,
  summary: string,
  checks: CutoverCheckItem[],
  verifiedAt: string,
): string {
  return [
    `### DKIM Pre-Cutover Verification — \`${recordName}\``,
    '',
    `> **Status:** ${status === 'safe_to_switch' ? '✅ SAFE TO SWITCH' : status === 'warning' ? '⚠️ READY WITH WARNINGS' : '❌ BLOCKED'} — ${summary}`,
    '',
    '| Check | Result | Detail |',
    '| --- | --- | --- |',
    ...checks.map((c) => `| ${c.label} | ${statusIcon(c.status)} ${c.status.toUpperCase()} | ${c.detail} |`),
    '',
    `_Verified live via QuantaFeed Zero-Trust DNS probe at ${verifiedAt.slice(0, 19).replace('T', ' ')} UTC._`,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// 3. Live JWKS Zero-Logout Dual-Key Rollover Verifier
// ---------------------------------------------------------------------------

export interface VerifyJwksRolloverOptions {
  oldKid?: string;
  newKid?: string;
  fetcher?: IdentityFetcher;
}

/**
 * Verifies a public OIDC/OAuth JWKS endpoint (either by domain discovery or direct HTTPS `jwks_uri`)
 * BEFORE switching token signers, confirming:
 *   1. Zero leaked private/symmetric key material (`d`, `p`, `q`, `k`, `priv`).
 *   2. At least 2 active signing keys (`kid`s) published simultaneously so in-flight user sessions don't fail.
 *   3. Optional exact verification that both `oldKid` and `newKid` are live right now.
 *   4. At least one key meets CNSA 1.0 interim (`ES384` / `PS384` / `RSA >= 3072`) or `ML-DSA`.
 */
export async function verifyJwksRollover(
  rawTarget: string,
  options: VerifyJwksRolloverOptions = {},
): Promise<JwksRolloverVerifyResult> {
  const verifiedAt = new Date().toISOString();
  const target = rawTarget.trim();
  if (!target) {
    throw new Error('Provide a domain (e.g. auth.example.com) or an https:// JWKS URL.');
  }

  const expectedOldKid = options.oldKid?.trim() || undefined;
  const expectedNewKid = options.newKid?.trim() || undefined;
  const fetcher: IdentityFetcher =
    options.fetcher ??
    ((url, opts) =>
      pinnedHttpsGet(url, { timeoutMs: opts.timeoutMs, maxBytes: opts.maxBytes, maxRedirects: 2 }));

  let issuer: string | undefined;
  let jwksUri: string | undefined;
  let keys: JwksRolloverKeySummary[] = [];
  let fetchError: string | undefined;

  if (/^https:\/\//i.test(target)) {
    const safeUrl = safeRemoteHttpsUrl(target);
    if (!safeUrl) {
      throw new Error('Invalid HTTPS JWKS URL.');
    }
    jwksUri = safeUrl;
    try {
      const res = await fetcher(safeUrl, { timeoutMs: 4500, maxBytes: 256 * 1024 });
      if (res.status !== 200) {
        fetchError = `JWKS URL returned HTTP ${res.status}.`;
      } else {
        const parsed = JSON.parse(res.body) as unknown;
        if (!parsed || typeof parsed !== 'object' || !Array.isArray((parsed as { keys?: unknown }).keys)) {
          fetchError = 'Response is not a valid JSON Web Key Set (`{ "keys": [...] }`).';
        } else {
          keys = classifyJwks(parsed).map((k) => ({
            ...(k.kid ? { kid: k.kid } : {}),
            kty: k.kty,
            ...(k.alg ? { alg: k.alg } : {}),
            ...(k.keyBits !== undefined ? { keyBits: k.keyBits } : {}),
            use: k.use,
            verdict: k.verdict,
            ...(k.leaksSecret ? { leaksSecret: true } : {}),
          }));
        }
      }
    } catch (err) {
      fetchError = err instanceof Error ? err.message : String(err);
    }
  } else {
    const domain = normalizeDomainInput(target);
    const audit = await auditIdentityTokens(domain, { fetcher, timeoutMs: 8000 });
    const provider = audit.providers.find((p) => p.keys.length > 0) ?? audit.providers[0];
    if (!provider) {
      fetchError = `No public /.well-known/openid-configuration or OAuth JWKS endpoint found on ${domain}. Paste your direct https://.../jwks.json URL if hosted on a custom path.`;
    } else {
      issuer = provider.issuer;
      jwksUri = provider.jwksUri;
      if (provider.error && provider.keys.length === 0) {
        fetchError = provider.error;
      } else {
        keys = provider.keys.map((k) => ({
          ...(k.kid ? { kid: k.kid } : {}),
          kty: k.kty,
          ...(k.alg ? { alg: k.alg } : {}),
          ...(k.keyBits !== undefined ? { keyBits: k.keyBits } : {}),
          use: k.use,
          verdict: k.verdict,
          ...(k.leaksSecret ? { leaksSecret: true } : {}),
        }));
      }
    }
  }

  if (fetchError || keys.length === 0) {
    const checks: CutoverCheckItem[] = [
      {
        id: 'jwks-reachable',
        label: 'Public JWKS key set reachable',
        status: 'fail',
        detail: fetchError ?? 'JWKS returned 0 published keys.',
      },
    ];
    const summary = `Cannot verify rollover: ${fetchError ?? 'no published keys found.'}`;
    return {
      verifiedAt,
      target,
      ...(issuer ? { issuer } : {}),
      ...(jwksUri ? { jwksUri } : {}),
      status: 'blocked',
      summary,
      activeSigningKeys: 0,
      dualKeyPublished: false,
      hasPrivateKeyLeak: false,
      hasInterimOrPqcKey: false,
      ...(expectedOldKid ? { expectedOldKid } : {}),
      ...(expectedNewKid ? { expectedNewKid } : {}),
      keys: [],
      checks,
      markdownProof: buildJwksMarkdown(target, 'blocked', summary, checks, verifiedAt),
    };
  }

  const signingKeys = keys.filter((k) => k.use === 'sig' || k.use === 'unknown');
  const activeSigningKeys = signingKeys.length;
  const dualKeyPublished = activeSigningKeys >= 2;
  const leakedKeys = keys.filter((k) => k.leaksSecret);
  const hasPrivateKeyLeak = leakedKeys.length > 0;
  const hasInterimOrPqcKey = signingKeys.some(
    (k) =>
      k.verdict === 'CNSA_1_INTERIM' ||
      k.verdict === 'RFC_10024_HYBRID' ||
      k.verdict === 'CNSA_2_READY',
  );
  const hasMldsaKey = signingKeys.some(
    (k) => k.kty.toUpperCase() === 'AKP' || Boolean(k.alg && /ML-?DSA/i.test(k.alg)),
  );

  const checks: CutoverCheckItem[] = [];

  // Check 1: Zero private key leaks
  checks.push({
    id: 'jwks-no-private-leak',
    label: 'Public-only JWKS (zero private/symmetric key leaks)',
    status: hasPrivateKeyLeak ? 'fail' : 'pass',
    detail: hasPrivateKeyLeak
      ? `CRITICAL: ${leakedKeys.length} published JWK(s) expose private or symmetric secret parameters (d / p / q / k / priv). Rotate and revoke immediately!`
      : `All ${keys.length} published key(s) contain public parameters only.`,
  });

  // Check 2: Dual-key rollover safety (prevents logging out active sessions)
  checks.push({
    id: 'jwks-dual-key',
    label: 'Dual-key overlap published (zero-logout rollover)',
    status: dualKeyPublished ? 'pass' : 'fail',
    detail: dualKeyPublished
      ? `${activeSigningKeys} active signing keys published simultaneously (${signingKeys.map((k) => k.kid ?? k.alg ?? k.kty).slice(0, 4).join(', ')}). In-flight tokens remain verifiable during signer cutover.`
      : `Only ${activeSigningKeys} signing key published! Publishing the new key alongside the old key BEFORE switching signers prevents logging out active users.`,
  });

  // Check 3: Optional explicit old/new kid verification
  let oldKidFound: boolean | undefined;
  let newKidFound: boolean | undefined;
  if (expectedOldKid || expectedNewKid) {
    const publishedKids = new Set(signingKeys.map((k) => k.kid).filter((x): x is string => Boolean(x)));
    if (expectedOldKid) oldKidFound = publishedKids.has(expectedOldKid);
    if (expectedNewKid) newKidFound = publishedKids.has(expectedNewKid);

    const bothOk = (oldKidFound ?? true) && (newKidFound ?? true);
    const parts: string[] = [];
    if (expectedOldKid) parts.push(`old kid "${expectedOldKid}": ${oldKidFound ? 'live' : 'MISSING'}`);
    if (expectedNewKid) parts.push(`new kid "${expectedNewKid}": ${newKidFound ? 'live' : 'MISSING'}`);

    checks.push({
      id: 'jwks-kid-match',
      label: 'Expected rollover key IDs (kid) present',
      status: bothOk ? 'pass' : 'fail',
      detail: parts.join(' · '),
    });
  }

  // Check 4: Upgraded key strength present
  checks.push({
    id: 'jwks-strength',
    label: 'Target CNSA 1.0 interim / PQC signing key published',
    status: hasInterimOrPqcKey ? 'pass' : 'warn',
    detail: hasInterimOrPqcKey
      ? hasMldsaKey
        ? 'Post-quantum ML-DSA key published! Watch out: ML-DSA JWTs grow to 3.6–6.7 KB (exceed 4 KB browser cookies and can trip 8 KB proxy headers).'
        : 'Interim-strong signing key (ES384 / PS384 / RSA >= 3072) is published alongside legacy keys.'
      : 'All published signing keys are still 256-bit ECC or RSA <= 2048. Add an ES384 / PS384 (RSA >= 3072) key before cutting over.',
  });

  const status = overallStatusFromChecks(checks);
  const summary =
    status === 'safe_to_switch'
      ? `Safe to switch token signer on ${jwksUri ?? target}: ${activeSigningKeys} signing keys live with zero leaks and upgraded key ready.`
      : status === 'warning'
        ? `JWKS has ${activeSigningKeys} signing keys published cleanly, but review the target key strength warning before cutting over.`
        : `Do NOT cut over token signing yet — fix the failed rollover check on ${jwksUri ?? target} first.`;

  return {
    verifiedAt,
    target,
    ...(issuer ? { issuer } : {}),
    ...(jwksUri ? { jwksUri } : {}),
    status,
    summary,
    activeSigningKeys,
    dualKeyPublished,
    hasPrivateKeyLeak,
    hasInterimOrPqcKey,
    ...(expectedOldKid ? { expectedOldKid } : {}),
    ...(expectedNewKid ? { expectedNewKid } : {}),
    ...(oldKidFound !== undefined ? { oldKidFound } : {}),
    ...(newKidFound !== undefined ? { newKidFound } : {}),
    keys,
    checks,
    markdownProof: buildJwksMarkdown(jwksUri ?? target, status, summary, checks, verifiedAt),
  };
}

function buildJwksMarkdown(
  target: string,
  status: CutoverStatus,
  summary: string,
  checks: CutoverCheckItem[],
  verifiedAt: string,
): string {
  return [
    `### JWKS Zero-Logout Rollover Verification — \`${target}\``,
    '',
    `> **Status:** ${status === 'safe_to_switch' ? '✅ SAFE TO SWITCH' : status === 'warning' ? '⚠️ READY WITH WARNINGS' : '❌ BLOCKED'} — ${summary}`,
    '',
    '| Check | Result | Detail |',
    '| --- | --- | --- |',
    ...checks.map((c) => `| ${c.label} | ${statusIcon(c.status)} ${c.status.toUpperCase()} | ${c.detail} |`),
    '',
    `_Verified live via QuantaFeed Zero-Trust public JWKS probe at ${verifiedAt.slice(0, 19).replace('T', ' ')} UTC._`,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Offline Demo Fixtures for Instant Interactive Preview
// ---------------------------------------------------------------------------

export function getDemoTlsCutoverResult(): TlsCutoverVerifyResult {
  const staging: TlsEndpointResult = {
    host: 'staging.acme.example',
    port: 443,
    role: 'subdomain',
    verdict: 'RFC_10024_HYBRID',
    severity: 'pass',
    cdnProvider: 'AWS CloudFront / ALB',
    wire: {
      targetHost: 'staging.acme.example',
      resolvedIp: '203.0.113.42',
      port: 443,
      offeredGroups: ['X25519MLKEM768', 'secp384r1', 'X25519', 'secp256r1'],
      negotiatedVersion: 'TLSv1.3',
      negotiatedGroup: {
        id: 0x11ec,
        hex: '0x11ec',
        name: 'X25519MLKEM768',
        category: 'rfc10024_hybrid',
        pqc: true,
      },
      negotiatedCipher: 'TLS_AES_256_GCM_SHA384',
      supportedPqcGroups: [
        {
          id: 0x11ec,
          hex: '0x11ec',
          name: 'X25519MLKEM768',
          category: 'rfc10024_hybrid',
          pqc: true,
        },
      ],
      supportedClassicalGroups: [
        {
          id: 0x001d,
          hex: '0x001d',
          name: 'X25519',
          category: 'ecc256_flagged',
          pqc: false,
        },
        {
          id: 0x0018,
          hex: '0x0018',
          name: 'secp384r1',
          category: 'cnsa1_interim',
          pqc: false,
        },
      ],
      tls12Supported: true,
      hrrTriggered: false,
      middleboxDropDetected: false,
      clientHelloBytes: 1580,
      latencyMs: 38,
      opensslReproCmd: 'openssl s_client -connect staging.acme.example:443 -tls1_3 -groups X25519MLKEM768',
    },
    cert: {
      leaf: {
        subject: 'CN=staging.acme.example',
        issuer: "CN=E6, O=Let's Encrypt",
        validFrom: '2026-11-01T00:00:00Z',
        validTo: '2027-01-30T00:00:00Z',
        keyAlgorithm: 'EC',
        keyBits: 384,
        curve: 'P-384',
        signatureAlgorithm: 'ecdsa-with-SHA384',
        derBytes: 1180,
        expiresAfterY2038: false,
        verdict: 'CNSA_1_INTERIM',
        note: 'ECDSA P-384 leaf certificate (CNSA 1.0 interim)',
      },
      chain: [],
      valid: true,
      sizeBudget: {
        wireCertCount: 2,
        chainWireBytes: 1960,
        chainTotalBytes: 1960,
        iw10BudgetBytes: 14600,
        currentFirstFlightBytes: 2416,
        withMlkemFirstFlightBytes: 3504,
        projectedMldsa65FirstFlightBytes: 16179,
        fitsIw10Now: true,
        fitsIw10WithMlkem: true,
        quicAntiAmpBudgetBytes: 3600,
        fitsQuicAntiAmpNow: true,
        fitsQuicAntiAmpWithMlkem: true,
        quicExtraRoundTrip: false,
        y2038CertCount: 0,
        summary: '1,960 B ECDSA wire chain fits inside both 14,600 B TCP IW10 and 3,600 B HTTP/3 QUIC anti-amplification budget with ML-KEM.',
      },
    },
    summary: 'TLS 1.3 negotiated X25519MLKEM768 with intact classical fallback.',
    remediations: [],
  };

  const prod: TlsEndpointResult = {
    ...staging,
    host: 'api.acme.example',
    verdict: 'PP_26_4956_EXPOSED',
    severity: 'high',
    wire: {
      ...staging.wire!,
      targetHost: 'api.acme.example',
      negotiatedGroup: {
        id: 0x001d,
        hex: '0x001d',
        name: 'X25519',
        category: 'ecc256_flagged',
        pqc: false,
      },
      supportedPqcGroups: [],
    },
    cert: {
      ...staging.cert!,
      sizeBudget: {
        ...staging.cert!.sizeBudget!,
        chainWireBytes: 2660,
        chainTotalBytes: 2660,
      },
    },
    summary: 'TLS 1.3 negotiated classical X25519 without post-quantum ML-KEM.',
  };

  return evaluateTlsCutover(staging, prod);
}

export function getDemoDkimCutoverResult(): DkimCutoverVerifyResult {
  const verifiedAt = new Date().toISOString();
  const checks: CutoverCheckItem[] = [
    {
      id: 'dkim-reassembly',
      label: 'Split-TXT reassembly & SPKI decode',
      status: 'pass',
      detail: 'Reassembled cleanly across 3 TXT chunks (250 + 250 + 67 B = 567 B) into a valid RSA-3072 key.',
    },
    {
      id: 'dkim-strength',
      label: 'Key strength (NSA PP-26-4956 / deliverability)',
      status: 'pass',
      detail: 'RSA-3072 meets the CNSA 1.0 interim floor (3072-bit+).',
    },
    {
      id: 'dkim-udp-size',
      label: 'DNS TXT response size vs 1,232 B UDP limit',
      status: 'pass',
      detail: 'Estimated TXT wire response is ~650 / 1,232 B (fits comfortably inside a single UDP packet).',
    },
  ];
  const summary =
    'Safe to cut over signing to s202612._domainkey.acme.example: valid RSA-3072 key verified across 3 TXT chunks.';
  return {
    verifiedAt,
    domain: 'acme.example',
    selector: 's202612',
    recordName: 's202612._domainkey.acme.example',
    status: 'safe_to_switch',
    summary,
    found: true,
    record: {
      selector: 's202612',
      recordName: 's202612._domainkey.acme.example',
      keyType: 'rsa',
      keyBits: 3072,
      verdict: 'CNSA_1_INTERIM',
      chunkCount: 3,
      totalTxtBytes: 567,
      maxChunkBytes: 250,
      reassemblyValid: true,
      note: 'DKIM selector s202612 uses RSA-3072 (CNSA 1.0 interim), reassembled cleanly from 3 TXT chunks.',
    },
    rawChunks: ['v=DKIM1; k=rsa; p=MIIBojANBgkqhkiG9w0BAQEFAAOCAY8A… (250 B)', '… (250 B)', '… (67 B)'],
    chunkByteLengths: [250, 250, 67],
    liveKeySha256: '4b9c1f2e8a7d6c5b3e2f1a0987654321fedcba0123456789abcdef0123456789',
    estimatedDnsResponseBytes: 650,
    checks,
    verifyCommand:
      "dig +short TXT s202612._domainkey.acme.example | tr -d '\" \\n' | sed -n 's/.*p=\\([^;]*\\).*/\\1/p' | fold -w 64 | (echo '-----BEGIN PUBLIC KEY-----'; cat; echo '-----END PUBLIC KEY-----') | openssl pkey -pubin -text -noout | head -n 3",
    markdownProof: buildDkimMarkdown('s202612._domainkey.acme.example', 'safe_to_switch', summary, checks, verifiedAt),
  };
}

export function getDemoJwksRolloverResult(): JwksRolloverVerifyResult {
  const verifiedAt = new Date().toISOString();
  const checks: CutoverCheckItem[] = [
    {
      id: 'jwks-no-private-leak',
      label: 'Public-only JWKS (zero private/symmetric key leaks)',
      status: 'pass',
      detail: 'All 2 published key(s) contain public parameters only.',
    },
    {
      id: 'jwks-dual-key',
      label: 'Dual-key overlap published (zero-logout rollover)',
      status: 'pass',
      detail: '2 active signing keys published simultaneously (auth-2025-es256, auth-2026-es384). In-flight tokens remain verifiable during signer cutover.',
    },
    {
      id: 'jwks-kid-match',
      label: 'Expected rollover key IDs (kid) present',
      status: 'pass',
      detail: 'old kid "auth-2025-es256": live · new kid "auth-2026-es384": live',
    },
    {
      id: 'jwks-strength',
      label: 'Target CNSA 1.0 interim / PQC signing key published',
      status: 'pass',
      detail: 'Interim-strong signing key (ES384 / PS384 / RSA >= 3072) is published alongside legacy keys.',
    },
  ];
  const summary =
    'Safe to switch token signer on https://auth.acme.example/.well-known/jwks.json: 2 signing keys live with zero leaks and upgraded key ready.';
  return {
    verifiedAt,
    target: 'auth.acme.example',
    issuer: 'https://auth.acme.example',
    jwksUri: 'https://auth.acme.example/.well-known/jwks.json',
    status: 'safe_to_switch',
    summary,
    activeSigningKeys: 2,
    dualKeyPublished: true,
    hasPrivateKeyLeak: false,
    hasInterimOrPqcKey: true,
    expectedOldKid: 'auth-2025-es256',
    expectedNewKid: 'auth-2026-es384',
    oldKidFound: true,
    newKidFound: true,
    keys: [
      { kid: 'auth-2025-es256', kty: 'EC', alg: 'ES256', keyBits: 256, use: 'sig', verdict: 'PP_26_4956_EXPOSED' },
      { kid: 'auth-2026-es384', kty: 'EC', alg: 'ES384', keyBits: 384, use: 'sig', verdict: 'CNSA_1_INTERIM' },
    ],
    checks,
    markdownProof: buildJwksMarkdown(
      'https://auth.acme.example/.well-known/jwks.json',
      'safe_to_switch',
      summary,
      checks,
      verifiedAt,
    ),
  };
}
