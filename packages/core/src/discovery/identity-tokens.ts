/**
 * Login Token Signing Audit (OpenID Connect / OAuth 2.0 JWKS).
 *
 * A site can negotiate hybrid ML-KEM on its homepage while every login token it
 * issues is signed with an ECC P-256 or RSA-2048 key. Those keys are published in
 * the issuer's JWKS, so a future quantum attacker could derive the private key and
 * forge sessions for any user. This module:
 *
 *  1. Looks for discovery documents on the domain and common login subdomains
 *     (`/.well-known/openid-configuration`, then RFC 8414
 *     `/.well-known/oauth-authorization-server`).
 *  2. Fetches each distinct `jwks_uri` through the SSRF-pinned HTTPS client.
 *  3. Grades every published key (RSA size, EC curve, EdDSA, ML-DSA) and flags any
 *     JWKS that leaks private or symmetric key material. Key material is never
 *     copied into the result.
 */

import type {
  ExposureSeverity,
  IdentityProviderFinding,
  IdentityTokenAudit,
  JwkKeyFinding,
  JwkKeyUse,
  PqcVerdict,
  RemediationDiff,
} from '../types.js';
import { pinnedHttpsGet } from '../probes/pinned-https.js';
import { worstVerdict } from '../policy/nsa-pp26-4956.js';
import { stripControlChars } from '../text-sanitize.js';

/** Login subdomains probed in addition to the domain itself. */
export const IDENTITY_HOST_PREFIXES = [
  'login',
  'auth',
  'sso',
  'id',
  'accounts',
  'account',
  'identity',
] as const;

const DISCOVERY_PATHS = [
  '/.well-known/openid-configuration',
  '/.well-known/oauth-authorization-server',
] as const;

const CONFIG_MAX_BYTES = 64 * 1024;
const JWKS_MAX_BYTES = 256 * 1024;
const PER_REQUEST_TIMEOUT_MS = 3000;
const MAX_PROVIDERS = 4;
const MAX_KEYS_PER_PROVIDER = 25;
const STACK = 'OIDC / JWKS';
const COSE_MLDSA_DRAFT = 'https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/';

/** Minimal text fetcher so tests can run without the network. */
export type IdentityFetcher = (
  url: string,
  opts: { timeoutMs: number; maxBytes: number },
) => Promise<{ status: number; body: string; url: string }>;

const defaultFetcher: IdentityFetcher = (url, opts) =>
  pinnedHttpsGet(url, { timeoutMs: opts.timeoutMs, maxBytes: opts.maxBytes, maxRedirects: 2 });

// ---------------------------------------------------------------------------
// Key classification
// ---------------------------------------------------------------------------

const PRIVATE_PARAMS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'priv', 'k'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function str(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

/**
 * Every string below comes from a document the scanned site controls, and ends up
 * in terminals, Markdown, CBOM files and copy-paste shell commands. Keep only a
 * conservative character set and cap the length.
 */
function safeToken(value: unknown, max: number): string | undefined {
  const raw = str(value);
  if (!raw) return undefined;
  const cleaned = stripControlChars(raw).replace(/[^A-Za-z0-9._~:+/=@#-]/g, '_').slice(0, max);
  return cleaned.length > 0 ? cleaned : undefined;
}

/** JOSE identifiers (`kty`, `alg`, `crv`): kept only when they look like one. */
function safeIdent(value: unknown): string | undefined {
  const raw = str(value);
  return raw && /^[A-Za-z0-9_+.-]{1,32}$/.test(raw) ? raw : undefined;
}

const URL_UNSAFE = /[\s\u0000-\u001F\u007F-\u009F`'"\\<>{}|^$]/;

/**
 * Canonical `https://host/path?query` (no fragment, no credentials) for a URL read
 * from a discovery document, or undefined if it is not a plain, printable https URL.
 */
export function safeRemoteHttpsUrl(value: unknown, max = 500): string | undefined {
  const raw = str(value);
  if (!raw || raw.length > max || URL_UNSAFE.test(raw)) return undefined;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return undefined;
  }
  if (url.protocol !== 'https:' || url.username || url.password || !url.hostname) return undefined;
  // Keep a bare origin as the issuer wrote it (OIDC issuers usually have no trailing slash).
  const path = url.pathname === '/' && !/^https:\/\/[^/?#]+\//i.test(raw) ? '' : url.pathname;
  const canonical = `${url.origin}${path}${url.search}`;
  return canonical.length <= max && !URL_UNSAFE.test(canonical) ? canonical : undefined;
}

/** Bit length of a base64url-encoded unsigned big-endian integer (e.g. an RSA modulus). */
export function base64UrlUintBitLength(value: string): number {
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(value)) return 0;
  const bytes = Buffer.from(value.replace(/=+$/, ''), 'base64url');
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i >= bytes.length) return 0;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]!));
}

function inferUse(raw: Record<string, unknown>, alg: string | undefined): JwkKeyUse {
  const use = str(raw.use);
  if (use === 'sig' || use === 'enc') return use;
  if (alg) {
    if (/^(RSA-OAEP|RSA1_5|ECDH-ES|ML-KEM)/i.test(alg)) return 'enc';
    return 'sig';
  }
  return 'unknown';
}

interface Grade {
  algorithm: string;
  keyBits?: number;
  curve?: string;
  verdict: PqcVerdict;
  severity: ExposureSeverity;
  note: string;
}

function gradeClassical(
  algorithm: string,
  tier: 'broken' | 'exposed' | 'interim',
  use: JwkKeyUse,
  extra: { keyBits?: number; curve?: string } = {},
): Grade {
  const impact =
    use === 'enc'
      ? 'Anything encrypted to this key today can be recorded now and decrypted once a large quantum computer exists.'
      : 'A large quantum computer could derive the private key from this public key and forge login tokens for any user.';
  if (tier === 'broken') {
    return {
      algorithm,
      ...extra,
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'critical',
      note: `${algorithm} is too small to be safe even against classical computers. ${impact}`,
    };
  }
  if (tier === 'exposed') {
    return {
      algorithm,
      ...extra,
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'high',
      note: `${algorithm} is flagged by NSA PP-26-4956 (below the CNSA 1.0 interim floor). ${impact}`,
    };
  }
  return {
    algorithm,
    ...extra,
    verdict: 'CNSA_1_INTERIM',
    severity: 'medium',
    note:
      use === 'enc'
        ? `${algorithm} meets the CNSA 1.0 interim floor but is still classical. Plan a move to ML-KEM (FIPS 203) key encapsulation.`
        : `${algorithm} meets the CNSA 1.0 interim floor but is still classical. Plan a move to ML-DSA (FIPS 204) token signing.`,
  };
}

function gradeKey(
  raw: Record<string, unknown>,
  kty: string,
  alg: string | undefined,
  crv: string,
  use: JwkKeyUse,
): Grade {
  const algUpper = alg?.toUpperCase() ?? '';

  if (kty === 'AKP' || algUpper.startsWith('ML-DSA') || algUpper.startsWith('SLH-DSA') || algUpper.startsWith('ML-KEM')) {
    const name = alg ?? 'ML-DSA';
    return {
      algorithm: name,
      verdict: 'CNSA_2_READY',
      severity: 'pass',
      note:
        name.toUpperCase() === 'ML-DSA-87' || name.toUpperCase() === 'ML-KEM-1024'
          ? `${name} is a NIST post-quantum algorithm at the CNSA 2.0 parameter set.`
          : `${name} is a NIST post-quantum algorithm (CNSA 2.0 specifies ML-DSA-87 / ML-KEM-1024 for National Security Systems).`,
    };
  }

  if (kty === 'RSA') {
    const n = str(raw.n);
    const bits = n ? base64UrlUintBitLength(n) : 0;
    if (!bits) {
      return {
        algorithm: 'RSA (unknown size)',
        verdict: 'INCONCLUSIVE',
        severity: 'info',
        note: 'RSA key published without a readable modulus (`n`), so its size could not be measured.',
      };
    }
    const label = `RSA-${bits}`;
    if (bits < 2048) return gradeClassical(label, 'broken', use, { keyBits: bits });
    if (bits < 3072) return gradeClassical(label, 'exposed', use, { keyBits: bits });
    return gradeClassical(label, 'interim', use, { keyBits: bits });
  }

  if (kty === 'EC') {
    const scheme = use === 'enc' ? 'ECDH' : 'ECDSA';
    if (crv === 'P-256') return gradeClassical(`${scheme} P-256`, 'exposed', use, { keyBits: 256, curve: crv });
    if (crv === 'secp256k1') return gradeClassical(`${scheme} secp256k1`, 'exposed', use, { keyBits: 256, curve: crv });
    if (crv === 'P-384') return gradeClassical(`${scheme} P-384`, 'interim', use, { keyBits: 384, curve: crv });
    if (crv === 'P-521') return gradeClassical(`${scheme} P-521`, 'interim', use, { keyBits: 521, curve: crv });
    return {
      algorithm: crv ? `EC ${crv}` : 'EC (unknown curve)',
      curve: crv || undefined,
      verdict: 'INCONCLUSIVE',
      severity: 'info',
      note: 'Elliptic-curve key on a curve this check does not grade.',
    };
  }

  if (kty === 'OKP') {
    if (crv === 'Ed25519' || crv === 'X25519') return gradeClassical(crv, 'exposed', use, { keyBits: 256, curve: crv });
    if (crv === 'Ed448' || crv === 'X448') return gradeClassical(crv, 'interim', use, { keyBits: 448, curve: crv });
    return {
      algorithm: crv ? `OKP ${crv}` : 'OKP (unknown curve)',
      curve: crv || undefined,
      verdict: 'INCONCLUSIVE',
      severity: 'info',
      note: 'Octet key pair on a curve this check does not grade.',
    };
  }

  if (kty === 'oct') {
    return {
      algorithm: 'Shared secret (HMAC)',
      verdict: 'INCONCLUSIVE',
      severity: 'info',
      note: 'Symmetric key entry with no key material. Shared secrets should never appear in a public JWKS.',
    };
  }

  return {
    algorithm: kty ? `Unknown key type (${kty})` : 'Unknown key type',
    verdict: 'INCONCLUSIVE',
    severity: 'info',
    note: 'Key type not recognised by this check.',
  };
}

/**
 * Grades one JWK. Returns null when the entry is not an object. Never copies key
 * material: only `kid`, `kty`, `alg`, `use`, and derived sizes are kept, each
 * reduced to a safe character set.
 */
export function classifyJwk(raw: unknown): JwkKeyFinding | null {
  if (!isRecord(raw)) return null;
  const rawKty = str(raw.kty);
  const kty = rawKty === undefined ? '' : (safeIdent(rawKty) ?? 'invalid');
  const alg = safeIdent(raw.alg);
  const crv = safeIdent(raw.crv) ?? '';
  const use = inferUse(raw, alg);
  const kid = safeToken(raw.kid, 120);
  const grade = gradeKey(raw, kty, alg, crv, use);

  const leaked = PRIVATE_PARAMS.filter((param) => str(raw[param]) !== undefined);
  if (leaked.length > 0) {
    return {
      ...(kid ? { kid } : {}),
      kty,
      ...(alg ? { alg } : {}),
      use,
      algorithm: grade.algorithm,
      ...(grade.keyBits ? { keyBits: grade.keyBits } : {}),
      ...(grade.curve ? { curve: grade.curve } : {}),
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'critical',
      leaksSecret: true,
      note: `This public key set publishes secret key material (${leaked.map((p) => `\`${p}\``).join(', ')}). Anyone can sign tokens with it today. Remove it from the JWKS and rotate the key immediately.`,
    };
  }

  return {
    ...(kid ? { kid } : {}),
    kty,
    ...(alg ? { alg } : {}),
    use,
    algorithm: grade.algorithm,
    ...(grade.keyBits ? { keyBits: grade.keyBits } : {}),
    ...(grade.curve ? { curve: grade.curve } : {}),
    verdict: grade.verdict,
    severity: grade.severity,
    note: grade.note,
  };
}

/** Grades every key in a parsed JWKS document (`{ keys: [...] }`). */
export function classifyJwks(doc: unknown): JwkKeyFinding[] {
  if (!isRecord(doc) || !Array.isArray(doc.keys)) return [];
  return doc.keys
    .slice(0, MAX_KEYS_PER_PROVIDER)
    .map(classifyJwk)
    .filter((k): k is JwkKeyFinding => k !== null);
}

// ---------------------------------------------------------------------------
// Discovery document parsing
// ---------------------------------------------------------------------------

export interface ParsedDiscoveryDocument {
  issuer: string;
  jwksUri?: string;
  signingAlgs: string[];
}

/** Validates the parts of an OIDC / RFC 8414 discovery document this audit uses. */
export function parseDiscoveryDocument(body: string): ParsedDiscoveryDocument | null {
  let doc: unknown;
  try {
    doc = JSON.parse(body);
  } catch {
    return null;
  }
  if (!isRecord(doc)) return null;
  const issuer = safeRemoteHttpsUrl(doc.issuer, 300);
  if (!issuer) return null;
  const jwksUri = safeRemoteHttpsUrl(doc.jwks_uri, 500);
  const algSources = [
    doc.id_token_signing_alg_values_supported,
    doc.token_endpoint_auth_signing_alg_values_supported,
  ];
  const signingAlgs = new Set<string>();
  for (const source of algSources) {
    if (!Array.isArray(source)) continue;
    for (const alg of source) {
      if (typeof alg === 'string' && /^[A-Za-z0-9_+.-]{1,32}$/.test(alg)) signingAlgs.add(alg);
    }
    // Only fall back to the second list when the first is missing.
    if (signingAlgs.size > 0) break;
  }
  return {
    issuer,
    ...(jwksUri ? { jwksUri } : {}),
    signingAlgs: [...signingAlgs].slice(0, 20),
  };
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function isOwnHost(host: string, domain: string): boolean {
  const apex = domain.replace(/^www\./, '');
  return host === apex || host.endsWith(`.${apex}`);
}

function countLabel(keys: JwkKeyFinding[]): string {
  const counts = new Map<string, number>();
  for (const k of keys) counts.set(k.algorithm, (counts.get(k.algorithm) ?? 0) + 1);
  return [...counts.entries()].map(([alg, n]) => (n > 1 ? `${n} × ${alg}` : alg)).join(', ');
}

function summarizeProvider(issuer: string, keys: JwkKeyFinding[], verdict: PqcVerdict): string {
  const signing = keys.filter((k) => k.use !== 'enc');
  if (keys.length === 0) return `${issuer} publishes no readable keys.`;
  if (keys.some((k) => k.leaksSecret)) {
    return `${issuer} publishes secret key material in its public key set: login tokens can be forged today.`;
  }
  if (signing.length === 0) {
    const inventory = countLabel(keys);
    switch (verdict) {
      case 'PP_26_4956_EXPOSED':
        return `Tokens are encrypted to ${inventory}: quantum-vulnerable, so recorded tokens could be decrypted once a large quantum computer exists.`;
      case 'CNSA_1_INTERIM':
        return `Tokens are encrypted to ${inventory}: an interim classical key. Plan the move to ML-KEM.`;
      case 'CNSA_2_READY':
      case 'RFC_10024_HYBRID':
        return `Tokens are encrypted to ${inventory}: post-quantum.`;
      default:
        return `Encryption keys (${inventory}) could not be fully graded.`;
    }
  }
  const inventory = countLabel(signing);
  switch (verdict) {
    case 'PP_26_4956_EXPOSED':
      return `Login tokens are signed with ${inventory}: quantum-vulnerable, so tokens could be forged once a large quantum computer exists.`;
    case 'CNSA_1_INTERIM':
      return `Login tokens are signed with ${inventory}: an interim classical key. Plan the move to ML-DSA.`;
    case 'CNSA_2_READY':
    case 'RFC_10024_HYBRID':
      return `Login tokens are signed with ${inventory}: post-quantum.`;
    default:
      return `Signing keys (${inventory}) could not be fully graded.`;
  }
}

// ---------------------------------------------------------------------------
// Remediations
// ---------------------------------------------------------------------------

export function buildIdentityRemediations(providers: IdentityProviderFinding[]): RemediationDiff[] {
  const out: RemediationDiff[] = [];
  const keysWith = (pred: (k: JwkKeyFinding) => boolean) =>
    providers.filter((p) => p.keys.some(pred));
  const where = (list: IdentityProviderFinding[]) =>
    list.map((p) => `\`${p.jwksUri ?? p.configUrl}\``).join(', ');
  const managedNote = (list: IdentityProviderFinding[]) =>
    list.some((p) => p.thirdParty)
      ? ' If this issuer is a managed identity provider, these keys are theirs: ask them for their ML-DSA token-signing roadmap.'
      : '';

  const leaking = keysWith((k) => Boolean(k.leaksSecret));
  if (leaking.length > 0) {
    out.push({
      id: 'identity-jwks-secret-leak',
      title: 'Remove secret key material from the public JWKS',
      stack: STACK,
      severity: 'critical',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary: `${where(leaking)} publishes private or shared-secret key parameters. Anyone who reads it can sign valid login tokens today. Strip everything except public parameters, then rotate the affected keys and revoke sessions they signed.`,
      nsaClause: 'RFC 7517 (JSON Web Key): a public JWK Set must contain public parameters only',
      before: '{ "kty": "RSA", "kid": "2026-01", "n": "…", "e": "AQAB", "d": "…", "p": "…", "q": "…" }',
      after: '{ "kty": "RSA", "kid": "2026-12", "n": "…", "e": "AQAB", "use": "sig", "alg": "PS384" }',
      watchOutFor:
        'Revoking the leaked key immediately invalidates active sessions signed by it—coordinate forced re-login and purge cached copies of the exposed JWKS from CDNs and logs.',
    });
  }

  const isWeakSig = (k: JwkKeyFinding) => !k.leaksSecret && k.use !== 'enc' && k.verdict === 'PP_26_4956_EXPOSED';
  const ecc = keysWith((k) => isWeakSig(k) && k.kty !== 'RSA');
  if (ecc.length > 0) {
    out.push({
      id: 'identity-ecc256-signing',
      title: 'Move login-token signing off 256-bit ECC (ES256 / EdDSA)',
      stack: STACK,
      severity: 'high',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary: `${where(ecc)} signs tokens with 256-bit elliptic-curve keys, which NSA PP-26-4956 flags. Add a P-384 (ES384) key to the JWKS next to the current one, switch signing once relying parties have refreshed their key cache, then retire the old key. Track JOSE ML-DSA for the quantum-safe end state.${managedNote(ecc)}`,
      nsaClause: 'NSA PP-26-4956 Action 1 (256-bit ECC Inventory)',
      before: '{ "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "…" }',
      after: '{ "kty": "EC", "crv": "P-384", "alg": "ES384", "use": "sig", "kid": "…-p384" }',
      command: 'openssl ecparam -name secp384r1 -genkey -noout -out token-signing-p384.pem',
      docsUrl: COSE_MLDSA_DRAFT,
      watchOutFor:
        'Keep the old kid in JWKS until every relying party cache and token TTL expires. When moving later to ML-DSA, signatures jump from 86 B to 3.2–6.2 KB—tokens stored in browser cookies will exceed the 4,096 B limit and heavy claim sets can trip 8 KB Nginx/ALB header limits.',
    });
  }

  const rsa = keysWith((k) => isWeakSig(k) && k.kty === 'RSA');
  if (rsa.length > 0) {
    out.push({
      id: 'identity-rsa-legacy-signing',
      title: 'Rotate RSA-2048 login-token signing keys to RSA-3072+ (PS384)',
      stack: STACK,
      severity: 'high',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary: `${where(rsa)} signs tokens with RSA keys below 3072 bits, which NSA PP-26-4956 treats as legacy-only. Publish an RSA-3072+ key (PS384 or RS384) alongside the current one, switch signing after the cache window, then remove the old key. Plan JOSE ML-DSA as the end state.${managedNote(rsa)}`,
      nsaClause: 'NSA PP-26-4956 Action 1 & CNSA 1.0 Minimum Key Sizes',
      before: '{ "kty": "RSA", "alg": "RS256", "use": "sig", "n": "<2048-bit modulus>", "e": "AQAB" }',
      after: '{ "kty": "RSA", "alg": "PS384", "use": "sig", "n": "<3072-bit modulus>", "e": "AQAB" }',
      command: 'openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out token-signing-rsa3072.pem',
      docsUrl: COSE_MLDSA_DRAFT,
      watchOutFor:
        'Verify all relying-party JWT verifiers allow PS384/RS384 (and keep the old kid published during rollover). Longer-term, ML-DSA signatures (3.2–6.2 KB) will overflow 4 KB browser cookies and can hit 8 KB HTTP header limits—prefer opaque session IDs in cookies.',
    });
  }

  const enc = keysWith((k) => !k.leaksSecret && k.use === 'enc' && k.verdict === 'PP_26_4956_EXPOSED');
  if (enc.length > 0) {
    out.push({
      id: 'identity-classical-encryption',
      title: 'Replace classical token-encryption keys (record-now, decrypt-later risk)',
      stack: STACK,
      severity: 'high',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'hndl_kex',
      summary: `${where(enc)} publishes classical encryption keys (RSA-OAEP / ECDH-ES). Tokens encrypted to them can be recorded today and opened later. Move to P-384 ECDH-ES as an interim step and track ML-KEM for JOSE.${managedNote(enc)}`,
      nsaClause: 'NSA PP-26-4956 Action 2 (Harvest-Now-Decrypt-Later)',
      watchOutFor:
        'Keep decryption support for the previous kid while in-flight JWE tokens remain valid; ML-KEM encrypted keys will later add ~1.1–1.6 KB per JWE header.',
    });
  }

  const interim = keysWith((k) => !k.leaksSecret && k.use !== 'enc' && k.verdict === 'CNSA_1_INTERIM');
  if (interim.length > 0 && ecc.length === 0 && rsa.length === 0) {
    out.push({
      id: 'identity-plan-mldsa',
      title: 'Plan ML-DSA login-token signing for CNSA 2.0',
      stack: STACK,
      severity: 'medium',
      verdict: 'CNSA_1_INTERIM',
      clock: 'cnsa2_2027',
      summary: `${where(interim)} signs tokens with interim classical keys (P-384 / RSA-3072+). Keep key rotation automated (kid + JWKS) so you can add an ML-DSA key as soon as your identity stack supports JOSE ML-DSA.${managedNote(interim)}`,
      nsaClause: 'CNSA 2.0 (ML-DSA-87 for digital signatures)',
      command: 'openssl genpkey -algorithm ML-DSA-87 -out token-signing-mldsa87.pem',
      docsUrl: COSE_MLDSA_DRAFT,
      watchOutFor:
        'ML-DSA-65/87 JWT signatures add 4.4–6.2 KB per token—audit browser cookie storage (4,096 B limit), Nginx/ALB header buffers (8 KB default), and DB token VARCHAR columns before turning ML-DSA on.',
    });
  }

  return out;
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

function summarizeAudit(domain: string, providers: IdentityProviderFinding[], verdict: PqcVerdict): string {
  if (providers.length === 0) {
    return `No public OpenID Connect / OAuth sign-in metadata found on ${domain} or its common login subdomains.`;
  }
  const keyCount = providers.reduce((n, p) => n + p.keys.length, 0);
  const lead = `${providers.length} sign-in provider${providers.length === 1 ? '' : 's'} · ${keyCount} published key${keyCount === 1 ? '' : 's'}`;
  if (providers.some((p) => p.keys.some((k) => k.leaksSecret))) {
    return `${lead}. A public key set leaks secret key material: login tokens can be forged today.`;
  }
  switch (verdict) {
    case 'PP_26_4956_EXPOSED':
      return `${lead}. Login tokens rely on quantum-vulnerable keys that a large quantum computer could break.`;
    case 'CNSA_1_INTERIM':
      return `${lead}. Login tokens use interim classical keys (P-384 / RSA-3072+).`;
    case 'CNSA_2_READY':
    case 'RFC_10024_HYBRID':
      return `${lead}. Login tokens are signed with post-quantum keys.`;
    default:
      return `${lead}. Signing keys could not be graded.`;
  }
}

export function buildIdentityAudit(
  domain: string,
  urlsChecked: string[],
  providers: IdentityProviderFinding[],
): IdentityTokenAudit {
  const verdict = worstVerdict(providers.map((p) => p.verdict));
  return {
    domain,
    urlsChecked,
    providers,
    verdict,
    summary: summarizeAudit(domain, providers, verdict),
    remediations: buildIdentityRemediations(providers),
  };
}

export interface IdentityAuditOptions {
  /** Overall time budget for the whole audit. */
  timeoutMs?: number;
  fetcher?: IdentityFetcher;
  isCancelled?: () => boolean;
}

/**
 * Discovers OIDC / OAuth issuers for `domain` and grades the keys that sign their
 * login tokens. Never throws: failures become an empty, INCONCLUSIVE audit.
 */
export async function auditIdentityTokens(
  domain: string,
  options: IdentityAuditOptions = {},
): Promise<IdentityTokenAudit> {
  const fetcher = options.fetcher ?? defaultFetcher;
  const deadline = Date.now() + (options.timeoutMs ?? 9000);
  const timeLeft = () => Math.min(PER_REQUEST_TIMEOUT_MS, deadline - Date.now());
  const apex = domain.replace(/^www\./, '');
  const hosts = [apex, ...IDENTITY_HOST_PREFIXES.map((p) => `${p}.${apex}`)];
  const urlsChecked: string[] = [];

  /**
   * `ok`: HTTP 200 body. `http`: the host answered with another status.
   * `unreachable`: DNS, TLS, timeout, SSRF block, size cap, or no time left.
   */
  type FetchOutcome = { kind: 'ok'; body: string } | { kind: 'http' } | { kind: 'unreachable' };

  async function fetchJson(url: string, maxBytes: number): Promise<FetchOutcome> {
    const timeoutMs = timeLeft();
    if (timeoutMs < 250 || options.isCancelled?.()) return { kind: 'unreachable' };
    try {
      const res = await fetcher(url, { timeoutMs, maxBytes });
      return res.status === 200 ? { kind: 'ok', body: res.body } : { kind: 'http' };
    } catch {
      return { kind: 'unreachable' };
    }
  }

  async function discover(host: string): Promise<(ParsedDiscoveryDocument & { configUrl: string }) | null> {
    for (const path of DISCOVERY_PATHS) {
      const url = `https://${host}${path}`;
      urlsChecked.push(url);
      const res = await fetchJson(url, CONFIG_MAX_BYTES);
      // A host that did not answer at all will not answer the RFC 8414 path either;
      // skipping it keeps dead subdomains from spending the budget twice.
      if (res.kind === 'unreachable') return null;
      const parsed = res.kind === 'ok' ? parseDiscoveryDocument(res.body) : null;
      if (parsed) return { ...parsed, configUrl: url };
    }
    return null;
  }

  const discovered = (await Promise.all(hosts.map(discover))).filter(
    (d): d is ParsedDiscoveryDocument & { configUrl: string } => d !== null,
  );

  // Several hosts often share one issuer (e.g. apex and login.* both answer for it).
  const unique = new Map<string, ParsedDiscoveryDocument & { configUrl: string }>();
  for (const doc of discovered) {
    const key = doc.jwksUri ?? doc.issuer;
    if (!unique.has(key)) unique.set(key, doc);
  }

  const providers = await Promise.all(
    [...unique.values()].slice(0, MAX_PROVIDERS).map(async (doc): Promise<IdentityProviderFinding> => {
      const thirdParty = !isOwnHost(hostOf(doc.issuer), apex);
      const base = {
        issuer: doc.issuer,
        configUrl: doc.configUrl,
        thirdParty,
        ...(doc.jwksUri ? { jwksUri: doc.jwksUri } : {}),
        signingAlgs: doc.signingAlgs,
      };
      if (!doc.jwksUri) {
        return {
          ...base,
          keys: [],
          verdict: 'INCONCLUSIVE',
          summary: `${doc.issuer} does not publish a jwks_uri.`,
          error: 'No jwks_uri in discovery document',
        };
      }
      const res = await fetchJson(doc.jwksUri, JWKS_MAX_BYTES);
      let parsed: unknown = null;
      if (res.kind === 'ok') {
        try {
          parsed = JSON.parse(res.body);
        } catch {
          parsed = null;
        }
      }
      if (!isRecord(parsed) || !Array.isArray(parsed.keys)) {
        return {
          ...base,
          keys: [],
          verdict: 'INCONCLUSIVE',
          summary: `Could not read the key set at ${doc.jwksUri}.`,
          error: 'JWKS fetch failed or was not a JSON key set',
        };
      }
      const keys = classifyJwks(parsed);
      const verdict = worstVerdict(keys.map((k) => k.verdict));
      return { ...base, keys, verdict, summary: summarizeProvider(doc.issuer, keys, verdict) };
    }),
  );

  return buildIdentityAudit(apex, [...urlsChecked].sort(), providers);
}
