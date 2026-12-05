/**
 * Shared File-Entry Cryptographic & IaC Policy Ruleset.
 *
 * Designed around `FileEntry` / `FileProvider` so the EXACT SAME high-precision
 * ruleset scans both local repositories (`repo-scanner.ts`) and public GitHub
 * tarballs (`github-repo.ts`).
 */

import type {
  CodeFinding,
  CodeFindingCategory,
  ExposureSeverity,
  PqcVerdict,
  RemediationDiff,
  ThreatClock,
} from '../types.js';
import {
  inspectPastedCrypto,
  parseSshPublicKeyLine,
} from './paste-inspector.js';
import { parseSemver, compareSemver } from './local-tools.js';
import { stripControlChars } from '../text-sanitize.js';

export interface FileEntry {
  path: string;
  content: string;
}

export interface FileProvider {
  listFiles(): AsyncIterable<FileEntry> | Promise<FileEntry[]>;
}

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  'vendor',
  'target',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.cache',
  '.idea',
  '.vscode',
]);

const SKIP_BASENAMES = new Set([
  'pnpm-lock.yaml',
  'package-lock.json',
  'yarn.lock',
  'bun.lockb',
  'Cargo.lock',
  'poetry.lock',
  'Gemfile.lock',
  'composer.lock',
]);

const BINARY_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.svg',
  '.pdf',
  '.zip',
  '.gz',
  '.tar',
  '.tgz',
  '.bz2',
  '.xz',
  '.7z',
  '.wasm',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.otf',
  '.mp3',
  '.mp4',
  '.mov',
  '.avi',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.class',
  '.jar',
  '.pyc',
  '.o',
  '.a',
  '.bin',
  '.sqlite',
  '.db',
  '.map',
]);

/**
 * Credential stores that are never walked as "repository" content, e.g. when the
 * CLI runs from $HOME. `~/.ssh` is audited separately by the allow-listed
 * `ssh-local.ts` scanner, which never opens private key files.
 */
const SECRET_STORE_DIRS = new Set([
  '.ssh',
  '.gnupg',
  '.aws',
  '.azure',
  '.gcloud',
  '.password-store',
  '.docker',
]);

export function shouldSkipDirectoryName(dirName: string): boolean {
  return SKIP_DIRS.has(dirName) || SECRET_STORE_DIRS.has(dirName);
}

/**
 * Conventional OpenSSH private key file names (`id_ed25519`, `id_rsa`, …, not `.pub`).
 * These are reported by name only and never opened.
 */
export function isConventionalSshPrivateKeyName(baseName: string): boolean {
  return /^id_(?:rsa|dsa|ecdsa|ed25519|ecdsa_sk|ed25519_sk|xmss)$/i.test(baseName);
}

const PRIVATE_KEY_BLOCK_RE =
  /(-----BEGIN [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----)([\s\S]*?)(-----END [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----|$)/g;

/**
 * Blanks the body of every PEM/OpenSSH private key block anywhere in `text`
 * (including JSON-escaped blocks such as GCP service-account files), keeping the
 * BEGIN/END lines and every newline so detection rules and line numbers still work.
 */
export function redactPrivateKeyBlocks(text: string): string {
  if (!text.includes('PRIVATE KEY')) return text;
  return text.replace(
    PRIVATE_KEY_BLOCK_RE,
    (_m, head: string, body: string, tail: string) => `${head}${body.replace(/[^\n]+/g, '')}${tail}`,
  );
}

export function shouldScanPath(relativePath: string): boolean {
  const normalized = relativePath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!normalized) return false;
  const parts = normalized.split('/');
  for (let i = 0; i < parts.length - 1; i++) {
    if (shouldSkipDirectoryName(parts[i]!)) return false;
  }
  const base = parts[parts.length - 1] ?? '';
  if (!base || SKIP_BASENAMES.has(base)) return false;
  if (base.endsWith('.min.js') || base.endsWith('.min.css')) return false;

  const dotIdx = base.lastIndexOf('.');
  if (dotIdx > 0) {
    const ext = base.slice(dotIdx).toLowerCase();
    if (BINARY_EXTS.has(ext)) return false;
  }
  return true;
}

function getBaseName(filePath: string): string {
  const parts = filePath.replace(/\\/g, '/').split('/');
  return parts[parts.length - 1] ?? filePath;
}

function getExt(filePath: string): string {
  const base = getBaseName(filePath);
  const idx = base.lastIndexOf('.');
  return idx > 0 ? base.slice(idx).toLowerCase() : '';
}

function truncateSnippet(line: string, maxLen = 140): string {
  if (/PRIVATE KEY/.test(line) && /-----BEGIN/.test(line)) {
    return '[private key material redacted]';
  }
  // Strip terminal control characters (ANSI/OSC escapes) from untrusted file content.
  const trimmed = stripControlChars(line).trim();
  return trimmed.length > maxLen ? `${trimmed.slice(0, maxLen - 1)}…` : trimmed;
}

function makeFinding(params: {
  id: string;
  file: string;
  line: number;
  category: CodeFindingCategory;
  algorithm: string;
  snippet: string;
  verdict: PqcVerdict;
  severity: ExposureSeverity;
  clock: ThreatClock;
  message: string;
  remediation: RemediationDiff;
}): CodeFinding {
  return {
    ...params,
    snippet: truncateSnippet(params.snippet),
  };
}

// ---------------------------------------------------------------------------
// 1. Nginx Rules
// ---------------------------------------------------------------------------

function scanNginx(file: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const protoMatch = /\bssl_protocols\s+([^;]+);?/i.exec(trimmed);
    if (protoMatch) {
      const val = protoMatch[1]!.trim();
      const hasLegacy10or11 = /\bTLSv1(?:\.1)?\b/i.test(val);
      const hasTls12 = /\bTLSv1\.2\b/i.test(val);
      const hasTls13 = /\bTLSv1\.3\b/i.test(val);

      if (hasLegacy10or11 || (hasTls12 && !hasTls13)) {
        findings.push(
          makeFinding({
            id: 'nginx-legacy-tls',
            file,
            line: i + 1,
            category: 'nginx',
            algorithm: val,
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: hasLegacy10or11 ? 'critical' : 'high',
            clock: 'hndl_kex',
            message: !hasTls13
              ? 'Nginx ssl_protocols omits TLSv1.3, preventing RFC 10024 post-quantum hybrid key exchange (X25519MLKEM768).'
              : 'Nginx ssl_protocols permits deprecated TLS 1.0/1.1 protocols prohibited by NSA PP-26-4956.',
            remediation: {
              id: 'nginx-enable-tls13-pq',
              title: 'Enforce TLS 1.3 + X25519MLKEM768 in Nginx',
              stack: 'Nginx (1.27.3+ / OpenSSL 3.5+)',
              severity: hasLegacy10or11 ? 'critical' : 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary:
                'Disable legacy TLS protocols and enable TLS 1.3 with X25519MLKEM768 hybrid key exchange.',
              nsaClause: 'NSA PP-26-4956 Action 2 (Migrate Transport to TLS 1.3 PQC)',
              before: trimmed,
              after:
                'ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;',
              watchOutFor:
                'Dropping TLSv1.2 breaks legacy clients (Java 8, old Android <10, older webhooks); keep TLSv1.2 alongside TLSv1.3 until client logs confirm zero legacy traffic, and verify OpenSSL >= 3.5.',
            },
          }),
        );
      }
    }

    const curveMatch = /\bssl_ecdh_curve\s+([^;]+);?/i.exec(trimmed);
    if (curveMatch) {
      const val = curveMatch[1]!.trim();
      const hasPq = /MLKEM|Kyber/i.test(val);
      const hasEcc256 = /prime256v1|secp256r1|X25519|P-256/i.test(val);
      if (!hasPq) {
        const verdict: PqcVerdict = hasEcc256 ? 'PP_26_4956_EXPOSED' : 'CNSA_1_INTERIM';
        const severity: ExposureSeverity = hasEcc256 ? 'high' : 'medium';
        findings.push(
          makeFinding({
            id: 'nginx-ecdh-no-pq',
            file,
            line: i + 1,
            category: 'nginx',
            algorithm: val,
            snippet: trimmed,
            verdict,
            severity,
            clock: 'hndl_kex',
            message: `Nginx ssl_ecdh_curve pins classical group(s) (${val}) without X25519MLKEM768, suppressing OpenSSL 3.5+ hybrid PQ KEX.`,
            remediation: {
              id: 'nginx-add-mlkem-curve',
              title: 'Add X25519MLKEM768 to Nginx ssl_ecdh_curve',
              stack: 'Nginx (1.27.3+ / OpenSSL 3.5+)',
              severity,
              verdict,
              clock: 'hndl_kex',
              summary:
                'Prepend X25519MLKEM768 to ssl_ecdh_curve so RFC 10024 PQ-capable clients negotiate hybrid ML-KEM.',
              nsaClause: 'NSA PP-26-4956 Action 2 (RFC 10024 Hybrid TLS 1.3)',
              before: trimmed,
              after: 'ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;',
              watchOutFor:
                'nginx -t will reject X25519MLKEM768 if Nginx is linked against OpenSSL < 3.5.0—verify `nginx -V` first, and keep X25519/secp384r1 in the fallback list.',
            },
          }),
        );
      }
    }

    // Non-blocking migration blast-radius check: undersized HTTP header buffers break ML-DSA JWTs
    const hdrBufMatch = /\blarge_client_header_buffers\s+(\d+)\s+(\d+)([km]?)\s*;?/i.exec(trimmed);
    if (hdrBufMatch) {
      const count = Number.parseInt(hdrBufMatch[1]!, 10);
      const rawSize = Number.parseInt(hdrBufMatch[2]!, 10);
      const unit = (hdrBufMatch[3] ?? '').toLowerCase();
      const bytes = unit === 'm' ? rawSize * 1024 * 1024 : unit === 'k' ? rawSize * 1024 : rawSize;
      if (Number.isFinite(bytes) && bytes > 0 && bytes < 8192) {
        findings.push(
          makeFinding({
            id: 'compat-nginx-small-header-buffer',
            file,
            line: i + 1,
            category: 'compatibility',
            algorithm: `large_client_header_buffers ${count} ${rawSize}${unit}`,
            snippet: trimmed,
            verdict: 'INCONCLUSIVE',
            severity: 'info',
            clock: 'cnsa2_2027',
            message: `Nginx large_client_header_buffers (${bytes.toLocaleString('en-US')} B per buffer) is below 8 KB — ML-DSA-65/87 JWTs in Authorization or Cookie headers (4.5–7 KB+) will trigger HTTP 400 / 431 errors.`,
            remediation: {
              id: 'compat-nginx-raise-header-buffers',
              title: 'Raise Nginx large_client_header_buffers to at least 16k before ML-DSA JWTs',
              stack: 'Nginx (Compatibility)',
              severity: 'info',
              verdict: 'INCONCLUSIVE',
              clock: 'cnsa2_2027',
              summary:
                'Increase large_client_header_buffers to 4 16k (or switch cookies to opaque session IDs) before deploying post-quantum ML-DSA JWT signatures.',
              nsaClause: 'PQC Migration Blast-Radius — HTTP Header Size Headroom',
              before: trimmed,
              after: `large_client_header_buffers ${Math.max(4, count)} 16k;`,
              watchOutFor:
                'Larger header buffers allocate extra memory per active keep-alive connection and should be paired with request rate limits to avoid slow-header DoS.',
            },
          }),
        );
      }
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// 2. Caddy, HAProxy, Envoy Rules
// ---------------------------------------------------------------------------

function scanCaddy(file: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (/\bprotocols\s+tls1\.[012]\b/i.test(trimmed) && !/tls1\.3/i.test(trimmed)) {
      findings.push(
        makeFinding({
          id: 'caddy-legacy-tls',
          file,
          line: i + 1,
          category: 'caddy',
          algorithm: trimmed,
          snippet: trimmed,
          verdict: 'PP_26_4956_EXPOSED',
          severity: 'high',
          clock: 'hndl_kex',
          message: 'Caddyfile caps or pins TLS below TLS 1.3, preventing Go 1.24+ X25519MLKEM768 hybrid KEX.',
          remediation: {
            id: 'caddy-enable-tls13',
            title: 'Enforce TLS 1.3 in Caddyfile (Caddy 2.10+)',
            stack: 'Caddy 2.10+',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'hndl_kex',
            summary: 'Upgrade to Caddy >= 2.10 and allow TLS 1.3 so X25519MLKEM768 is enabled automatically.',
            nsaClause: 'NSA PP-26-4956 Action 2',
            before: trimmed,
            after: 'protocols tls1.3',
            watchOutFor:
              'Setting protocols tls1.3 alone drops legacy TLS 1.2 clients; use `protocols tls1.2 tls1.3` if older clients still connect.',
          },
        }),
      );
    }

    if (/\bcurves\s+.*\b(p256|x25519)\b/i.test(trimmed) && !/mlkem/i.test(trimmed)) {
      findings.push(
        makeFinding({
          id: 'caddy-curves-pin',
          file,
          line: i + 1,
          category: 'caddy',
          algorithm: trimmed,
          snippet: trimmed,
          verdict: 'PP_26_4956_EXPOSED',
          severity: 'high',
          clock: 'hndl_kex',
          message: 'Caddyfile pins classical ECDH curves, overriding Caddy 2.10+ default X25519MLKEM768.',
          remediation: {
            id: 'caddy-unpin-curves',
            title: 'Remove classical-only curve pin in Caddyfile',
            stack: 'Caddy 2.10+',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'hndl_kex',
            summary: 'Remove manual `curves` pins (or include x25519mlkem768) so Caddy negotiates hybrid ML-KEM.',
            nsaClause: 'NSA PP-26-4956 Action 2',
            before: trimmed,
            after: '# Remove manual curves override to inherit Go 1.24+ X25519MLKEM768 defaults',
            watchOutFor:
              'Verify Caddy is built with Go >= 1.24 (Caddy >= 2.10) before reloading; older Caddy builds will reject explicit `x25519mlkem768` names.',
          },
        }),
      );
    }
  }
  return findings;
}

function scanHaproxy(file: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const minVer = /\bssl-min-ver\s+(TLSv1(?:\.[012])?)\b/i.exec(trimmed);
    if (minVer) {
      findings.push(
        makeFinding({
          id: 'haproxy-legacy-tls',
          file,
          line: i + 1,
          category: 'haproxy',
          algorithm: minVer[1]!,
          snippet: trimmed,
          verdict: 'PP_26_4956_EXPOSED',
          severity: minVer[1] === 'TLSv1.2' ? 'medium' : 'critical',
          clock: 'hndl_kex',
          message: `HAProxy permits ${minVer[1]} connections without post-quantum TLS 1.3 hybrid KEX.`,
          remediation: {
            id: 'haproxy-tls13-pq',
            title: 'Enforce TLS 1.3 and X25519MLKEM768 in HAProxy 3.2+',
            stack: 'HAProxy 3.2+ / OpenSSL 3.5+',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'hndl_kex',
            summary: 'Set ssl-min-ver TLSv1.3 and configure curves X25519MLKEM768:X25519:P-384.',
            nsaClause: 'NSA PP-26-4956 Action 2',
            before: trimmed,
            after: trimmed.replace(/ssl-min-ver\s+TLSv1(?:\.[012])?/i, 'ssl-min-ver TLSv1.3'),
            watchOutFor:
              'Enforcing ssl-min-ver TLSv1.3 drops TLS 1.2 clients and health-check probes; verify backend/client TLS 1.3 support before cutover.',
          },
        }),
      );
    }

    const curves = /\bcurves\s+([^\s#]+)/i.exec(trimmed);
    if (curves && /P-256|prime256v1|X25519/i.test(curves[1]!) && !/MLKEM/i.test(curves[1]!)) {
      findings.push(
        makeFinding({
          id: 'haproxy-curves-no-pq',
          file,
          line: i + 1,
          category: 'haproxy',
          algorithm: curves[1]!,
          snippet: trimmed,
          verdict: 'PP_26_4956_EXPOSED',
          severity: 'high',
          clock: 'hndl_kex',
          message: `HAProxy TLS curves (${curves[1]}) omit X25519MLKEM768.`,
          remediation: {
            id: 'haproxy-add-mlkem',
            title: 'Add X25519MLKEM768 to HAProxy TLS curves',
            stack: 'HAProxy 3.2+ / OpenSSL 3.5+',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'hndl_kex',
            summary: 'Prepend X25519MLKEM768 to HAProxy curves list.',
            nsaClause: 'NSA PP-26-4956 Action 2',
            before: trimmed,
            after: trimmed.replace(curves[1]!, 'X25519MLKEM768:X25519:P-384'),
            watchOutFor:
              'HAProxy requires OpenSSL >= 3.5.0 (check `haproxy -vv`) to parse X25519MLKEM768; config validation (`haproxy -c`) will fail on older OpenSSL.',
          },
        }),
      );
    }
  }
  return findings;
}

function scanEnvoy(file: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const minVer = /tls_minimum_protocol_version:\s*["']?(TLSv1_[012])["']?/i.exec(trimmed);
    if (minVer) {
      findings.push(
        makeFinding({
          id: 'envoy-legacy-tls',
          file,
          line: i + 1,
          category: 'envoy',
          algorithm: minVer[1]!,
          snippet: trimmed,
          verdict: 'PP_26_4956_EXPOSED',
          severity: minVer[1] === 'TLSv1_2' ? 'medium' : 'critical',
          clock: 'hndl_kex',
          message: `Envoy tls_minimum_protocol_version is ${minVer[1]}; TLS 1.3 is required for X25519MLKEM768 hybrid KEX.`,
          remediation: {
            id: 'envoy-tls13-pq',
            title: 'Enforce TLSv1_3 and X25519MLKEM768 in Envoy',
            stack: 'Envoy >= 1.33',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'hndl_kex',
            summary: 'Upgrade Envoy >= 1.33, set tls_minimum_protocol_version: TLSv1_3, and allow X25519MLKEM768.',
            nsaClause: 'NSA PP-26-4956 Action 2',
            before: trimmed,
            after: 'tls_minimum_protocol_version: TLSv1_3',
            watchOutFor:
              'Confirm all upstream/downstream service-mesh sidecars and external callers support TLS 1.3 before raising tls_minimum_protocol_version.',
          },
        }),
      );
    }

    if (/ecdh_curves:/i.test(trimmed) && /(P-256|X25519)/i.test(trimmed) && !/MLKEM/i.test(trimmed)) {
      findings.push(
        makeFinding({
          id: 'envoy-ecdh-no-pq',
          file,
          line: i + 1,
          category: 'envoy',
          algorithm: trimmed,
          snippet: trimmed,
          verdict: 'PP_26_4956_EXPOSED',
          severity: 'high',
          clock: 'hndl_kex',
          message: 'Envoy ecdh_curves pins classical curves without X25519MLKEM768.',
          remediation: {
            id: 'envoy-add-mlkem',
            title: 'Enable X25519MLKEM768 in Envoy ecdh_curves',
            stack: 'Envoy >= 1.33',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'hndl_kex',
            summary: 'Include X25519MLKEM768 first in Envoy ecdh_curves.',
            nsaClause: 'NSA PP-26-4956 Action 2',
            before: trimmed,
            after: 'ecdh_curves: ["X25519MLKEM768", "X25519", "P-384"]',
            watchOutFor:
              'Requires Envoy >= 1.33 (BoringSSL ML-KEM support); older Envoy control planes reject the X25519MLKEM768 curve name during xDS validation.',
          },
        }),
      );
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// 3. Terraform Rules (.tf)
// ---------------------------------------------------------------------------

function scanTerraform(file: string, content: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

    // aws_lb_listener legacy ssl_policy without PQ
    const elbPolicy = /ssl_policy\s*=\s*"(ELBSecurityPolicy-[^"]+)"/.exec(trimmed);
    if (elbPolicy) {
      const policyName = elbPolicy[1]!;
      if (!/PQ/i.test(policyName)) {
        const isVeryOld = /2016-08|TLS-1-[01]|TLS-1-2|FS-1-2/.test(policyName);
        findings.push(
          makeFinding({
            id: 'tf-aws-lb-legacy-policy',
            file,
            line: i + 1,
            category: 'terraform',
            algorithm: policyName,
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: isVeryOld ? 'high' : 'medium',
            clock: 'hndl_kex',
            message: `AWS ALB/NLB listener uses classical policy "${policyName}" without post-quantum ML-KEM hybrid KEX.`,
            remediation: {
              id: 'tf-alb-pq-policy',
              title: 'Switch AWS ALB ssl_policy to Post-Quantum TLS 1.3 Policy',
              stack: 'Terraform / AWS ALB',
              severity: 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary:
                'Migrate AWS load balancer listeners to an AWS PQ TLS 1.3 security policy supporting X25519MLKEM768.',
              nsaClause: 'NSA PP-26-4956 Action 2 (RFC 10024 Hybrid TLS 1.3)',
              before: trimmed,
              after: 'ssl_policy = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"',
              watchOutFor:
                'ELBSecurityPolicy-TLS13-1-3-PQ-* disables TLS 1.2; use ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 if legacy TLS 1.2 clients still connect.',
            },
          }),
        );
      }
    }

    // aws_kms_key ECC_NIST_P256 / ECC_SECG_P256K1 / RSA_2048
    const kmsSpec = /(?:customer_master_key_spec|key_spec)\s*=\s*"(ECC_NIST_P256|ECC_SECG_P256K1|RSA_2048)"/.exec(
      trimmed,
    );
    if (kmsSpec) {
      const spec = kmsSpec[1]!;
      const isEcc = spec.startsWith('ECC');
      findings.push(
        makeFinding({
          id: 'tf-aws-kms-weak-spec',
          file,
          line: i + 1,
          category: 'terraform',
          algorithm: spec,
          snippet: trimmed,
          verdict: 'PP_26_4956_EXPOSED',
          severity: isEcc ? 'high' : 'medium',
          clock: isEcc ? 'immediate_ecc256' : 'cnsa2_2027',
          message: `AWS KMS key provisions ${spec}, which is ${isEcc ? '256-bit ECC flagged in NSA PP-26-4956' : 'below the CNSA 1.0 RSA-3072 interim floor'}.`,
          remediation: {
            id: 'tf-kms-upgrade-spec',
            title: `Upgrade AWS KMS key_spec from ${spec} to ECC_NIST_P384 / ML_DSA_87`,
            stack: 'Terraform / AWS KMS',
            severity: isEcc ? 'high' : 'medium',
            verdict: 'PP_26_4956_EXPOSED',
            clock: isEcc ? 'immediate_ecc256' : 'cnsa2_2027',
            summary:
              'Provision CNSA 1.0 interim ECC_NIST_P384 / RSA_4096 keys or AWS KMS ML-DSA-87 signing keys where supported.',
            nsaClause: 'NSA PP-26-4956 Action 1 & 4 (Cloud KMS PQC Migration)',
            before: trimmed,
            after: trimmed.replace(spec, isEcc ? 'ECC_NIST_P384' : 'RSA_4096'),
            watchOutFor:
              'Changing key_spec on an existing aws_kms_key forces resource replacement—create a new KMS key alongside the old one and re-sign/re-encrypt before scheduling deletion.',
          },
        }),
      );
    }
  }

  // Block-aware scan for resource "tls_private_key"
  const tlsKeyBlockRe = /resource\s+"tls_private_key"\s+"([^"]+)"\s*\{([\s\S]*?)\n\}/g;
  let blockMatch: RegExpExecArray | null;
  while ((blockMatch = tlsKeyBlockRe.exec(content)) !== null) {
    const blockName = blockMatch[1]!;
    const body = blockMatch[2]!;
    const startLine = content.slice(0, blockMatch.index).split('\n').length;

    const algMatch = /algorithm\s*=\s*"([^"]+)"/.exec(body);
    const curveMatch = /ecdsa_curve\s*=\s*"([^"]+)"/.exec(body);
    const rsaBitsMatch = /rsa_bits\s*=\s*(\d+)/.exec(body);

    const alg = algMatch?.[1]?.toUpperCase() ?? '';
    const curve = curveMatch?.[1]?.toUpperCase();
    const rsaBits = rsaBitsMatch ? Number.parseInt(rsaBitsMatch[1]!, 10) : undefined;

    if (alg === 'ED25519') {
      findings.push(
        makeFinding({
          id: 'tf-tls-private-key-ed25519',
          file,
          line: startLine,
          category: 'terraform',
          algorithm: 'ED25519',
          snippet: `resource "tls_private_key" "${blockName}" { algorithm = "ED25519" }`,
          verdict: 'PP_26_4956_EXPOSED',
          severity: 'high',
          clock: 'immediate_ecc256',
          message: `Terraform tls_private_key.${blockName} generates a 256-bit Ed25519 key flagged in NSA PP-26-4956.`,
          remediation: {
            id: 'tf-tls-key-p384',
            title: 'Migrate Terraform tls_private_key off 256-bit ECC',
            stack: 'Terraform',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'immediate_ecc256',
            summary:
              'Switch tls_private_key to ECDSA P384 (or RSA 4096) as CNSA 1.0 interim while adopting ML-DSA providers.',
            nsaClause: 'NSA PP-26-4956 Action 1 & 3',
            before: 'algorithm = "ED25519"',
            after: 'algorithm   = "ECDSA"\necdsa_curve = "P384"',
            watchOutFor:
              'Changing algorithm on tls_private_key forces Terraform destroy/recreate—set lifecycle { create_before_destroy = true } and rotate downstream certs/SSH keys in stages.',
          },
        }),
      );
    } else if (alg === 'ECDSA' && (!curve || curve === 'P256' || curve === 'P224')) {
      const effectiveCurve = curve ?? 'P224 (default)';
      findings.push(
        makeFinding({
          id: 'tf-tls-private-key-p256',
          file,
          line: startLine,
          category: 'terraform',
          algorithm: `ECDSA ${effectiveCurve}`,
          snippet: `resource "tls_private_key" "${blockName}" { algorithm = "ECDSA", ecdsa_curve = "${effectiveCurve}" }`,
          verdict: 'PP_26_4956_EXPOSED',
          severity: 'high',
          clock: 'immediate_ecc256',
          message: `Terraform tls_private_key.${blockName} uses ${effectiveCurve} ECC (flagged in NSA PP-26-4956).`,
          remediation: {
            id: 'tf-tls-key-ecdsa-p384',
            title: 'Upgrade Terraform ECDSA key from P256 to P384 (CNSA 1.0 interim)',
            stack: 'Terraform',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'immediate_ecc256',
            summary: 'Use ecdsa_curve = "P384" as CNSA 1.0 interim stopgap while preparing ML-DSA.',
            nsaClause: 'NSA PP-26-4956 Action 1 & 3',
            before: `ecdsa_curve = "${curve ?? 'P256'}"`,
            after: 'ecdsa_curve = "P384"',
            watchOutFor:
              'Updating ecdsa_curve recreates the tls_private_key resource—use create_before_destroy and verify dependent certificates/trust anchors rotate cleanly.',
          },
        }),
      );
    } else if (alg === 'RSA' && (rsaBits === undefined || rsaBits < 3072)) {
      const effectiveBits = rsaBits ?? 2048;
      findings.push(
        makeFinding({
          id: 'tf-tls-private-key-rsa2048',
          file,
          line: startLine,
          category: 'terraform',
          algorithm: `RSA-${effectiveBits}`,
          snippet: `resource "tls_private_key" "${blockName}" { algorithm = "RSA", rsa_bits = ${effectiveBits} }`,
          verdict: 'PP_26_4956_EXPOSED',
          severity: effectiveBits < 2048 ? 'critical' : 'medium',
          clock: effectiveBits < 2048 ? 'immediate_ecc256' : 'cnsa2_2027',
          message: `Terraform tls_private_key.${blockName} generates RSA-${effectiveBits}, below the CNSA 1.0 3072-bit floor.`,
          remediation: {
            id: 'tf-tls-key-rsa4096',
            title: `Upgrade Terraform RSA key from ${effectiveBits} to 4096 bits`,
            stack: 'Terraform',
            severity: effectiveBits < 2048 ? 'critical' : 'medium',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'cnsa2_2027',
            summary: 'Set rsa_bits = 4096 (or ECDSA P384) for CNSA 1.0 interim compliance.',
            nsaClause: 'NSA PP-26-4956 Action 3',
            before: `rsa_bits = ${effectiveBits}`,
            after: 'rsa_bits = 4096',
            watchOutFor:
              'RSA-4096 TLS handshakes cost ~4–6× more CPU than RSA-2048 and changing rsa_bits forces Terraform replacement—prefer ECDSA P384 if latency/CPU matters.',
          },
        }),
      );
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// 4. Kubernetes / cert-manager Rules (.yaml / .yml)
// ---------------------------------------------------------------------------

function scanKubernetes(file: string, content: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];

  // cert-manager Certificate privateKey check
  if (/kind:\s*Certificate\b/.test(content) || /cert-manager\.io/.test(content)) {
    for (let i = 0; i < lines.length; i++) {
      const trimmed = lines[i]!.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;

      if (/^algorithm:\s*Ed25519\b/i.test(trimmed)) {
        findings.push(
          makeFinding({
            id: 'k8s-cert-manager-ed25519',
            file,
            line: i + 1,
            category: 'kubernetes',
            algorithm: 'Ed25519',
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: 'high',
            clock: 'immediate_ecc256',
            message: 'cert-manager Certificate requests a 256-bit Ed25519 key flagged by NSA PP-26-4956.',
            remediation: {
              id: 'k8s-cm-p384',
              title: 'Switch cert-manager Certificate privateKey to ECDSA P-384 (interim)',
              stack: 'Kubernetes / cert-manager',
              severity: 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'immediate_ecc256',
              summary: 'Use ECDSA size 384 (CNSA 1.0 interim) while tracking cert-manager ML-DSA support.',
              nsaClause: 'NSA PP-26-4956 Action 1 & 4',
              before: 'privateKey:\n  algorithm: Ed25519',
              after: 'privateKey:\n  algorithm: ECDSA\n  size: 384',
              watchOutFor:
                'Set rotationPolicy: Always to rotate on next renewal and check that no workload hard-pins the old leaf SPKI hash.',
            },
          }),
        );
      } else if (/^algorithm:\s*ECDSA\b/i.test(trimmed)) {
        const windowText = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 5)).join('\n');
        const sizeMatch = /\bsize:\s*(\d+)/.exec(windowText);
        const size = sizeMatch ? Number.parseInt(sizeMatch[1]!, 10) : 256;
        if (size <= 256) {
          findings.push(
            makeFinding({
              id: 'k8s-cert-manager-ecdsa256',
              file,
              line: i + 1,
              category: 'kubernetes',
              algorithm: `ECDSA P-${size}`,
              snippet: `${trimmed} (size: ${size})`,
              verdict: 'PP_26_4956_EXPOSED',
              severity: 'high',
              clock: 'immediate_ecc256',
              message: `cert-manager Certificate requests ${size}-bit ECDSA (P-256) flagged in NSA PP-26-4956.`,
              remediation: {
                id: 'k8s-cm-ecdsa384',
                title: 'Upgrade cert-manager ECDSA key size from 256 to 384',
                stack: 'Kubernetes / cert-manager',
                severity: 'high',
                verdict: 'PP_26_4956_EXPOSED',
                clock: 'immediate_ecc256',
                summary: 'Update privateKey.size to 384 for CNSA 1.0 interim compliance.',
                nsaClause: 'NSA PP-26-4956 Action 1 & 4',
                before: 'privateKey:\n  algorithm: ECDSA\n  size: 256',
                after: 'privateKey:\n  algorithm: ECDSA\n  size: 384',
                watchOutFor:
                  'Confirm your ACME/internal CA issuer signs P-384 CSRs and that services reload the updated Secret without restart.',
              },
            }),
          );
        }
      } else if (/^algorithm:\s*RSA\b/i.test(trimmed)) {
        const windowText = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 5)).join('\n');
        const sizeMatch = /\bsize:\s*(\d+)/.exec(windowText);
        const size = sizeMatch ? Number.parseInt(sizeMatch[1]!, 10) : 2048;
        if (size < 3072) {
          findings.push(
            makeFinding({
              id: 'k8s-cert-manager-rsa2048',
              file,
              line: i + 1,
              category: 'kubernetes',
              algorithm: `RSA-${size}`,
              snippet: `${trimmed} (size: ${size})`,
              verdict: 'PP_26_4956_EXPOSED',
              severity: size < 2048 ? 'critical' : 'medium',
              clock: 'cnsa2_2027',
              message: `cert-manager Certificate requests RSA-${size}, below the CNSA 1.0 3072-bit floor.`,
              remediation: {
                id: 'k8s-cm-rsa4096',
                title: `Upgrade cert-manager RSA key size from ${size} to 4096`,
                stack: 'Kubernetes / cert-manager',
                severity: 'medium',
                verdict: 'PP_26_4956_EXPOSED',
                clock: 'cnsa2_2027',
                summary: 'Use size: 4096 (or ECDSA size: 384) as CNSA 1.0 interim.',
                nsaClause: 'NSA PP-26-4956 Action 3',
                before: `privateKey:\n  algorithm: RSA\n  size: ${size}`,
                after: 'privateKey:\n  algorithm: RSA\n  size: 4096',
                watchOutFor:
                  'RSA-4096 TLS handshakes cost ~4–6× more CPU than RSA-2048 on ingress pods; prefer ECDSA size: 384 unless legacy clients mandate RSA.',
              },
            }),
          );
        }
      }
    }
  }

  // Ingress TLS min version / ssl-protocols annotations
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (
      /(?:ssl-protocols|tls-min-version|min-tls-version)["']?\s*:\s*["']?([^"'\n]+)/i.test(
        trimmed,
      )
    ) {
      const m = /(?:ssl-protocols|tls-min-version|min-tls-version)["']?\s*:\s*["']?([^"'\n]+)/i.exec(
        trimmed,
      );
      const val = m?.[1]?.trim() ?? '';
      if (
        (/\bTLSv1(?:\.1)?\b/i.test(val) ||
          (/\b(?:TLSv1\.2|1\.2)\b/i.test(val) && !/1\.3/.test(val)))
      ) {
        findings.push(
          makeFinding({
            id: 'k8s-ingress-legacy-tls',
            file,
            line: i + 1,
            category: 'kubernetes',
            algorithm: val,
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: 'high',
            clock: 'hndl_kex',
            message: `Kubernetes Ingress TLS configuration (${val}) lacks TLS 1.3 required for post-quantum hybrid KEX.`,
            remediation: {
              id: 'k8s-ingress-tls13',
              title: 'Require TLSv1.3 on Kubernetes Ingress Controller',
              stack: 'Kubernetes Ingress',
              severity: 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary: 'Set ssl-protocols to TLSv1.3 and enable X25519MLKEM768 in ingress-nginx/Envoy Gateway.',
              nsaClause: 'NSA PP-26-4956 Action 2',
              before: trimmed,
              after: 'ssl-protocols: "TLSv1.3"',
              watchOutFor:
                'Removing TLSv1.2 breaks legacy external webhooks and older cluster clients; check ingress TLS version metrics before dropping TLS 1.2.',
            },
          }),
        );
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// 5. WireGuard Config Rules
// ---------------------------------------------------------------------------

function scanWireGuardFile(file: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];
  let inPeer = false;
  let peerLine = 1;
  let peerHasPsk = false;

  const flushPeer = () => {
    if (inPeer && !peerHasPsk) {
      findings.push(
        makeFinding({
          id: 'wg-missing-preshared-key',
          file,
          line: peerLine,
          category: 'wireguard',
          algorithm: 'Curve25519 (No PresharedKey)',
          snippet: '[Peer] # missing PresharedKey',
          verdict: 'PP_26_4956_EXPOSED',
          severity: 'high',
          clock: 'immediate_ecc256',
          message:
            'WireGuard [Peer] omits PresharedKey, leaving Noise_IKpsk2 session keys protected only by 256-bit Curve25519 ECDH (HNDL / NSA PP-26-4956 exposure).',
          remediation: {
            id: 'wg-repo-add-psk',
            title: 'Add 256-bit PresharedKey to WireGuard [Peer]',
            stack: 'WireGuard',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'immediate_ecc256',
            summary:
              'Generate a 256-bit symmetric PSK with `wg genpsk` and add `PresharedKey = ...` to both endpoints (or deploy Rosenpass ML-KEM).',
            nsaClause: 'NSA PP-26-4956 Action 1 & 2',
            command: 'wg genpsk',
            before: '[Peer]\nPublicKey = <peer-pubkey>\nAllowedIPs = 10.0.0.2/32',
            after:
              '[Peer]\nPublicKey = <peer-pubkey>\nPresharedKey = <output-of-wg-genpsk>\nAllowedIPs = 10.0.0.2/32',
            watchOutFor:
              'Both tunnel endpoints must install the exact same PresharedKey simultaneously or the WireGuard handshake will silently drop packets.',
          },
        }),
      );
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const clean = lines[i]!.split('#')[0]!.trim();
    if (!clean) continue;

    if (/^\[Peer\]$/i.test(clean)) {
      flushPeer();
      inPeer = true;
      peerLine = i + 1;
      peerHasPsk = false;
      continue;
    }
    if (/^\[Interface\]$/i.test(clean)) {
      flushPeer();
      inPeer = false;
      continue;
    }

    const privMatch = /^PrivateKey\s*=\s*(\S+)/i.exec(clean);
    if (privMatch) {
      const val = privMatch[1]!;
      // Real WireGuard key is 44-char base64 ending in '='
      if (/^[A-Za-z0-9+/]{42,43}=$/.test(val)) {
        findings.push(
          makeFinding({
            id: 'wg-private-key-committed',
            file,
            line: i + 1,
            category: 'wireguard',
            algorithm: 'WireGuard Curve25519 PrivateKey',
            snippet: 'PrivateKey = [REDACTED — key bytes never echoed]',
            verdict: 'PP_26_4956_EXPOSED',
            severity: 'critical',
            clock: 'immediate_ecc256',
            message:
              'Committed WireGuard PrivateKey detected in repository! Rotate the key immediately and load PrivateKey via secret management (PostUp / Vault / sops).',
            remediation: {
              id: 'wg-rotate-leaked-privkey',
              title: 'Remove committed WireGuard PrivateKey and rotate keypair',
              stack: 'WireGuard / Secrets',
              severity: 'critical',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'immediate_ecc256',
              summary:
                'Rotate the exposed WireGuard private key (`wg genkey`), purge from git history, and inject secrets at runtime.',
              nsaClause: 'NSA PP-26-4956 Action 3 (Key Hygiene)',
              command: 'wg genkey | tee private.key | wg pubkey > public.key',
              watchOutFor:
                'Rotating the interface PrivateKey changes its derived PublicKey — update every remote peer configuration before restarting the tunnel.',
            },
          }),
        );
      }
    }

    if (inPeer && /^PresharedKey\s*=\s*\S+/i.test(clean)) {
      peerHasPsk = true;
    }
  }
  flushPeer();

  return findings;
}

// ---------------------------------------------------------------------------
// 6. JWT Signing Rules (JS/TS/Python/Go/Java)
// ---------------------------------------------------------------------------

function scanJwtCode(file: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];
  const ecc256JwtRe =
    /(?:(?:jwt\.sign|SignJWT|setProtectedHeader|jwt\.encode|jose\.|algorithms?\s*[:=]|alg\s*[:=]).*['"`](ES256|ES256K|EdDSA)['"`]|\bSigningMethod(ES256|EdDSA)\b|\bSignatureAlgorithm\.(ES256)\b)/;
  const rs256JwtRe =
    /(?:(?:jwt\.sign|SignJWT|setProtectedHeader|jwt\.encode|jose\.|algorithms?\s*[:=]|alg\s*[:=]).*['"`](RS256)['"`]|\bSigningMethod(RS256)\b|\bSignatureAlgorithm\.(RS256)\b)/;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) {
      continue;
    }

    const eccMatch = ecc256JwtRe.exec(trimmed);
    if (eccMatch) {
      const alg = eccMatch[1] ?? eccMatch[2] ?? eccMatch[3] ?? 'ES256';
      findings.push(
        makeFinding({
          id: `jwt-ecc256-${alg.toLowerCase()}`,
          file,
          line: i + 1,
          category: 'jwt',
          algorithm: `JWT ${alg}`,
          snippet: trimmed,
          verdict: 'PP_26_4956_EXPOSED',
          severity: 'high',
          clock: 'immediate_ecc256',
          message: `JWT signing uses 256-bit ECC (${alg}), explicitly flagged in NSA PP-26-4956.`,
          remediation: {
            id: `jwt-code-migrate-${alg.toLowerCase()}`,
            title: `Migrate JWT signing from ${alg} to ES384 (interim) / ML-DSA`,
            stack: 'JWT / JOSE',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'immediate_ecc256',
            summary:
              'Upgrade JWT signing keys from 256-bit ECC to P-384 (ES384) or RSA-3072+ (PS384) interim and track JOSE ML-DSA.',
            nsaClause: 'NSA PP-26-4956 Action 1 & 4',
            before: trimmed,
            after: trimmed.replace(alg, 'ES384'),
            watchOutFor:
              'Update verifiers to accept both old and new alg/kid before switching signers; future ML-DSA JWTs grow to 3.6–6.7 KB and can overflow 4 KB browser cookies or 8 KB proxy header limits.',
          },
        }),
      );
      continue;
    }

    const rsMatch = rs256JwtRe.exec(trimmed);
    if (rsMatch) {
      findings.push(
        makeFinding({
          id: 'jwt-rs256',
          file,
          line: i + 1,
          category: 'jwt',
          algorithm: 'JWT RS256',
          snippet: trimmed,
          verdict: 'CNSA_1_INTERIM',
          severity: 'medium',
          clock: 'cnsa2_2027',
          message:
            'JWT signing uses RS256 (SHA-256). Verify backing RSA keys are >= 3072 bits (CNSA 1.0 floor) and upgrade to PS384 / ES384 interim before ML-DSA.',
          remediation: {
            id: 'jwt-code-rs256-to-ps384',
            title: 'Upgrade JWT RS256 to PS384 (RSA >= 3072) or ES384 interim',
            stack: 'JWT / JOSE',
            severity: 'medium',
            verdict: 'CNSA_1_INTERIM',
            clock: 'cnsa2_2027',
            summary:
              'Ensure RSA modulus >= 3072 bits and migrate signing algorithm to PS384 or ES384 interim while preparing ML-DSA.',
            nsaClause: 'NSA PP-26-4956 Action 3 & 4',
            before: trimmed,
            after: trimmed.replace('RS256', 'PS384'),
            watchOutFor:
              'Older JWT verifiers and API gateways may reject PS384 (RSA-PSS) unless explicitly enabled; future ML-DSA tokens can exceed 4 KB cookie and 8 KB header limits.',
          },
        }),
      );
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// 7. Pairing & Legacy Crypto Dependencies + Source Imports
// ---------------------------------------------------------------------------

const PAIRING_PATTERNS: Array<{ re: RegExp; label: string }> = [
  { re: /@noble\/curves\/bls12-381|["']blst["']|\bblst-ts\b|\bchainsafe\/blst\b/i, label: 'BLS12-381 (blst/@noble)' },
  { re: /\bark-bls12-381\b|\bbls12_381\b|\bkilic\/bls12-381\b/i, label: 'BLS12-381 pairing' },
  { re: /\bark-bn254\b|\bbn254\b|\bgnark-crypto\/ecc\/bn254\b/i, label: 'BN254 pairing' },
  { re: /\bpy_ecc\b|\bmcl-wasm\b/i, label: 'Pairing-based ECC' },
];

function scanDependenciesAndPairing(
  file: string,
  base: string,
  lines: string[],
  isManifest: boolean,
): CodeFinding[] {
  const findings: CodeFinding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

    // Pairing-based cryptography (explicitly flagged in NSA PP-26-4956!)
    for (const pat of PAIRING_PATTERNS) {
      if (pat.re.test(trimmed)) {
        findings.push(
          makeFinding({
            id: 'dep-pairing-crypto',
            file,
            line: i + 1,
            category: 'pairing_crypto',
            algorithm: pat.label,
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: 'high',
            clock: 'immediate_ecc256',
            message: `Pairing-based cryptography (${pat.label}) is explicitly flagged in NSA PP-26-4956 as non-CNSA and vulnerable to quantum discrete-log attacks.`,
            remediation: {
              id: 'replace-pairing-crypto',
              title: `Inventory & plan PQC replacement for ${pat.label}`,
              stack: 'Cryptography Dependencies',
              severity: 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'immediate_ecc256',
              summary:
                'NSA PP-26-4956 explicitly highlights pairing-based curves (BLS12-381, BN254) for inventory and migration toward hash-based or lattice-based PQC primitives (ML-DSA / SLH-DSA / STARKs).',
              nsaClause: 'NSA PP-26-4956 Action 1 (Pairing-Based Cryptography Inventory)',
              watchOutFor:
                'ML-DSA and hash-based signatures do not support non-interactive BLS signature aggregation; replacing pairing schemes requires protocol-level changes and much larger proof/signature payloads.',
            },
          }),
        );
        break;
      }
    }

    if (!isManifest) continue;

    // JS `elliptic` / `node-rsa`
    if (base === 'package.json') {
      if (/"elliptic"\s*:/.test(trimmed)) {
        findings.push(
          makeFinding({
            id: 'dep-js-elliptic',
            file,
            line: i + 1,
            category: 'tls_lib',
            algorithm: 'elliptic (256-bit ECC / secp256k1)',
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: 'high',
            clock: 'immediate_ecc256',
            message: 'Legacy JS `elliptic` package is unmaintained and defaults to 256-bit curves without PQC.',
            remediation: {
              id: 'replace-js-elliptic',
              title: 'Replace legacy `elliptic` with Node.js native OpenSSL 3.5+ crypto / @noble/post-quantum',
              stack: 'Node.js / npm',
              severity: 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'immediate_ecc256',
              summary:
                'Migrate off `elliptic` to Node.js 22+ `node:crypto` (OpenSSL 3.5 ML-KEM/ML-DSA) or `@noble/post-quantum`.',
              nsaClause: 'NSA PP-26-4956 Action 1 & 4',
              before: trimmed,
              after: '"@noble/post-quantum": "^0.4.0"',
              watchOutFor:
                'Signature wire formats differ (DER vs IEEE P1363 raw r||s, and 2.4–4.6 KB for ML-DSA); keep legacy verification during key rollover and check persisted DB column widths.',
            },
          }),
        );
      }

      if (/"node-rsa"\s*:/.test(trimmed)) {
        findings.push(
          makeFinding({
            id: 'dep-node-rsa',
            file,
            line: i + 1,
            category: 'tls_lib',
            algorithm: 'node-rsa (legacy RSA)',
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: 'high',
            clock: 'immediate_ecc256',
            message: '`node-rsa` is unmaintained, defaults to 512/2048-bit RSA, and lacks post-quantum algorithms.',
            remediation: {
              id: 'replace-node-rsa',
              title: 'Replace `node-rsa` with native Node.js OpenSSL 3.5+ ML-KEM / ML-DSA',
              stack: 'Node.js / npm',
              severity: 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'immediate_ecc256',
              summary: 'Remove `node-rsa` and use Node 22+ native `crypto` (ML-KEM / ML-DSA or RSA-4096 interim).',
              nsaClause: 'NSA PP-26-4956 Action 3 & 4',
              watchOutFor:
                'Default padding in `node-rsa` (PKCS#1 v1.5 vs OAEP/SHA-1 vs SHA-256) differs from Node.js native `crypto`; verify existing ciphertext decryption compatibility before cutting over.',
            },
          }),
        );
      }
    }

    // Cargo.toml rustls < 0.23.23
    if (base === 'Cargo.toml') {
      const rustlsMatch = /^rustls\s*=\s*(?:"[~^=]?(\d+\.\d+(?:\.\d+)?)"|\{[^}]*version\s*=\s*"[~^=]?(\d+\.\d+(?:\.\d+)?)"[^}]*\})/.exec(
        trimmed,
      );
      if (rustlsMatch) {
        const verStr = rustlsMatch[1] ?? rustlsMatch[2]!;
        const parsed = parseSemver(verStr);
        const minRustls = { major: 0, minor: 23, patch: 23 };
        if (parsed && compareSemver(parsed, minRustls) < 0) {
          findings.push(
            makeFinding({
              id: 'dep-rustls-outdated',
              file,
              line: i + 1,
              category: 'tls_lib',
              algorithm: `rustls ${verStr}`,
              snippet: trimmed,
              verdict: 'PP_26_4956_EXPOSED',
              severity: 'high',
              clock: 'hndl_kex',
              message: `rustls ${verStr} predates 0.23.23 default X25519MLKEM768 hybrid TLS 1.3 support.`,
              remediation: {
                id: 'upgrade-rustls',
                title: 'Upgrade rustls to >= 0.23.23 (with aws-lc-rs for X25519MLKEM768)',
                stack: 'Rust / rustls',
                severity: 'high',
                verdict: 'PP_26_4956_EXPOSED',
                clock: 'hndl_kex',
                summary:
                  'Bump rustls to >= 0.23.23 with the default aws-lc-rs provider to negotiate RFC 10024 X25519MLKEM768.',
                nsaClause: 'NSA PP-26-4956 Action 2',
                before: trimmed,
                after: 'rustls = "0.23.25"',
                watchOutFor:
                  'Enabling aws-lc-rs adds a C/CMake build dependency in CI containers; switching from the `ring` feature requires build-toolchain verification on cross-compiled targets.',
              },
            }),
          );
        }
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// 8. Go / Node / Python TLS Code Configs
// ---------------------------------------------------------------------------

function scanTlsLibraryCode(file: string, ext: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) {
      continue;
    }

    if (ext === '.go') {
      const goMin = /MinVersion:\s*tls\.(VersionTLS1[012])\b/.exec(trimmed);
      if (goMin) {
        findings.push(
          makeFinding({
            id: 'go-tls-legacy-min-version',
            file,
            line: i + 1,
            category: 'tls_lib',
            algorithm: `Go ${goMin[1]}`,
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: goMin[1] === 'VersionTLS12' ? 'medium' : 'critical',
            clock: 'hndl_kex',
            message: `Go tls.Config sets MinVersion to ${goMin[1]}, allowing non-PQ classical connections.`,
            remediation: {
              id: 'go-tls-13',
              title: 'Set MinVersion: tls.VersionTLS13 in Go crypto/tls (Go 1.24+)',
              stack: 'Go crypto/tls',
              severity: 'medium',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary: 'Upgrade to Go >= 1.24 and set MinVersion: tls.VersionTLS13 for automatic X25519MLKEM768.',
              nsaClause: 'NSA PP-26-4956 Action 2',
              before: trimmed,
              after: trimmed.replace(goMin[1]!, 'VersionTLS13'),
              watchOutFor:
                'Enforcing MinVersion: tls.VersionTLS13 breaks TLS 1.2-only clients/webhooks; Go 1.24+ enables X25519MLKEM768 automatically for TLS 1.3 clients even when TLS 1.2 remains permitted.',
            },
          }),
        );
      }

      if (
        /CurvePreferences\s*:/.test(trimmed) &&
        /(?:CurveP256|X25519)/.test(trimmed) &&
        !/X25519MLKEM768/.test(trimmed)
      ) {
        findings.push(
          makeFinding({
            id: 'go-tls-curve-pin',
            file,
            line: i + 1,
            category: 'tls_lib',
            algorithm: 'Go CurvePreferences (classical pin)',
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: 'high',
            clock: 'hndl_kex',
            message:
              'Explicit Go CurvePreferences disables Go 1.24+ automatic X25519MLKEM768 hybrid key exchange.',
            remediation: {
              id: 'go-tls-add-mlkem',
              title: 'Include tls.X25519MLKEM768 in Go CurvePreferences (or omit pin)',
              stack: 'Go 1.24+ crypto/tls',
              severity: 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary: 'Leave CurvePreferences unset on Go 1.24+ or put tls.X25519MLKEM768 first.',
              nsaClause: 'NSA PP-26-4956 Action 2',
              before: trimmed,
              after: 'CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP384},',
              watchOutFor:
                'tls.X25519MLKEM768 fails to compile on Go < 1.24; bump go.mod and CI toolchains first, and note that outbound Go 1.24+ clients can trigger middlebox drops against broken firewalls (override via GODEBUG=tlsmlkem=0 if needed).',
            },
          }),
        );
      }
    }

    if (ext === '.ts' || ext === '.tsx' || ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.cjs') {
      const nodeMin = /minVersion\s*:\s*['"](TLSv1(?:\.[012])?)['"]/.exec(trimmed);
      if (nodeMin) {
        findings.push(
          makeFinding({
            id: 'node-tls-legacy-min-version',
            file,
            line: i + 1,
            category: 'tls_lib',
            algorithm: `Node TLS ${nodeMin[1]}`,
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: nodeMin[1] === 'TLSv1.2' ? 'medium' : 'critical',
            clock: 'hndl_kex',
            message: `Node.js TLS minVersion permits ${nodeMin[1]} without PQ TLS 1.3 hybrid KEX.`,
            remediation: {
              id: 'node-tls-13',
              title: 'Set minVersion: "TLSv1.3" in Node.js TLS options',
              stack: 'Node.js (OpenSSL 3.5+)',
              severity: 'medium',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary: 'Enforce TLSv1.3 and X25519MLKEM768 on Node.js 22+ (OpenSSL 3.5+).',
              nsaClause: 'NSA PP-26-4956 Action 2',
              before: trimmed,
              after: trimmed.replace(nodeMin[1]!, 'TLSv1.3'),
              watchOutFor:
                'Dropping TLSv1.2 rejects older HTTP clients and webhooks; also verify `process.versions.openssl` is >= 3.5.0 in production containers before relying on ML-KEM.',
            },
          }),
        );
      }

      const nodeCurve = /ecdhCurve\s*:\s*['"]([^'"]+)['"]/.exec(trimmed);
      if (nodeCurve && /P-256|prime256v1|X25519/i.test(nodeCurve[1]!) && !/MLKEM/i.test(nodeCurve[1]!)) {
        findings.push(
          makeFinding({
            id: 'node-tls-ecdh-pin',
            file,
            line: i + 1,
            category: 'tls_lib',
            algorithm: `Node ecdhCurve ${nodeCurve[1]}`,
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: 'high',
            clock: 'hndl_kex',
            message: `Node.js ecdhCurve pins classical "${nodeCurve[1]}" and blocks OpenSSL 3.5+ X25519MLKEM768.`,
            remediation: {
              id: 'node-tls-mlkem-curve',
              title: 'Include X25519MLKEM768 in Node.js ecdhCurve',
              stack: 'Node.js (OpenSSL 3.5+)',
              severity: 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary: 'Prepend X25519MLKEM768 to ecdhCurve or remove classical-only curve pins.',
              nsaClause: 'NSA PP-26-4956 Action 2',
              before: trimmed,
              after: "ecdhCurve: 'X25519MLKEM768:X25519:P-384',",
              watchOutFor:
                'Node.js throws ERR_TLS_INVALID_ECDH_CURVE at startup if X25519MLKEM768 is passed on a runtime linked to OpenSSL < 3.5; check `process.versions.openssl` before deploying.',
            },
          }),
        );
      }
    }

    if (ext === '.py') {
      const pyMin = /(TLSVersion\.TLSv1_[012]|PROTOCOL_TLSv1(?:_[12])?)/.exec(trimmed);
      if (pyMin) {
        findings.push(
          makeFinding({
            id: 'python-tls-legacy',
            file,
            line: i + 1,
            category: 'tls_lib',
            algorithm: pyMin[1]!,
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: /1_2/.test(pyMin[1]!) ? 'medium' : 'critical',
            clock: 'hndl_kex',
            message: `Python ssl config permits ${pyMin[1]}; enforce TLSVersion.TLSv1_3 on OpenSSL 3.5+.`,
            remediation: {
              id: 'python-tls13',
              title: 'Enforce TLSVersion.TLSv1_3 in Python ssl.SSLContext',
              stack: 'Python ssl (OpenSSL 3.5+)',
              severity: 'medium',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary: 'Set ctx.minimum_version = ssl.TLSVersion.TLSv1_3 and run against OpenSSL >= 3.5.0.',
              nsaClause: 'NSA PP-26-4956 Action 2',
              before: trimmed,
              after: trimmed.replace(pyMin[1]!, 'TLSVersion.TLSv1_3'),
              watchOutFor:
                'Python inherits TLS groups from the system OpenSSL (`python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"`); enforcing TLSv1_3 also drops TLS 1.2-only peers.',
            },
          }),
        );
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// 9. Checked-in SSH Config Rules
// ---------------------------------------------------------------------------

function scanRepoSshConfig(file: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const clean = lines[i]!.replace(/#.*$/, '').trim();
    if (!clean) continue;

    const kexMatch = /^KexAlgorithms\s+(.+)$/i.exec(clean);
    if (kexMatch) {
      const val = kexMatch[1]!.trim();
      if (!val.startsWith('+') && !/mlkem768x25519-sha256/i.test(val)) {
        findings.push(
          makeFinding({
            id: 'ssh-config-legacy-kex',
            file,
            line: i + 1,
            category: 'ssh_config',
            algorithm: val.slice(0, 64),
            snippet: clean,
            verdict: /sntrup761x25519/i.test(val) ? 'CNSA_1_INTERIM' : 'PP_26_4956_EXPOSED',
            severity: /sntrup761x25519/i.test(val) ? 'medium' : 'high',
            clock: 'hndl_kex',
            message:
              'SSH configuration pins KexAlgorithms without OpenSSH 10.0+ FIPS 203 mlkem768x25519-sha256.',
            remediation: {
              id: 'repo-ssh-kex-mlkem',
              title: 'Enable mlkem768x25519-sha256 in SSH KexAlgorithms',
              stack: 'OpenSSH >= 10.0',
              severity: 'high',
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary: 'Prepend mlkem768x25519-sha256 to KexAlgorithms.',
              nsaClause: 'NSA PP-26-4956 Action 2',
              before: clean,
              after: `KexAlgorithms mlkem768x25519-sha256,${val}`,
              watchOutFor:
                'OpenSSH < 9.9 rejects unknown KexAlgorithms on startup (`sshd -t` fails); upgrade sshd first and keep a classical fallback in the list for older SSH clients.',
            },
          }),
        );
      }
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// 10. Dockerfile Outdated Base Image Rules
// ---------------------------------------------------------------------------

interface DockerImageRule {
  re: RegExp;
  reason: string;
  replacement: string;
  severity: ExposureSeverity;
}

const DOCKER_OUTDATED_RULES: DockerImageRule[] = [
  {
    re: /^alpine:(3\.(?:1[0-9]|20|21))\b/i,
    reason: 'Alpine < 3.22 ships OpenSSL < 3.5 without native ML-KEM / ML-DSA TLS 1.3.',
    replacement: 'alpine:3.22',
    severity: 'high',
  },
  {
    re: /^ubuntu:(18\.04|20\.04|22\.04|bionic|focal|jammy)\b/i,
    reason: 'Ubuntu 20.04/22.04 ships OpenSSL 1.1.1/3.0.x (< 3.5) lacking native ML-KEM TLS 1.3.',
    replacement: 'ubuntu:25.10',
    severity: 'high',
  },
  {
    re: /^debian:(10|11|12|buster|bullseye|bookworm)(?:-slim)?\b/i,
    reason: 'Debian <= 12 ships OpenSSL <= 3.0.x (< 3.5) without built-in ML-KEM.',
    replacement: 'debian:trixie-slim',
    severity: 'medium',
  },
  {
    re: /^node:(14|16|18|20)(?:\.\d+)*(?:-[a-z0-9.-]+)?\b/i,
    reason: 'Node.js <= 20 bundles OpenSSL <= 3.0.x (< 3.5), lacking native ML-KEM hybrid TLS 1.3.',
    replacement: 'node:22-alpine',
    severity: 'high',
  },
  {
    re: /^golang:(1\.(?:1[6-9]|2[0-3]))(?:\.\d+)*(?:-[a-z0-9.-]+)?\b/i,
    reason: 'Go < 1.24 predates default X25519MLKEM768 hybrid key exchange in crypto/tls.',
    replacement: 'golang:1.24-alpine',
    severity: 'high',
  },
  {
    re: /^nginx:(1\.(?:1[89]|2[0-6]))(?:\.\d+)*(?:-[a-z0-9.-]+)?\b/i,
    reason: 'Nginx < 1.27.3 ships pre-OpenSSL-3.5 without native X25519MLKEM768.',
    replacement: 'nginx:1.28-alpine',
    severity: 'high',
  },
];

function scanDockerfile(file: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const fromMatch = /^FROM\s+(?:--platform=\S+\s+)?([^\s]+)/i.exec(trimmed);
    if (!fromMatch) continue;
    const imageRef = fromMatch[1]!.replace(/^docker\.io\/(?:library\/)?/i, '');

    for (const rule of DOCKER_OUTDATED_RULES) {
      if (rule.re.test(imageRef)) {
        findings.push(
          makeFinding({
            id: 'docker-outdated-tls-base',
            file,
            line: i + 1,
            category: 'docker',
            algorithm: imageRef,
            snippet: trimmed,
            verdict: 'PP_26_4956_EXPOSED',
            severity: rule.severity,
            clock: 'hndl_kex',
            message: `Dockerfile base image "${imageRef}" ships a pre-PQC TLS stack. ${rule.reason}`,
            remediation: {
              id: `docker-upgrade-${imageRef.split(':')[0]!.toLowerCase()}`,
              title: `Upgrade Dockerfile base image from ${imageRef} to ${rule.replacement}`,
              stack: 'Docker / Container TLS',
              severity: rule.severity,
              verdict: 'PP_26_4956_EXPOSED',
              clock: 'hndl_kex',
              summary: `Update base image to a release shipping OpenSSL >= 3.5.0 or Go >= 1.24 for default X25519MLKEM768.`,
              nsaClause: 'NSA PP-26-4956 Action 2 (Upgrade Runtime TLS Stacks)',
              before: trimmed,
              after: trimmed.replace(fromMatch[1]!, rule.replacement),
              watchOutFor:
                'Major base-image bumps change glibc/musl, OpenSSL 3.5 security levels, and native binary ABIs — rebuild native addons and test against legacy TLS peers in staging.',
            },
          }),
        );
        break;
      }
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// 11. Checked-in Keys & Certificates (.pub / .pem / .crt / Private Keys)
// ---------------------------------------------------------------------------

const COMMITTED_PRIVATE_KEY_LINE_RE =
  /^\s*-----BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY(?:\s+BLOCK)?-----\s*$/im;

function scanKeyOrCertFile(file: string, base: string, ext: string, content: string, lines: string[]): CodeFinding[] {
  const findings: CodeFinding[] = [];

  // CRITICAL SAFETY: Detect any committed private key WITHOUT echoing key bytes!
  if (COMMITTED_PRIVATE_KEY_LINE_RE.test(content)) {
    const headerLine =
      lines.findIndex((l) => COMMITTED_PRIVATE_KEY_LINE_RE.test(l)) + 1;
    findings.push(
      makeFinding({
        id: 'repo-private-key-committed',
        file,
        line: headerLine || 1,
        category: 'pem_key',
        algorithm: 'Committed Private Key',
        snippet: '[REDACTED — private key header detected; key bytes never echoed]',
        verdict: 'PP_26_4956_EXPOSED',
        severity: 'critical',
        clock: 'immediate_ecc256',
        message:
          'Private key file detected inside repository! Never commit private keys to source control — revoke, rotate, and purge from git history immediately.',
        remediation: {
          id: 'repo-remove-private-key',
          title: 'Revoke and purge committed private key from repository',
          stack: 'Secrets / PKI',
          severity: 'critical',
          verdict: 'PP_26_4956_EXPOSED',
          clock: 'immediate_ecc256',
          summary:
            'Remove the private key file from git history, rotate the compromised keypair to CNSA 1.0+ / ML-DSA, and store keys in KMS/Vault.',
          nsaClause: 'NSA PP-26-4956 Action 3 (Key Management)',
          command: `git rm --cached ${file}`,
          watchOutFor:
            'Running `git rm` does not erase the key from git history or invalidate active certificates/sessions — treat the key as compromised and rotate/revoke it everywhere first.',
        },
      }),
    );
    return findings;
  }

  // OpenSSH .pub or authorized_keys files
  if (ext === '.pub' || base === 'authorized_keys' || base === 'authorized_keys2') {
    for (let i = 0; i < lines.length; i++) {
      const parsed = parseSshPublicKeyLine(lines[i]!, 'local_pub', file);
      if (!parsed) continue;
      if (parsed.verdict === 'PP_26_4956_EXPOSED' || parsed.verdict === 'CNSA_1_INTERIM') {
        const severity: ExposureSeverity =
          parsed.remediation?.severity ??
          (parsed.verdict === 'PP_26_4956_EXPOSED' ? 'high' : 'info');
        const clock: ThreatClock =
          parsed.remediation?.clock ??
          (parsed.verdict === 'PP_26_4956_EXPOSED' ? 'immediate_ecc256' : 'cnsa2_2027');
        findings.push(
          makeFinding({
            id: `repo-ssh-pubkey-${parsed.keyType.replace(/[^a-z0-9]/gi, '-')}`,
            file,
            line: i + 1,
            category: 'pem_key',
            algorithm: parsed.bits ? `${parsed.keyType} (${parsed.bits}-bit)` : parsed.keyType,
            snippet: `${parsed.keyType} ${parsed.fingerprint ?? ''} ${parsed.comment ?? ''}`.trim(),
            verdict: parsed.verdict,
            severity,
            clock,
            message: parsed.note,
            remediation: parsed.remediation ?? {
              id: 'repo-ssh-pubkey-upgrade',
              title: `Plan PQ rotation for checked-in ${parsed.keyType} key`,
              stack: 'OpenSSH',
              severity,
              verdict: parsed.verdict,
              clock,
              summary: parsed.note,
              nsaClause: 'NSA PP-26-4956 Action 1 & 3',
              watchOutFor:
                'Deploy the replacement public key to all target hosts and CI runners before removing the old key from authorized_keys.',
            },
          }),
        );
      }
    }
    return findings;
  }

  // X.509 .pem / .crt / .cer public files
  if (
    ext === '.pem' ||
    ext === '.crt' ||
    ext === '.cer' ||
    /-----BEGIN\s+(?:CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY)-----/i.test(content)
  ) {
    const inspected = inspectPastedCrypto(content);
    if (
      (inspected.detectedType === 'x509_cert' || inspected.detectedType === 'public_key_pem') &&
      (inspected.verdict === 'PP_26_4956_EXPOSED' || inspected.verdict === 'CNSA_1_INTERIM')
    ) {
      const algLabel = inspected.details.curve
        ? `${inspected.details.keyAlgorithm} (${inspected.details.curve})`
        : inspected.details.keyBits
          ? `${inspected.details.keyAlgorithm}-${inspected.details.keyBits}`
          : inspected.details.keyAlgorithm ?? 'X.509/PEM';
      findings.push(
        makeFinding({
          id: 'repo-pem-cert-key',
          file,
          line: 1,
          category: 'pem_key',
          algorithm: algLabel,
          snippet: inspected.title,
          verdict: inspected.verdict,
          severity: inspected.severity,
          clock: inspected.clock,
          message: inspected.summary,
          remediation: inspected.remediations[0] ?? {
            id: 'repo-pem-upgrade',
            title: `Plan PQC migration for ${algLabel} in ${base}`,
            stack: 'PKI / OpenSSL 3.5+',
            severity: inspected.severity,
            verdict: inspected.verdict,
            clock: inspected.clock,
            summary: inspected.summary,
            nsaClause: 'NSA PP-26-4956 Action 4',
            watchOutFor:
              'Check pinned certificates, client trust stores, and embedded TLS buffer limits before swapping in larger RSA-4096 or ML-DSA certificates.',
          },
        }),
      );
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// 12. Embedded TLS Buffer Compatibility Rules (Non-Blocking Advisory)
// ---------------------------------------------------------------------------

const EMBEDDED_CONFIG_EXTS = new Set([
  '.h',
  '.hpp',
  '.c',
  '.cpp',
  '.cc',
  '.conf',
  '.cfg',
  '.cmake',
  '.mk',
  '.ini',
  '.txt',
]);

function isEmbeddedConfigFile(baseLower: string, ext: string): boolean {
  return (
    EMBEDDED_CONFIG_EXTS.has(ext) ||
    baseLower === 'kconfig' ||
    baseLower === 'sdkconfig' ||
    baseLower.startsWith('sdkconfig.') ||
    baseLower === 'prj.conf' ||
    baseLower === 'cmakelists.txt' ||
    baseLower === 'makefile' ||
    baseLower.includes('mbedtls') ||
    baseLower.includes('wolfssl') ||
    baseLower.includes('user_settings')
  );
}

function scanEmbeddedTlsBuffers(
  file: string,
  baseLower: string,
  ext: string,
  lines: string[],
): CodeFinding[] {
  if (!isEmbeddedConfigFile(baseLower, ext)) return [];
  const findings: CodeFinding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
      continue;
    }

    // Mbed TLS C preprocessor or Kconfig/ESP-IDF/Zephyr buffer cap
    const mbedMatch =
      /^(?:#\s*define\s+(MBEDTLS_SSL_(?:IN|OUT|MAX)_CONTENT_LEN)\s+|(CONFIG_MBEDTLS_SSL_(?:IN|OUT|MAX)_CONTENT_LEN)\s*=\s*)(\d+)\b/.exec(
        trimmed,
      );
    if (mbedMatch) {
      const symbol = (mbedMatch[1] ?? mbedMatch[2])!;
      const value = Number.parseInt(mbedMatch[3]!, 10);
      if (Number.isFinite(value) && value > 0 && value < 16384) {
        const isKconfig = symbol.startsWith('CONFIG_');
        const severityNote =
          value < 4096
            ? `is too small (${value} B) even for many RSA-3072/4096 cert chains and ML-KEM hybrid TLS 1.3 handshakes`
            : `(${value} B) is below the 16,384 B RFC 8446 TLS record size and risks truncating PQC/ML-DSA certificate chains or larger hybrid handshakes`;
        findings.push(
          makeFinding({
            id: 'compat-mbedtls-small-buffer',
            file,
            line: i + 1,
            category: 'compatibility',
            algorithm: `${symbol}=${value}`,
            snippet: trimmed,
            verdict: 'INCONCLUSIVE',
            severity: 'info',
            clock: 'cnsa2_2027',
            message: `Embedded Mbed TLS buffer ${symbol} ${severityNote}.`,
            remediation: {
              id: 'compat-raise-mbedtls-buffer',
              title: `Raise ${symbol} to 16384 (or >= 8192 on RAM-constrained MCUs)`,
              stack: 'Embedded / Mbed TLS',
              severity: 'info',
              verdict: 'INCONCLUSIVE',
              clock: 'cnsa2_2027',
              summary:
                'Mbed TLS truncates or aborts handshakes when incoming Certificate/KeyShare records exceed MBEDTLS_SSL_IN_CONTENT_LEN. Raise IN/OUT buffers to 16384 B (or enable asymmetric IN=16384 / OUT=4096).',
              nsaClause: 'PQC Upgrade Compatibility Check (TLS Record Size)',
              before: trimmed,
              after: isKconfig ? `${symbol}=16384` : `#define ${symbol} 16384`,
              watchOutFor:
                'Raising MBEDTLS_SSL_IN_CONTENT_LEN / OUT_CONTENT_LEN to 16384 allocates ~16 KB RAM per active TLS socket; verify MCU heap headroom or use asymmetric IN=16384 / OUT=4096.',
            },
          }),
        );
      }
      continue;
    }

    // wolfSSL FP_MAX_BITS must be >= 2 * RSA key bits (6144 for RSA-3072, 8192 for RSA-4096)
    const fpMatch =
      /(?:^#\s*define\s+FP_MAX_BITS\s+(\d+)\b|-DFP_MAX_BITS=(\d+)\b)/.exec(trimmed);
    if (fpMatch) {
      const value = Number.parseInt((fpMatch[1] ?? fpMatch[2])!, 10);
      if (Number.isFinite(value) && value > 0 && value < 8192) {
        const breaksWhat =
          value < 6144
            ? 'breaks RSA-3072 (needs >= 6144) and RSA-4096 (needs >= 8192)'
            : 'supports RSA-3072 but breaks RSA-4096 (needs >= 8192)';
        findings.push(
          makeFinding({
            id: 'compat-wolfssl-fp-max-bits',
            file,
            line: i + 1,
            category: 'compatibility',
            algorithm: `FP_MAX_BITS=${value}`,
            snippet: trimmed,
            verdict: 'INCONCLUSIVE',
            severity: 'info',
            clock: 'cnsa2_2027',
            message: `wolfSSL FP_MAX_BITS=${value} ${breaksWhat} during CNSA 1.0 RSA-3072/4096 upgrades.`,
            remediation: {
              id: 'compat-raise-wolfssl-fp-max-bits',
              title: 'Raise wolfSSL FP_MAX_BITS to 8192 for RSA-4096 compatibility',
              stack: 'Embedded / wolfSSL',
              severity: 'info',
              verdict: 'INCONCLUSIVE',
              clock: 'cnsa2_2027',
              summary:
                'wolfSSL fastmath requires FP_MAX_BITS >= 2 × RSA modulus bits (6144 for RSA-3072, 8192 for RSA-4096).',
              nsaClause: 'PQC Upgrade Compatibility Check (Embedded RSA Key Size)',
              before: trimmed,
              after: trimmed.replace(String(value), '8192'),
              watchOutFor:
                'Raising FP_MAX_BITS increases stack memory used by wolfSSL big-integer math (fp_int); verify thread stack sizes on RTOS targets.',
            },
          }),
        );
      }
      continue;
    }

    // wolfSSL small record or certificate buffer macro
    const wolfBufMatch =
      /^#\s*define\s+(MAX_RECORD_SIZE|WOLFSSL_MAX_CERT_SIZE)\s+(\d+)\b/.exec(trimmed);
    if (wolfBufMatch) {
      const symbol = wolfBufMatch[1]!;
      const value = Number.parseInt(wolfBufMatch[2]!, 10);
      const minSafe = symbol === 'MAX_RECORD_SIZE' ? 16384 : 8192;
      if (Number.isFinite(value) && value > 0 && value < minSafe) {
        findings.push(
          makeFinding({
            id: 'compat-wolfssl-small-buffer',
            file,
            line: i + 1,
            category: 'compatibility',
            algorithm: `${symbol}=${value}`,
            snippet: trimmed,
            verdict: 'INCONCLUSIVE',
            severity: 'info',
            clock: 'cnsa2_2027',
            message: `wolfSSL ${symbol}=${value} B is below ${minSafe} B and may reject ML-KEM handshakes or larger PQC certificate chains.`,
            remediation: {
              id: 'compat-raise-wolfssl-buffer',
              title: `Raise wolfSSL ${symbol} to >= ${minSafe}`,
              stack: 'Embedded / wolfSSL',
              severity: 'info',
              verdict: 'INCONCLUSIVE',
              clock: 'cnsa2_2027',
              summary: `Increase ${symbol} to at least ${minSafe} bytes so post-quantum TLS handshakes and larger certificate chains do not fail with buffer-overflow errors.`,
              nsaClause: 'PQC Upgrade Compatibility Check (Embedded TLS Buffer)',
              before: trimmed,
              after: `#define ${symbol} ${minSafe}`,
              watchOutFor:
                'Larger TLS record/certificate buffers increase per-connection RAM allocation on embedded devices; benchmark peak memory under max concurrent sessions.',
            },
          }),
        );
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// 13. Database Schema Undersized Key / Signature / Token Columns (Non-Blocking)
// ---------------------------------------------------------------------------

const DB_COL_EXCLUDE_RE =
  /(?:^|_)(?:api_key|primary_key|foreign_key|sort_key|partition_key|cache_key|routing_key|idempotency_key|secret_key|encryption_key|access_key|lookup_key|hash|digest|fingerprint|thumbprint|kid|key_id|email_signature|mail_signature|signature_type|key_type|key_alg|alg|algorithm|status|name|label|description|provider|issuer|subject|url|uri|host|domain|email)(?:$|_)/i;

interface DbCryptoColSpec {
  re: RegExp;
  kind: string;
  minBytes: number;
  pqcExample: string;
}

const DB_CRYPTO_COL_SPECS: DbCryptoColSpec[] = [
  {
    re: /(?:^|_)(?:signature|sig|jwt_sig|jws|attestation_sig|code_sig|rsa_sig|ecdsa_sig|pqc_sig|digital_signature)(?:$|_)/i,
    kind: 'signature',
    minBytes: 4096,
    pqcExample: 'ML-DSA-44 raw sig = 2,420 B (~3,228 B base64); ML-DSA-65 = 3,309 B (~4,412 B base64); ML-DSA-87 = 4,627 B (~6,172 B base64)',
  },
  {
    re: /(?:^|_)(?:jwt|id_token|access_token|refresh_token|auth_token|session_token|bearer_token|oidc_token|saml_token|token_value|signed_token)(?:$|_)/i,
    kind: 'signed token / JWT',
    minBytes: 6000,
    pqcExample: 'ML-DSA-44/65/87 signed JWTs typically span 3,600–6,700+ characters',
  },
  {
    re: /(?:^|_)(?:public_key|pub_key|pubkey|ssh_key|ssh_public_key|pgp_key|gpg_key|jwk|jwks|signing_key|verify_key|verifying_key|dkim_key|dnskey|kem_key|pqc_key)(?:$|_)/i,
    kind: 'public key',
    minBytes: 4096,
    pqcExample: 'ML-DSA-65 public key = 1,952 B (~2,650 B PEM); ML-DSA-87 = 2,592 B (~3,500 B PEM); RSA-4096 PEM ≈ 800 B',
  },
  {
    re: /(?:^|_)(?:cert|certificate|x509|pem_cert|cert_chain|client_cert|tls_cert|ssl_cert|csr|cert_pem|leaf_cert)(?:$|_)/i,
    kind: 'certificate / chain',
    minBytes: 8192,
    pqcExample: 'ML-DSA-65 single X.509 cert ≈ 5.5–7 KB; full chain 12–20 KB',
  },
];

function matchDbCryptoColumn(colName: string): DbCryptoColSpec | null {
  if (DB_COL_EXCLUDE_RE.test(colName)) return null;
  // Also normalize camelCase -> snake_case for Prisma/ORM models
  const snake = colName.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  if (DB_COL_EXCLUDE_RE.test(snake)) return null;
  for (const spec of DB_CRYPTO_COL_SPECS) {
    if (spec.re.test(snake)) return spec;
  }
  return null;
}

function scanDatabaseSchemaLimits(
  file: string,
  baseLower: string,
  ext: string,
  lines: string[],
): CodeFinding[] {
  const isSchemaCandidate =
    ext === '.sql' ||
    ext === '.prisma' ||
    baseLower === 'schema.rb' ||
    ((ext === '.py' || ext === '.ts' || ext === '.js' || ext === '.rb') &&
      /(?:schema|model|migrat|entit|table)/i.test(file));
  if (!isSchemaCandidate) return [];

  const findings: CodeFinding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (
      !trimmed ||
      trimmed.startsWith('--') ||
      trimmed.startsWith('//') ||
      trimmed.startsWith('#') ||
      trimmed.startsWith('/*')
    ) {
      continue;
    }

    let colName: string | null = null;
    let maxLen: number | null = null;

    if (ext === '.sql') {
      const m =
        /(?:^|[,\s(`"])([a-z_][a-z0-9_]*)[`"]?\s+(?:CHARACTER\s+VARYING|NVARCHAR2?|VARCHAR2?|CHAR)\s*\(\s*(\d+)\s*\)/i.exec(
          trimmed,
        );
      if (m) {
        colName = m[1]!;
        maxLen = Number.parseInt(m[2]!, 10);
      }
    } else if (ext === '.prisma') {
      const m =
        /^([a-zA-Z_][a-zA-Z0-9_]*)\s+String\??\s+.*@db\.(?:VarChar|Char)\(\s*(\d+)\s*\)/.exec(
          trimmed,
        );
      if (m) {
        colName = m[1]!;
        maxLen = Number.parseInt(m[2]!, 10);
      }
    } else if (ext === '.py') {
      const m =
        /^([a-z_][a-z0-9_]*)\s*=\s*(?:models\.CharField|(?:\w+\.)?Column\(\s*(?:\w+\.)?String)\([^)]*(?:max_length\s*=\s*|String\(\s*)(\d+)/i.exec(
          trimmed,
        );
      if (m) {
        colName = m[1]!;
        maxLen = Number.parseInt(m[2]!, 10);
      }
    } else if (ext === '.rb') {
      const m = /t\.string\s+["']([a-z_][a-z0-9_]*)["'][^#\n]*limit:\s*(\d+)/i.exec(trimmed);
      if (m) {
        colName = m[1]!;
        maxLen = Number.parseInt(m[2]!, 10);
      }
    } else {
      // Drizzle / TypeORM varchar('col', { length: 512 })
      const m =
        /(?:varchar|char)\(\s*['"]([a-zA-Z_][a-zA-Z0-9_]*)['"]\s*,\s*\{\s*length:\s*(\d+)/i.exec(
          trimmed,
        );
      if (m) {
        colName = m[1]!;
        maxLen = Number.parseInt(m[2]!, 10);
      }
    }

    if (!colName || maxLen === null || !Number.isFinite(maxLen) || maxLen <= 0) continue;

    const spec = matchDbCryptoColumn(colName);
    if (!spec || maxLen >= spec.minBytes) continue;

    findings.push(
      makeFinding({
        id: 'compat-db-column-size',
        file,
        line: i + 1,
        category: 'compatibility',
        algorithm: `${colName} (${maxLen} chars)`,
        snippet: trimmed,
        verdict: 'INCONCLUSIVE',
        severity: 'info',
        clock: 'cnsa2_2027',
        message: `Column "${colName}" is capped at ${maxLen} characters, which will truncate post-quantum ${spec.kind} values (${spec.pqcExample}).`,
        remediation: {
          id: `compat-widen-db-col-${colName.toLowerCase().replace(/[^a-z0-9_]/g, '')}`,
          title: `Widen "${colName}" from ${maxLen}-char cap to unbounded TEXT / BYTEA`,
          stack: 'Database Schema',
          severity: 'info',
          verdict: 'INCONCLUSIVE',
          clock: 'cnsa2_2027',
          summary: `Migrate "${colName}" from a fixed ${maxLen}-character limit to TEXT or BYTEA before rotating to RSA-4096 or ML-DSA ${spec.kind}s.`,
          nsaClause: 'PQC Upgrade Compatibility Check (Database Column Width)',
          before: trimmed,
          after:
            ext === '.sql'
              ? trimmed.replace(
                  /(?:CHARACTER\s+VARYING|NVARCHAR2?|VARCHAR2?|CHAR)\s*\(\s*\d+\s*\)/i,
                  'TEXT',
                )
              : ext === '.prisma'
                ? trimmed.replace(/@db\.(?:VarChar|Char)\(\s*\d+\s*\)/, '@db.Text')
                : `// Change "${colName}" from ${maxLen}-char limit to unbounded TEXT / BYTEA`,
          watchOutFor:
            'Widening columns to TEXT/BYTEA may require dropping or rebuilding B-tree indexes on that column (PostgreSQL B-tree index entries cap at ~2,704 bytes; index a SHA-256 hash instead).',
        },
      }),
    );
  }

  return findings;
}

// ---------------------------------------------------------------------------
// 14. 32-bit time_t / Year-2038 Compatibility Rules (Non-Blocking Advisory)
// ---------------------------------------------------------------------------

function scanTimeT32Risks(
  file: string,
  baseLower: string,
  ext: string,
  content: string,
  lines: string[],
): CodeFinding[] {
  const findings: CodeFinding[] = [];
  const isC = ext === '.c' || ext === '.h' || ext === '.cpp' || ext === '.hpp' || ext === '.cc';
  const isBuild =
    baseLower === 'makefile' ||
    baseLower === 'cmakelists.txt' ||
    baseLower === 'configure.ac' ||
    baseLower === 'meson.build' ||
    baseLower === 'dockerfile' ||
    baseLower.startsWith('dockerfile.') ||
    ext === '.mk' ||
    ext === '.cmake' ||
    ext === '.yml' ||
    ext === '.yaml';
  const isSqlOrPrisma = ext === '.sql' || ext === '.prisma';

  if (!isC && !isBuild && !isSqlOrPrisma) return findings;

  const hasTimeBits64 = /_TIME_BITS\s*=\s*64/.test(content);
  const looksMySql =
    ext === '.sql' && /\b(?:ENGINE\s*=\s*(?:InnoDB|MyISAM)|AUTO_INCREMENT|TINYINT)\b/i.test(content);

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (
      !trimmed ||
      trimmed.startsWith('//') ||
      trimmed.startsWith('# ') ||
      trimmed.startsWith('--') ||
      trimmed.startsWith('/*') ||
      trimmed.startsWith('*')
    ) {
      continue;
    }

    if (isC) {
      const castTime = /\(\s*(?:int32_t|int)\s*\)\s*time\s*\(/.test(trimmed);
      const narrowExpiry =
        /\b(?:int32_t|uint32_t)\s+[a-z_]*(?:not_after|not_before|cert_exp|token_exp|key_exp|valid_until|valid_to|expiry_epoch|unix_time)[a-z0-9_]*\b/i.test(
          trimmed,
        );
      const mbedTimeMacro =
        /^#\s*define\s+MBEDTLS_PLATFORM_TIME_TYPE_MACRO\s+(?:int32_t|int)\b/.test(trimmed);

      if (castTime || narrowExpiry || mbedTimeMacro) {
        findings.push(
          makeFinding({
            id: 'compat-time-t-y2038',
            file,
            line: i + 1,
            category: 'compatibility',
            algorithm: '32-bit time_t / Y2038',
            snippet: trimmed,
            verdict: 'INCONCLUSIVE',
            severity: 'info',
            clock: 'cnsa2_2027',
            message:
              '32-bit integer timestamp detected: signed 32-bit Unix timestamps overflow on 2038-01-19, breaking validation of long-lived CA/device certificates expiring after 2038.',
            remediation: {
              id: 'compat-c-time64',
              title: 'Use 64-bit time_t / int64_t for certificate and token timestamps',
              stack: 'C / C++ / Embedded',
              severity: 'info',
              verdict: 'INCONCLUSIVE',
              clock: 'cnsa2_2027',
              summary:
                'Replace 32-bit time casts/fields with `int64_t` or `time_t` compiled with `-D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64`.',
              nsaClause: 'PQC Upgrade Compatibility Check (Year 2038 / 32-bit time_t)',
              before: trimmed,
              after: mbedTimeMacro
                ? '#define MBEDTLS_PLATFORM_TIME_TYPE_MACRO int64_t'
                : trimmed.replace(/\b(?:int32_t|uint32_t|int)\b/, 'int64_t'),
              watchOutFor:
                'Switching to 64-bit time_t (_TIME_BITS=64) changes the C ABI layout of timeval/timespec/stat structs; rebuild linked libraries and verify on-disk or wire timestamp serialization.',
            },
          }),
        );
      }
      continue;
    }

    if (isBuild && !hasTimeBits64) {
      const target32 =
        /(?:^|[\s"'=])(-m32|arm-linux-gnueabi(?:hf)?|i[36]86-linux-gnu|mips(?:el)?-linux-gnu|armv7(?:l|hl)?-linux)(?=$|[\s"'=:,;])/.exec(
          trimmed,
        );
      if (target32) {
        findings.push(
          makeFinding({
            id: 'compat-time-t-y2038',
            file,
            line: i + 1,
            category: 'compatibility',
            algorithm: `32-bit target (${target32[1]}) without _TIME_BITS=64`,
            snippet: trimmed,
            verdict: 'INCONCLUSIVE',
            severity: 'info',
            clock: 'cnsa2_2027',
            message: `32-bit build target "${target32[1]}" without -D_TIME_BITS=64 may default to 32-bit time_t (Y2038 overflow on 2038-01-19 for long-lived TLS/PKI certs).`,
            remediation: {
              id: 'compat-build-time64',
              title: 'Enable 64-bit time_t (-D_TIME_BITS=64) on 32-bit Linux targets',
              stack: 'C / Build System',
              severity: 'info',
              verdict: 'INCONCLUSIVE',
              clock: 'cnsa2_2027',
              summary:
                'Add `-D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64` (glibc >= 2.34) or use musl >= 1.2 on 32-bit targets so certificate expiry verification survives past 2038.',
              nsaClause: 'PQC Upgrade Compatibility Check (Year 2038 / 32-bit time_t)',
              before: trimmed,
              after: `${trimmed} -D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64`,
              watchOutFor:
                '_TIME_BITS=64 requires glibc >= 2.34 (or musl >= 1.2) and changes ABI struct sizes; rebuild all statically/dynamically linked C dependencies together.',
            },
          }),
        );
        // Report once per build file to avoid noise
        break;
      }
    }

    if (isSqlOrPrisma) {
      // Explicit 32-bit integer epoch expiry column (never blindly flag PostgreSQL TIMESTAMP!)
      const sqlIntExpiry =
        ext === '.sql'
          ? /(?:^|[,\s(`"])([a-z_]*(?:cert_exp|cert_expires|not_after|not_before|key_expires|token_exp|expires_at_epoch|expiry_epoch|valid_until_epoch|valid_to_epoch)[a-z0-9_]*)[`"]?\s+(?:INT4|INTEGER|INT)(?!\s*8|\s*64)\b/i.exec(
              trimmed,
            )
          : null;
      const prismaIntExpiry =
        ext === '.prisma' && !/@db\.BigInt\b/.test(trimmed)
          ? /^([a-zA-Z_]*(?:certExp|notAfter|notBefore|keyExpires|tokenExp|expiresAtEpoch|expiryEpoch|validUntilEpoch)[a-zA-Z0-9_]*)\s+Int\b/.exec(
              trimmed,
            )
          : null;
      // MySQL TIMESTAMP wraps on 2038-01-19 (PostgreSQL TIMESTAMP is 64-bit and safe!)
      const mysqlTsExpiry =
        looksMySql
          ? /(?:^|[,\s(`"])([a-z_]*(?:not_after|not_before|cert_exp|key_exp|expires_at|valid_until|valid_to)[a-z0-9_]*)[`"]?\s+TIMESTAMP\b/i.exec(
              trimmed,
            )
          : null;

      const match = sqlIntExpiry ?? prismaIntExpiry ?? mysqlTsExpiry;
      if (match) {
        const col = match[1]!;
        const isMysqlTs = Boolean(mysqlTsExpiry && !sqlIntExpiry && !prismaIntExpiry);
        findings.push(
          makeFinding({
            id: 'compat-time-t-y2038',
            file,
            line: i + 1,
            category: 'compatibility',
            algorithm: isMysqlTs ? `${col} (MySQL TIMESTAMP)` : `${col} (32-bit INT epoch)`,
            snippet: trimmed,
            verdict: 'INCONCLUSIVE',
            severity: 'info',
            clock: 'cnsa2_2027',
            message: isMysqlTs
              ? `MySQL TIMESTAMP column "${col}" overflows on 2038-01-19; long-lived CA/device certificates expiring after 2038 will fail to store.`
              : `32-bit integer expiry column "${col}" overflows on 2038-01-19 (Unix epoch 2,147,483,647) when storing long-lived certificates or keys.`,
            remediation: {
              id: `compat-sql-time64-${col.toLowerCase().replace(/[^a-z0-9_]/g, '')}`,
              title: isMysqlTs
                ? `Migrate MySQL column "${col}" from TIMESTAMP to DATETIME`
                : `Widen expiry column "${col}" from 32-bit INT to BIGINT (INT8)`,
              stack: 'Database Schema',
              severity: 'info',
              verdict: 'INCONCLUSIVE',
              clock: 'cnsa2_2027',
              summary: isMysqlTs
                ? `MySQL TIMESTAMP is 32-bit (max 2038-01-19). Use DATETIME (or BIGINT epoch) for certificate/key validity dates.`
                : `Upgrade "${col}" to BIGINT / INT8 so Unix timestamps past 2038-01-19 do not overflow.`,
              nsaClause: 'PQC Upgrade Compatibility Check (Year 2038 / 32-bit time_t)',
              before: trimmed,
              after: isMysqlTs
                ? trimmed.replace(/\bTIMESTAMP\b/i, 'DATETIME')
                : ext === '.prisma'
                  ? trimmed.replace(/\bInt\b/, 'BigInt')
                  : trimmed.replace(/\b(?:INT4|INTEGER|INT)\b/i, 'BIGINT'),
              watchOutFor:
                'ALTER TABLE column type changes can take an exclusive table lock on large tables; run via an online schema migration tool (pt-online-schema-change / gh-ost / expand-contract) and verify ORM BigInt serialization.',
            },
          }),
        );
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Public Entrypoints
// ---------------------------------------------------------------------------

export function scanFileContent(entry: FileEntry): CodeFinding[] {
  const file = entry.path.replace(/\\/g, '/');
  const base = getBaseName(file);
  const baseLower = base.toLowerCase();
  const ext = getExt(file);
  const content = entry.content;
  const lines = content.split(/\r?\n/);
  const findings: CodeFinding[] = [];

  // Always check committed private keys / checked-in certs / .pub files first!
  const isKeyFile =
    ext === '.pub' ||
    ext === '.pem' ||
    ext === '.crt' ||
    ext === '.cer' ||
    ext === '.key' ||
    baseLower === 'authorized_keys' ||
    baseLower === 'authorized_keys2' ||
    /-----BEGIN\s+[A-Z0-9\s-]+-----/i.test(content);

  if (isKeyFile) {
    findings.push(...scanKeyOrCertFile(file, base, ext, content, lines));
    // If this was a private key file, stop immediately — never run other rules on secret content
    if (COMMITTED_PRIVATE_KEY_LINE_RE.test(content)) {
      return findings;
    }
  }

  // Dockerfile
  if (
    baseLower === 'dockerfile' ||
    baseLower.startsWith('dockerfile.') ||
    baseLower.endsWith('.dockerfile')
  ) {
    findings.push(...scanDockerfile(file, lines));
  }

  // Nginx
  if (
    baseLower.includes('nginx') ||
    file.toLowerCase().includes('/nginx/') ||
    ext === '.nginx' ||
    (ext === '.conf' &&
      /\b(?:ssl_(?:protocols|ecdh_curve)|large_client_header_buffers)\b/.test(content))
  ) {
    findings.push(...scanNginx(file, lines));
  }

  // Caddy
  if (baseLower === 'caddyfile' || baseLower.startsWith('caddyfile.') || ext === '.caddy') {
    findings.push(...scanCaddy(file, lines));
  }

  // HAProxy
  if (baseLower.includes('haproxy') || ext === '.haproxy') {
    findings.push(...scanHaproxy(file, lines));
  }

  // Envoy
  if (
    (ext === '.yaml' || ext === '.yml') &&
    (baseLower.includes('envoy') || /common_tls_context|tls_minimum_protocol_version/.test(content))
  ) {
    findings.push(...scanEnvoy(file, lines));
  }

  // Terraform
  if (ext === '.tf') {
    findings.push(...scanTerraform(file, content, lines));
  }

  // Kubernetes / cert-manager
  if (ext === '.yaml' || ext === '.yml') {
    findings.push(...scanKubernetes(file, content, lines));
  }

  // WireGuard
  if (
    /^wg.*\.conf$/i.test(base) ||
    baseLower.endsWith('.wg.conf') ||
    (ext === '.conf' && /^\s*\[Interface\]\s*$/im.test(content) && /^\s*\[Peer\]\s*$/im.test(content))
  ) {
    findings.push(...scanWireGuardFile(file, lines));
  }

  // SSH config
  if (
    baseLower === 'ssh_config' ||
    baseLower === 'sshd_config' ||
    (baseLower.includes('ssh') && baseLower.includes('config'))
  ) {
    findings.push(...scanRepoSshConfig(file, lines));
  }

  // Dependency manifests
  const isManifest =
    base === 'package.json' ||
    base === 'go.mod' ||
    base === 'Cargo.toml' ||
    base === 'requirements.txt' ||
    base === 'pyproject.toml' ||
    base === 'pom.xml' ||
    base === 'build.gradle';

  // Source files (JWT + TLS libs + pairing imports)
  const isSource =
    ext === '.ts' ||
    ext === '.tsx' ||
    ext === '.js' ||
    ext === '.jsx' ||
    ext === '.mjs' ||
    ext === '.cjs' ||
    ext === '.py' ||
    ext === '.go' ||
    ext === '.java' ||
    ext === '.kt' ||
    ext === '.rs' ||
    ext === '.rb';

  if (isManifest || isSource) {
    findings.push(...scanDependenciesAndPairing(file, base, lines, isManifest));
  }

  if (isSource) {
    findings.push(...scanJwtCode(file, lines));
    findings.push(...scanTlsLibraryCode(file, ext, lines));
  }

  // Non-blocking PQC upgrade compatibility checks ("Will the fix break something?")
  findings.push(...scanEmbeddedTlsBuffers(file, baseLower, ext, lines));
  findings.push(...scanDatabaseSchemaLimits(file, baseLower, ext, lines));
  findings.push(...scanTimeT32Risks(file, baseLower, ext, content, lines));

  return findings;
}

export function scanFileEntries(entries: Iterable<FileEntry>): {
  findings: CodeFinding[];
  filesScanned: number;
} {
  const findings: CodeFinding[] = [];
  let filesScanned = 0;

  for (const entry of entries) {
    if (!shouldScanPath(entry.path)) continue;
    filesScanned++;
    findings.push(...scanFileContent(entry));
  }

  return { findings, filesScanned };
}
