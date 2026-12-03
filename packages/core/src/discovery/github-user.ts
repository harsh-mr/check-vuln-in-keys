/**
 * GitHub public SSH key auditor (`https://github.com/<user>.keys`).
 *
 * Self-contained OpenSSH wire-blob parser (zero circular dependency on scanners)
 * with honest NSA PP-26-4956 grading and OpenSSH 10.0+ transport guidance.
 */

import * as crypto from 'node:crypto';
import type {
  GithubUserKeysResult,
  PqcVerdict,
  RemediationDiff,
  SshKeyFinding,
} from '../types.js';
import { worstVerdict } from '../policy/nsa-pp26-4956.js';

const GITHUB_USERNAME_RE = /^[a-zA-Z0-9-]{1,39}$/;
const FETCH_TIMEOUT_MS = 4000;
const MAX_KEYS_BYTES = 256 * 1024; // 256 KB safety cap

/**
 * Normalizes and validates a GitHub username (strips leading `@` or
 * `https://github.com/` prefix and optional `.keys` suffix).
 */
export function normalizeGithubUsername(raw: string): string {
  let cleaned = raw.trim();
  cleaned = cleaned.replace(/^https?:\/\/(?:www\.)?github\.com\//i, '');
  cleaned = cleaned.replace(/^github\.com\//i, '');
  cleaned = cleaned.replace(/^@/, '');
  cleaned = cleaned.replace(/\.keys$/i, '');
  cleaned = cleaned.split('/')[0] ?? '';
  cleaned = cleaned.trim();

  if (
    !cleaned ||
    !GITHUB_USERNAME_RE.test(cleaned) ||
    cleaned.startsWith('-') ||
    cleaned.endsWith('-') ||
    cleaned.includes('--')
  ) {
    throw new Error(
      `Invalid GitHub username "${raw}". Expected 1–39 alphanumeric characters or single hyphens.`,
    );
  }
  return cleaned;
}

function readSshString(buf: Buffer, offset: number): { data: Buffer; nextOffset: number } | null {
  if (offset + 4 > buf.length) return null;
  const len = buf.readUInt32BE(offset);
  const start = offset + 4;
  const end = start + len;
  if (end > buf.length) return null;
  return { data: buf.subarray(start, end), nextOffset: end };
}

function mpintBitLength(mpint: Buffer): number {
  let i = 0;
  while (i < mpint.length && mpint[i] === 0) {
    i++;
  }
  if (i >= mpint.length) return 0;
  const firstByte = mpint[i]!;
  const leadingBits = 32 - Math.clz32(firstByte);
  return (mpint.length - i - 1) * 8 + leadingBits;
}

function computeSshFingerprint(blob: Buffer): string {
  const hash = crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
  return `SHA256:${hash}`;
}

function buildSshKeyRemediation(
  keyType: string,
  bits: number | undefined,
  verdict: PqcVerdict,
): RemediationDiff | undefined {
  if (verdict === 'CNSA_2_READY' || verdict === 'RFC_10024_HYBRID' || verdict === 'CNSA_1_INTERIM') {
    return undefined;
  }

  if (keyType === 'ssh-dss' || (keyType === 'ssh-rsa' && (bits ?? 0) < 2048)) {
    return {
      id: `github-ssh-critical-${keyType}`,
      title: `Revoke weak ${keyType}${bits ? `-${bits}` : ''} GitHub SSH key immediately`,
      stack: 'GitHub SSH Keys',
      severity: 'critical',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary:
        'DSA and RSA keys smaller than 2048 bits are classically weak and should be removed from GitHub immediately.',
      nsaClause: 'NSA PP-26-4956 Action 1 & CNSA 1.0 Baseline',
      command:
        'ssh-keygen -t rsa -b 4096 -C "your_email@example.com" && gh ssh-key add ~/.ssh/id_rsa.pub',
      docsUrl: 'https://docs.github.com/en/authentication/connecting-to-github-with-ssh',
    };
  }

  if (keyType === 'ssh-rsa') {
    return {
      id: 'github-ssh-rsa-2048',
      title: 'Rotate RSA-2048 GitHub SSH key to RSA-4096 interim or FIDO2',
      stack: 'GitHub SSH Keys',
      severity: 'medium',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'cnsa2_2027',
      summary:
        'RSA-2048 is a legacy stopgap below the CNSA 1.0 3072-bit interim floor. Upgrade client transport to OpenSSH 10.0+ (mlkem768x25519-sha256 KEX) and rotate key to RSA-4096 while awaiting GitHub ML-DSA key support.',
      nsaClause: 'NSA PP-26-4956 Action 1 & Action 4',
      command: 'ssh -V && ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_rsa_4096',
      docsUrl: 'https://www.openssh.com/pq.html',
    };
  }

  return {
    id: 'github-ssh-ecc256-inventory',
    title: 'Upgrade SSH client to OpenSSH 10.0+ for ML-KEM transport & track ML-DSA keys',
    stack: 'GitHub SSH Keys',
    severity: 'medium',
    verdict: 'PP_26_4956_EXPOSED',
    clock: 'pki_staged',
    summary:
      '256-bit ECC user keys (Ed25519 / P-256) are inventoried under NSA PP-26-4956. GitHub does not yet accept ML-DSA user keys; protect SSH sessions today with OpenSSH 10.0+ mlkem768x25519-sha256 KEX and track OpenSSH 10.6 ssh-mldsa44-ed25519.',
    nsaClause: 'NSA PP-26-4956 Action 1 (256-bit ECC Inventory)',
    before: 'KexAlgorithms curve25519-sha256',
    after: 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256',
    command: 'ssh -Q kex | grep -E "mlkem|sntrup"',
    docsUrl: 'https://www.openssh.com/pq.html',
  };
}

/**
 * Parses all OpenSSH public key lines from a `github.com/<user>.keys` response body.
 */
export function parseGithubKeyLines(body: string, keysUrl: string): SshKeyFinding[] {
  const findings: SshKeyFinding[] = [];
  const lines = body.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx++) {
    const trimmed = lines[idx]?.trim() ?? '';
    if (!trimmed || trimmed.startsWith('#')) continue;

    const parts = trimmed.split(/\s+/);
    if (parts.length < 2) continue;

    const keyType = parts[0]!;
    const base64Blob = parts[1]!;
    const comment = parts.length > 2 ? parts.slice(2).join(' ') : `key #${findings.length + 1}`;

    let blob: Buffer;
    try {
      blob = Buffer.from(base64Blob, 'base64');
      if (blob.length < 16) continue;
    } catch {
      continue;
    }

    const fingerprint = computeSshFingerprint(blob);
    let bits: number | undefined;

    if (keyType === 'ssh-rsa') {
      const t = readSshString(blob, 0);
      const e = t ? readSshString(blob, t.nextOffset) : null;
      const n = e ? readSshString(blob, e.nextOffset) : null;
      if (n) {
        bits = mpintBitLength(n.data);
      }
    } else if (keyType === 'ssh-dss') {
      const t = readSshString(blob, 0);
      const p = t ? readSshString(blob, t.nextOffset) : null;
      bits = p ? mpintBitLength(p.data) : 1024;
    } else if (keyType.includes('nistp256') || keyType.includes('ed25519')) {
      bits = 256;
    } else if (keyType.includes('nistp384')) {
      bits = 384;
    } else if (keyType.includes('nistp521')) {
      bits = 521;
    }

    let verdict: PqcVerdict;
    let note: string;

    if (keyType.startsWith('ssh-mldsa65') || keyType.startsWith('ssh-mldsa87')) {
      verdict = 'CNSA_2_READY';
      note = 'Post-quantum ML-DSA SSH key — aligned with CNSA 2.0 quantum-resistant authentication.';
    } else if (keyType.startsWith('ssh-mldsa')) {
      verdict = 'RFC_10024_HYBRID';
      note = 'Post-quantum hybrid ML-DSA SSH key (OpenSSH 10.6+) — quantum-resistant user authentication.';
    } else if (keyType === 'ssh-dss') {
      verdict = 'PP_26_4956_EXPOSED';
      note = 'Critical: Deprecated DSA (1024-bit) key — classically weak and disallowed. Revoke immediately.';
    } else if (keyType === 'ssh-rsa') {
      if ((bits ?? 0) < 2048) {
        verdict = 'PP_26_4956_EXPOSED';
        note = `Critical: RSA-${bits ?? 'unknown'} key is below the 2048-bit classical safety floor. Revoke immediately.`;
      } else if ((bits ?? 0) < 3072) {
        verdict = 'PP_26_4956_EXPOSED';
        note = `RSA-${bits} legacy stopgap — below NSA CNSA 1.0 3072-bit interim floor. Rotate to RSA-3072/4096 while awaiting GitHub ML-DSA key support.`;
      } else {
        verdict = 'CNSA_1_INTERIM';
        note = `RSA-${bits} meets NSA CNSA 1.0 3072-bit interim floor while GitHub awaits ML-DSA SSH key support. Pair with OpenSSH 10.0+ mlkem768x25519-sha256 transport KEX.`;
      }
    } else if (keyType.includes('nistp384') || keyType.includes('nistp521')) {
      verdict = 'CNSA_1_INTERIM';
      note = `ECDSA P-${bits} meets NSA CNSA 1.0 interim floor (>= 384-bit ECC) while GitHub awaits ML-DSA key support.`;
    } else if (keyType.includes('ed25519') || keyType.includes('nistp256')) {
      verdict = 'PP_26_4956_EXPOSED';
      note =
        '256-bit ECC key inventoried under NSA PP-26-4956. Note: GitHub does not yet support ML-DSA user keys — protect transport today via OpenSSH 10.0+ (mlkem768x25519-sha256 KEX) and track OpenSSH 10.6 ssh-mldsa44-ed25519.';
    } else {
      verdict = 'INCONCLUSIVE';
      note = `Unrecognized SSH key type (${keyType}).`;
    }

    findings.push({
      file: keysUrl,
      source: 'github_keys',
      keyType,
      bits,
      comment,
      fingerprint,
      verdict,
      note,
      remediation: buildSshKeyRemediation(keyType, bits, verdict),
    });
  }

  return findings;
}

/**
 * Fetches and audits a GitHub user's public SSH keys from `https://github.com/<user>.keys`.
 */
export async function scanGithubUserKeys(username: string): Promise<GithubUserKeysResult> {
  const cleanUser = normalizeGithubUsername(username);
  const profileUrl = `https://github.com/${cleanUser}`;
  const keysUrl = `https://github.com/${cleanUser}.keys`;
  const fetchedAt = new Date().toISOString();

  const res = await fetch(keysUrl, {
    headers: {
      Accept: 'text/plain',
      'User-Agent': 'quantafeed/0.1.0 (+https://github.com/harsh-mr/check-vuln-in-keys)',
    },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });

  if (res.status === 404) {
    throw new Error(`GitHub user "@${cleanUser}" was not found.`);
  }
  if (!res.ok) {
    throw new Error(`Failed to fetch ${keysUrl} (HTTP ${res.status}).`);
  }

  const rawText = (await res.text()).slice(0, MAX_KEYS_BYTES);
  const keys = parseGithubKeyLines(rawText, keysUrl);

  if (keys.length === 0) {
    return {
      username: cleanUser,
      profileUrl,
      keysUrl,
      fetchedAt,
      keys: [],
      verdict: 'INCONCLUSIVE',
      summary: `No public SSH keys are published at ${keysUrl}.`,
    };
  }

  const overall = worstVerdict(keys.map((k) => k.verdict));
  const exposedCount = keys.filter((k) => k.verdict === 'PP_26_4956_EXPOSED').length;
  const interimCount = keys.filter((k) => k.verdict === 'CNSA_1_INTERIM').length;

  let summary: string;
  if (overall === 'CNSA_2_READY' || overall === 'RFC_10024_HYBRID') {
    summary = `Audited ${keys.length} GitHub SSH key(s) for @${cleanUser}: post-quantum ML-DSA key support detected.`;
  } else if (exposedCount > 0) {
    summary = `Audited ${keys.length} GitHub SSH key(s) for @${cleanUser}: ${exposedCount} flagged under NSA PP-26-4956 (256-bit ECC / legacy RSA). Use OpenSSH 10.0+ mlkem768x25519-sha256 transport KEX while GitHub adds ML-DSA user key support.`;
  } else if (interimCount > 0) {
    summary = `Audited ${keys.length} GitHub SSH key(s) for @${cleanUser}: all keys meet the CNSA 1.0 interim floor (RSA >= 3072 or P-384+).`;
  } else {
    summary = `Audited ${keys.length} GitHub SSH key(s) for @${cleanUser}.`;
  }

  return {
    username: cleanUser,
    profileUrl,
    keysUrl,
    fetchedAt,
    keys,
    verdict: overall,
    summary,
  };
}
