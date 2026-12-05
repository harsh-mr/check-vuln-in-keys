/**
 * 100% Browser-Safe Cryptographic Paste Inspector & OpenSSH Public Key Parser.
 *
 * ZERO Node.js built-in imports (`fs`, `crypto`, `buffer`, etc.) are permitted
 * in this module so `@quantafeed/core/browser` bundles cleanly for Web & Edge.
 */

import type {
  ExposureSeverity,
  PasteInspectionResult,
  PqcVerdict,
  RemediationDiff,
  SshKeyFinding,
  SshKeySource,
  ThreatClock,
  TokenSizeHeadroom,
  TokenSizeProjection,
} from '../types.js';

// ---------------------------------------------------------------------------
// Privacy Shield Patterns
// ---------------------------------------------------------------------------

const PRIVATE_KEY_BLOCK_RE =
  /-----BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY(?:\s+BLOCK)?-----/i;

const CERT_PEM_RE =
  /-----BEGIN\s+CERTIFICATE-----([\s\S]*?)-----END\s+CERTIFICATE-----/i;

const SPKI_PEM_RE =
  /-----BEGIN\s+PUBLIC KEY-----([\s\S]*?)-----END\s+PUBLIC KEY-----/i;

const RSA_PUB_PEM_RE =
  /-----BEGIN\s+RSA PUBLIC KEY-----([\s\S]*?)-----END\s+RSA PUBLIC KEY-----/i;

const JWT_RE =
  /^(?:Bearer\s+)?([A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]*)$/;

const SSH_KEY_TYPE_PREFIXES = [
  'ssh-mldsa',
  'ssh-ed25519',
  'sk-ssh-ed25519',
  'ssh-rsa',
  'rsa-sha2-',
  'ecdsa-sha2-',
  'sk-ecdsa-sha2-',
  'ssh-dss',
];

export function hasPrivateKeyBlock(raw: string): boolean {
  return PRIVATE_KEY_BLOCK_RE.test(raw);
}

// ---------------------------------------------------------------------------
// Pure-TS Base64 / Base64URL, UTF-8, and SHA-256 (Zero Node Built-ins)
// ---------------------------------------------------------------------------

const B64_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_ALPHABET.length; i++) {
  B64_LOOKUP[B64_ALPHABET.charCodeAt(i)] = i;
}

function decodeBase64(input: string): Uint8Array | null {
  const cleaned = input.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!cleaned || cleaned.length % 4 === 1) return null;

  const padded =
    cleaned.length % 4 === 0
      ? cleaned
      : cleaned + '='.repeat(4 - (cleaned.length % 4));
  const actualPad = padded.endsWith('==') ? 2 : padded.endsWith('=') ? 1 : 0;

  // Reject misplaced '=' before the final 2 chars
  const firstEq = padded.indexOf('=');
  if (firstEq !== -1 && firstEq < padded.length - actualPad) {
    return null;
  }

  const outLen = (padded.length / 4) * 3 - actualPad;
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  for (let i = 0; i < padded.length; i += 4) {
    const c0 = padded.charCodeAt(i);
    const c1 = padded.charCodeAt(i + 1);
    const c2 = padded.charCodeAt(i + 2);
    const c3 = padded.charCodeAt(i + 3);

    const v0 = c0 < 128 ? B64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? B64_LOOKUP[c1] : -1;
    const v2 = c2 === 61 ? 0 : c2 < 128 ? B64_LOOKUP[c2] : -1;
    const v3 = c3 === 61 ? 0 : c3 < 128 ? B64_LOOKUP[c3] : -1;

    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;

    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = triple & 0xff;
  }

  return out;
}

function encodeBase64NoPad(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const b1 = i + 1 < bytes.length ? bytes[i + 1]! : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2]! : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += B64_ALPHABET[(triple >>> 18) & 0x3f];
    out += B64_ALPHABET[(triple >>> 12) & 0x3f];
    if (i + 1 < bytes.length) out += B64_ALPHABET[(triple >>> 6) & 0x3f];
    if (i + 2 < bytes.length) out += B64_ALPHABET[triple & 0x3f];
  }
  return out;
}

function decodeUtf8(bytes: Uint8Array): string {
  if (typeof TextDecoder !== 'undefined') {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += String.fromCharCode(bytes[i]!);
  }
  return out;
}

// Pure-TS FIPS 180-4 SHA-256 for OpenSSH SHA256:<fingerprint> computation
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function decodeBase64Bytes(input: string): Uint8Array | null {
  return decodeBase64(input);
}

export function encodeBase64Std(bytes: Uint8Array): string {
  const base = encodeBase64NoPad(bytes);
  const rem = base.length % 4;
  return rem === 0 ? base : base + '='.repeat(4 - rem);
}

export function encodeBase64Url(bytes: Uint8Array): string {
  return encodeBase64NoPad(bytes).replace(/\+/g, '-').replace(/\//g, '_');
}

export function encodeUtf8Bytes(text: string): Uint8Array {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(text);
  }
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    let cp = text.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (next - 0xdc00);
        i++;
      }
    }
    if (cp < 0x80) {
      out.push(cp);
    } else if (cp < 0x800) {
      out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      out.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f),
      );
    }
  }
  return new Uint8Array(out);
}

export function decodeUtf8Bytes(bytes: Uint8Array): string {
  return decodeUtf8(bytes);
}

export function sha256Hex(data: Uint8Array): string {
  const digest = sha256Bytes(data);
  let hex = '';
  for (let i = 0; i < digest.length; i++) {
    hex += digest[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

function sha256Bytes(data: Uint8Array): Uint8Array {
  const bitLenHi = Math.floor((data.length * 8) / 0x100000000);
  const bitLenLo = (data.length * 8) >>> 0;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15]!;
      const w2 = w[i - 2]!;
      const s0 =
        ((w15 >>> 7) | (w15 << 25)) ^
        ((w15 >>> 18) | (w15 << 14)) ^
        (w15 >>> 3);
      const s1 =
        ((w2 >>> 17) | (w2 << 15)) ^
        ((w2 >>> 19) | (w2 << 13)) ^
        (w2 >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 =
        ((e >>> 6) | (e << 26)) ^
        ((e >>> 11) | (e << 21)) ^
        ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 =
        ((a >>> 2) | (a << 30)) ^
        ((a >>> 13) | (a << 19)) ^
        ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

// ---------------------------------------------------------------------------
// OpenSSH Public Key Wire Parser
// ---------------------------------------------------------------------------

function readSshString(
  blob: Uint8Array,
  offset: number,
): { data: Uint8Array; next: number } | null {
  if (offset + 4 > blob.length) return null;
  const len =
    ((blob[offset]! << 24) |
      (blob[offset + 1]! << 16) |
      (blob[offset + 2]! << 8) |
      blob[offset + 3]!) >>>
    0;
  const end = offset + 4 + len;
  if (end > blob.length) return null;
  return { data: blob.subarray(offset + 4, end), next: end };
}

function unsignedIntBitLength(bytes: Uint8Array): number {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) {
    start++;
  }
  if (start >= bytes.length) return 0;
  const firstByte = bytes[start]!;
  const msb = Math.floor(Math.log2(firstByte)) + 1;
  return (bytes.length - start - 1) * 8 + msb;
}

function tokenizeSshLine(line: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  while (i < line.length) {
    while (i < line.length && /\s/.test(line[i]!)) i++;
    if (i >= line.length) break;
    let tok = '';
    let inQuotes = false;
    while (i < line.length) {
      const ch = line[i]!;
      if (ch === '"' && (i === 0 || line[i - 1] !== '\\')) {
        inQuotes = !inQuotes;
        tok += ch;
        i++;
      } else if (!inQuotes && /\s/.test(ch)) {
        break;
      } else {
        tok += ch;
        i++;
      }
    }
    if (tok) tokens.push(tok);
  }
  return tokens;
}

function isSshKeyTypeToken(token: string): boolean {
  return SSH_KEY_TYPE_PREFIXES.some((prefix) => token.startsWith(prefix));
}

export function parseSshPublicKeyLine(
  line: string,
  source: SshKeySource,
  fileLabel = 'pasted-key',
): SshKeyFinding | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;

  const tokens = tokenizeSshLine(trimmed);
  if (tokens.length < 2) return null;

  const typeIdx = tokens.findIndex((t) => isSshKeyTypeToken(t));
  if (typeIdx === -1 || typeIdx + 1 >= tokens.length) return null;

  const declaredType = tokens[typeIdx]!;
  const b64Blob = tokens[typeIdx + 1]!;
  const comment =
    typeIdx + 2 < tokens.length ? tokens.slice(typeIdx + 2).join(' ') : undefined;

  const blob = decodeBase64(b64Blob);
  if (!blob || blob.length < 8) return null;

  const firstField = readSshString(blob, 0);
  if (!firstField) return null;
  const wireType = decodeUtf8(firstField.data);
  const keyType = isSshKeyTypeToken(wireType) ? wireType : declaredType;
  const fingerprint = `SHA256:${encodeBase64NoPad(sha256Bytes(blob))}`;

  let bits: number | undefined;
  let verdict: PqcVerdict;
  let note: string;
  let remediation: RemediationDiff | undefined;

  // 1. Post-Quantum ML-DSA SSH keys (OpenSSH 10.6+ / draft PQ SSH)
  if (keyType.startsWith('ssh-mldsa87')) {
    bits = 2592 * 8;
    verdict = 'CNSA_2_READY';
    note =
      'Post-quantum ML-DSA-87 SSH key aligns with NIST FIPS 204 Level 5 and NSA CNSA 2.0 digital signature requirements.';
  } else if (
    keyType.startsWith('ssh-mldsa44') ||
    keyType.startsWith('ssh-mldsa65') ||
    keyType.startsWith('ssh-mldsa')
  ) {
    verdict = 'RFC_10024_HYBRID';
    note =
      'Post-quantum ML-DSA hybrid SSH key (OpenSSH 10.6+ ssh-mldsa44-ed25519). Combine with mlkem768x25519-sha256 KEX for end-to-end PQ SSH.';
  }
  // 2. RSA keys — extract exact modulus bit length from n MPInt
  else if (
    keyType === 'ssh-rsa' ||
    keyType === 'ssh-rsa-cert-v01@openssh.com' ||
    keyType.startsWith('rsa-sha2-')
  ) {
    let cursor = firstField.next;
    // OpenSSH cert format has a nonce string before e and n
    if (keyType.includes('-cert-v01@openssh.com')) {
      const nonce = readSshString(blob, cursor);
      if (nonce) cursor = nonce.next;
    }
    const expField = readSshString(blob, cursor);
    const modField = expField ? readSshString(blob, expField.next) : null;
    if (modField) {
      bits = unsignedIntBitLength(modField.data);
    }

    if (bits !== undefined && bits < 2048) {
      verdict = 'PP_26_4956_EXPOSED';
      note = `RSA-${bits} is critically weak classically and explicitly non-compliant with NSA PP-26-4956. Rotate immediately.`;
      remediation = {
        id: `ssh-rsa-weak-${bits}`,
        title: `Replace critically weak RSA-${bits} SSH key`,
        stack: 'OpenSSH',
        severity: 'critical',
        verdict: 'PP_26_4956_EXPOSED',
        clock: 'immediate_ecc256',
        summary: `RSA keys shorter than 2048 bits are classically breakable and fail NSA PP-26-4956. Rotate to ECDSA P-384 / RSA-4096 interim or OpenSSH 10.6 ssh-mldsa44-ed25519.`,
        nsaClause: 'NSA PP-26-4956 Action 3 (Retire Legacy & Weak Classical Keys)',
        command: 'ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384',
        after: '# OpenSSH 10.6+ PQ hybrid key:\nssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_mldsa44_ed25519',
        watchOutFor:
          'Deploy the new public key to authorized_keys / Git forges before removing the old one. Note that OpenSSH ML-DSA public keys are ~1.9–3.5 KB (vs ~80 B for Ed25519) and require OpenSSH 10.6+.',
      };
    } else if (bits !== undefined && bits < 3072) {
      verdict = 'PP_26_4956_EXPOSED';
      note = `RSA-${bits} is a legacy-only stopgap below the CNSA 1.0 3072-bit minimum flagged in NSA PP-26-4956. Plan rotation to RSA-4096 / ECDSA P-384 interim or OpenSSH 10.6 ssh-mldsa44-ed25519.`;
      remediation = {
        id: 'ssh-rsa-2048-upgrade',
        title: `Upgrade legacy RSA-${bits} SSH key to CNSA 1.0+ / PQ`,
        stack: 'OpenSSH',
        severity: 'medium',
        verdict: 'PP_26_4956_EXPOSED',
        clock: 'cnsa2_2027',
        summary:
          'RSA-2048 falls below the CNSA 1.0 3072-bit interim floor. Generate an ECDSA P-384 or RSA-4096 interim key (or ssh-mldsa44-ed25519 on OpenSSH 10.6+) and enable mlkem768x25519-sha256 KEX.',
        nsaClause: 'NSA PP-26-4956 Action 3 (CNSA 1.0 Minimum RSA-3072 / PQ Transition)',
        command: 'ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_rsa_4096',
        after:
          '# ~/.ssh/config (OpenSSH 10.0+ PQ session KEX):\nHost *\n  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com',
        watchOutFor:
          'Older YubiKey PIV firmware (< 5.7) and some TPMs cap hardware RSA keys at 2048 bits; check hardware token support before switching to RSA-4096 or use ECDSA P-384.',
      };
    } else {
      verdict = 'CNSA_1_INTERIM';
      note = `RSA-${bits ?? '3072+'} meets the NSA CNSA 1.0 interim stopgap (>= 3072 bits). Pair with OpenSSH 10.0+ mlkem768x25519-sha256 KEX and plan transition to OpenSSH 10.6 ssh-mldsa44-ed25519.`;
      remediation = {
        id: 'ssh-rsa-cnsa1-plan-pq',
        title: `Plan OpenSSH 10.6 ML-DSA transition for RSA-${bits ?? '3072+'} key`,
        stack: 'OpenSSH',
        severity: 'info',
        verdict: 'CNSA_1_INTERIM',
        clock: 'cnsa2_2027',
        summary:
          'RSA >= 3072 satisfies CNSA 1.0 interim guidance. Ensure session transport uses OpenSSH 10.0+ mlkem768x25519-sha256 and track OpenSSH 10.6 ML-DSA adoption.',
        nsaClause: 'NSA PP-26-4956 Action 2 & CNSA 2.0 2027 Transition',
        command: 'ssh -V && ssh -Q kex | grep mlkem768',
        watchOutFor:
          'Before migrating identity keys to ssh-mldsa*, confirm your target hosts, Git hosting providers, and any bastion key database columns (VARCHAR) accept ~2–3.5 KB public keys.',
      };
    }
  }
  // 3. ECDSA NIST curves
  else if (
    keyType.startsWith('ecdsa-sha2-nistp256') ||
    keyType.startsWith('sk-ecdsa-sha2-nistp256')
  ) {
    bits = 256;
    verdict = 'PP_26_4956_EXPOSED';
    note =
      '256-bit NIST P-256 ECC key explicitly flagged in NSA PP-26-4956. Rotate to ECDSA P-384 / RSA-4096 interim or OpenSSH 10.6 ssh-mldsa44-ed25519, and ensure OpenSSH 10.0+ mlkem768x25519-sha256 KEX.';
    remediation = {
      id: 'ssh-ecdsa-p256-rotate',
      title: 'Rotate 256-bit ECDSA P-256 SSH key (NSA PP-26-4956)',
      stack: 'OpenSSH',
      severity: 'high',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary:
        'NSA PP-26-4956 flags 256-bit ECC (P-256) as non-CNSA. Move immediately to ECDSA P-384 as interim stopgap or ssh-mldsa44-ed25519 on OpenSSH 10.6+.',
      nsaClause: 'NSA PP-26-4956 Action 1 & 3 (Inventory & Replace 256-bit ECC)',
      command: 'ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384',
      after: '# OpenSSH 10.6+ post-quantum hybrid:\nssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_mldsa44_ed25519',
      watchOutFor:
        'FIDO2 sk-ecdsa security keys and macOS Secure Enclave are hardware-locked to P-256; verify whether your hardware token supports P-384 PIV or wait for PQ FIDO2 tokens while prioritizing ML-KEM KEX.',
    };
  } else if (keyType.startsWith('ecdsa-sha2-nistp384')) {
    bits = 384;
    verdict = 'CNSA_1_INTERIM';
    note =
      'ECDSA NIST P-384 meets the NSA CNSA 1.0 interim stopgap. Ensure OpenSSH 10.0+ mlkem768x25519-sha256 transport KEX and plan migration to OpenSSH 10.6 ssh-mldsa44-ed25519.';
  } else if (keyType.startsWith('ecdsa-sha2-nistp521')) {
    bits = 521;
    verdict = 'CNSA_1_INTERIM';
    note =
      'ECDSA NIST P-521 exceeds the CNSA 1.0 384-bit interim floor. Pair with OpenSSH 10.0+ mlkem768x25519-sha256 KEX and track OpenSSH 10.6 ML-DSA support.';
  }
  // 4. Ed25519 / FIDO2 SK-Ed25519
  else if (
    keyType.startsWith('ssh-ed25519') ||
    keyType.startsWith('sk-ssh-ed25519')
  ) {
    bits = 256;
    verdict = 'PP_26_4956_EXPOSED';
    note =
      '256-bit Curve25519 ECC key flagged in NSA PP-26-4956. Priority 1: protect session confidentiality against Harvest-Now-Decrypt-Later with OpenSSH 10.0+ mlkem768x25519-sha256 KEX. Priority 2: migrate identity keys to OpenSSH 10.6 ssh-mldsa44-ed25519 (or CNSA 1.0 interim ecdsa-sha2-nistp384 / RSA-4096 where required).';
    remediation = {
      id: 'ssh-ed25519-pq-migration',
      title: 'Harden SSH transport (ML-KEM) & plan Ed25519 PQ key rotation',
      stack: 'OpenSSH',
      severity: 'high',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary:
        'Ed25519 uses 256-bit ECC flagged in NSA PP-26-4956. First enforce OpenSSH 10.0+ mlkem768x25519-sha256 KEX to block HNDL session decryption, then rotate keys to OpenSSH 10.6 ssh-mldsa44-ed25519 (or P-384 / RSA-4096 interim for CNSA 1.0 environments).',
      nsaClause: 'NSA PP-26-4956 Action 1 & 2 (256-bit ECC Inventory + PQ KEX)',
      before: 'ssh-keygen -t ed25519',
      after:
        '# 1) Enforce OpenSSH 10.0+ PQ KEX in ~/.ssh/config:\nHost *\n  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n\n# 2) Rotate identity key on OpenSSH 10.6+ (or CNSA 1.0 interim P-384):\nssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_mldsa44_ed25519',
      command: 'ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384',
      watchOutFor:
        'Enabling mlkem768x25519-sha256 KEX is safe if classical KEX stays as fallback. Switching identity keys to ssh-mldsa44-ed25519 grows public keys from ~80 B to ~1.9 KB—verify target sshd (>= 10.6), Git forges, and bastion DB columns first.',
    };
  }
  // 5. DSA (broken!)
  else if (keyType.startsWith('ssh-dss')) {
    const pField = readSshString(blob, firstField.next);
    bits = pField ? unsignedIntBitLength(pField.data) : 1024;
    verdict = 'PP_26_4956_EXPOSED';
    note = `DSA (${bits}-bit ssh-dss) is cryptographically broken classically, removed in OpenSSH 9.8+, and strictly prohibited by NSA PP-26-4956. Revoke and replace immediately.`;
    remediation = {
      id: 'ssh-dss-revoke',
      title: 'Revoke broken DSA (ssh-dss) SSH key immediately',
      stack: 'OpenSSH',
      severity: 'critical',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary:
        'DSA (1024-bit) provides inadequate classical security and zero post-quantum resistance. Remove from authorized_keys / GitHub immediately and generate a CNSA 1.0+ or ML-DSA key.',
      nsaClause: 'NSA PP-26-4956 Action 3 (Immediate Retirement of Deprecated DSA)',
      command: 'ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384',
      watchOutFor:
        'Confirm your replacement key works on every target host before deleting the ssh-dss entry so automated deploy scripts are not locked out.',
    };
  } else {
    verdict = 'INCONCLUSIVE';
    note = `Unrecognized OpenSSH key algorithm "${keyType}". Verify against NIST FIPS 203/204 and NSA PP-26-4956 guidance.`;
  }

  return {
    file: fileLabel,
    source,
    keyType,
    bits,
    comment,
    fingerprint,
    verdict,
    note,
    remediation,
  };
}

// ---------------------------------------------------------------------------
// Pure-TS ASN.1 DER Parser for X.509 Certificates & SPKI Public Keys
// ---------------------------------------------------------------------------

interface DerNode {
  tag: number;
  headerLen: number;
  valueStart: number;
  valueEnd: number;
  end: number;
}

function readDerNode(bytes: Uint8Array, offset: number): DerNode | null {
  if (offset >= bytes.length) return null;
  const tag = bytes[offset]!;
  let pos = offset + 1;
  if (pos >= bytes.length) return null;

  const firstLen = bytes[pos++]!;
  let length = 0;
  if ((firstLen & 0x80) === 0) {
    length = firstLen;
  } else {
    const numOctets = firstLen & 0x7f;
    if (numOctets === 0 || numOctets > 4 || pos + numOctets > bytes.length) {
      return null;
    }
    for (let i = 0; i < numOctets; i++) {
      length = (length << 8) | bytes[pos++]!;
    }
  }

  const valueStart = pos;
  const valueEnd = valueStart + length;
  if (valueEnd > bytes.length || length < 0) return null;

  return {
    tag,
    headerLen: valueStart - offset,
    valueStart,
    valueEnd,
    end: valueEnd,
  };
}

function readDerChildren(bytes: Uint8Array, parent: DerNode): DerNode[] {
  const children: DerNode[] = [];
  let cursor = parent.valueStart;
  while (cursor < parent.valueEnd) {
    const child = readDerNode(bytes, cursor);
    if (!child || child.end > parent.valueEnd) break;
    children.push(child);
    cursor = child.end;
  }
  return children;
}

function decodeDerOid(bytes: Uint8Array, node: DerNode): string | null {
  if (node.tag !== 0x06 || node.valueStart >= node.valueEnd) return null;
  const first = bytes[node.valueStart]!;
  const arcs: number[] = [Math.floor(first / 40), first % 40];
  let value = 0;
  for (let i = node.valueStart + 1; i < node.valueEnd; i++) {
    const b = bytes[i]!;
    value = value * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      arcs.push(value);
      value = 0;
    }
  }
  return arcs.join('.');
}

const KNOWN_SIG_OIDS: Record<string, string> = {
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '1.2.840.10040.4.3': 'dsa-with-sha1',
  '2.16.840.1.101.3.4.3.2': 'dsa-with-sha256',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
};

const KNOWN_CURVE_OIDS: Record<string, { name: string; bits: number }> = {
  '1.2.840.10045.3.1.7': { name: 'P-256 (secp256r1)', bits: 256 },
  '1.3.132.0.10': { name: 'secp256k1', bits: 256 },
  '1.3.132.0.34': { name: 'P-384 (secp384r1)', bits: 384 },
  '1.3.132.0.35': { name: 'P-521 (secp521r1)', bits: 521 },
  '1.3.36.3.3.2.8.1.1.7': { name: 'brainpoolP256r1', bits: 256 },
  '1.3.36.3.3.2.8.1.1.11': { name: 'brainpoolP384r1', bits: 384 },
};

const KNOWN_DN_OIDS: Record<string, string> = {
  '2.5.4.3': 'CN',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '2.5.4.6': 'C',
};

function parseDerDistinguishedName(bytes: Uint8Array, seqNode: DerNode): string {
  const parts: string[] = [];
  for (const rdnSet of readDerChildren(bytes, seqNode)) {
    for (const atvSeq of readDerChildren(bytes, rdnSet)) {
      const pair = readDerChildren(bytes, atvSeq);
      if (pair.length >= 2) {
        const oid = decodeDerOid(bytes, pair[0]!);
        const label = oid ? KNOWN_DN_OIDS[oid] : undefined;
        if (label) {
          const val = decodeUtf8(
            bytes.subarray(pair[1]!.valueStart, pair[1]!.valueEnd),
          );
          parts.push(`${label}=${val}`);
        }
      }
    }
  }
  return parts.join(', ');
}

function parseDerTime(bytes: Uint8Array, node: DerNode): string {
  const s = decodeUtf8(bytes.subarray(node.valueStart, node.valueEnd));
  if (node.tag === 0x17 && s.length >= 12) {
    // UTCTime: YYMMDDHHMMSSZ
    const yy = Number.parseInt(s.slice(0, 2), 10);
    const yyyy = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${yyyy}-${s.slice(2, 4)}-${s.slice(4, 6)}T${s.slice(6, 8)}:${s.slice(8, 10)}:${s.slice(10, 12)}Z`;
  }
  if (node.tag === 0x18 && s.length >= 14) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}T${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)}Z`;
  }
  return s;
}

interface ParsedDerKey {
  keyAlgorithm: string;
  keyBits: number;
  curve?: string;
  spkiOid?: string;
  signatureAlgorithm?: string;
  signatureOid?: string;
  subject?: string;
  issuer?: string;
  validFrom?: string;
  validTo?: string;
}

function parseRsaPublicKeyBody(
  bytes: Uint8Array,
  startOffset: number,
): number {
  const seq = readDerNode(bytes, startOffset);
  if (!seq || seq.tag !== 0x30) return 0;
  const children = readDerChildren(bytes, seq);
  if (children.length < 1 || children[0]!.tag !== 0x02) return 0;
  return unsignedIntBitLength(
    bytes.subarray(children[0]!.valueStart, children[0]!.valueEnd),
  );
}

function parseSpkiNode(bytes: Uint8Array, spkiNode: DerNode): ParsedDerKey | null {
  if (spkiNode.tag !== 0x30) return null;
  const children = readDerChildren(bytes, spkiNode);
  if (children.length < 2) return null;
  const algSeq = children[0]!;
  const bitString = children[1]!;
  if (algSeq.tag !== 0x30 || bitString.tag !== 0x03) return null;

  const algParts = readDerChildren(bytes, algSeq);
  if (algParts.length < 1) return null;
  const oid = decodeDerOid(bytes, algParts[0]!);
  if (!oid) return null;

  // Skip unused-bits leading byte inside BIT STRING
  const keyBytesStart = bitString.valueStart + 1;
  const rawKeyLen = Math.max(0, bitString.valueEnd - keyBytesStart);

  if (oid === '1.2.840.113549.1.1.1' || oid === '1.2.840.113549.1.1.10') {
    const bits = parseRsaPublicKeyBody(bytes, keyBytesStart);
    return {
      keyAlgorithm: 'RSA',
      keyBits: bits,
      spkiOid: oid,
    };
  }

  if (oid === '1.2.840.10045.2.1') {
    const paramNode = algParts.length >= 2 ? algParts[1]! : null;
    const curveOid =
      paramNode && paramNode.tag === 0x06 ? decodeDerOid(bytes, paramNode) : null;
    const curveInfo = curveOid ? KNOWN_CURVE_OIDS[curveOid] : undefined;
    if (curveInfo) {
      return { keyAlgorithm: 'EC', keyBits: curveInfo.bits, curve: curveInfo.name, spkiOid: oid };
    }

    // Explicit ECParameters (e.g. macOS LibreSSL `openssl req -newkey ec`) or an
    // unknown named curve: infer the field size from the uncompressed point
    // (0x04 || X || Y) so the key can still be graded by strength.
    const inferredBits =
      rawKeyLen > 1 && bytes[keyBytesStart] === 0x04 ? ((rawKeyLen - 1) / 2) * 8 : 0;
    const inferredName =
      inferredBits === 256 ? 'P-256' : inferredBits === 384 ? 'P-384' : inferredBits === 528 ? 'P-521' : null;
    const isExplicit = paramNode?.tag === 0x30;
    return {
      keyAlgorithm: 'EC',
      keyBits: inferredBits === 528 ? 521 : inferredBits,
      curve:
        inferredName && isExplicit
          ? `${inferredName} (explicit parameters, inferred from key size)`
          : (curveOid ?? 'unknown'),
      spkiOid: oid,
    };
  }

  if (oid === '1.3.101.112') {
    return { keyAlgorithm: 'Ed25519', keyBits: 256, curve: 'Ed25519', spkiOid: oid };
  }
  if (oid === '1.3.101.113') {
    return { keyAlgorithm: 'Ed448', keyBits: 448, curve: 'Ed448', spkiOid: oid };
  }
  if (oid === '1.3.101.110') {
    return { keyAlgorithm: 'X25519', keyBits: 256, curve: 'X25519', spkiOid: oid };
  }
  if (oid === '1.3.101.111') {
    return { keyAlgorithm: 'X448', keyBits: 448, curve: 'X448', spkiOid: oid };
  }
  if (oid === '1.2.840.10040.4.1') {
    let bits = 1024;
    if (algParts.length >= 2 && algParts[1]!.tag === 0x30) {
      const dsaParams = readDerChildren(bytes, algParts[1]!);
      if (dsaParams.length >= 1 && dsaParams[0]!.tag === 0x02) {
        bits = unsignedIntBitLength(
          bytes.subarray(dsaParams[0]!.valueStart, dsaParams[0]!.valueEnd),
        );
      }
    }
    return { keyAlgorithm: 'DSA', keyBits: bits, spkiOid: oid };
  }
  if (oid === '2.16.840.1.101.3.4.3.17') {
    return { keyAlgorithm: 'ML-DSA-44', keyBits: rawKeyLen * 8 || 10496, spkiOid: oid };
  }
  if (oid === '2.16.840.1.101.3.4.3.18') {
    return { keyAlgorithm: 'ML-DSA-65', keyBits: rawKeyLen * 8 || 15616, spkiOid: oid };
  }
  if (oid === '2.16.840.1.101.3.4.3.19') {
    return { keyAlgorithm: 'ML-DSA-87', keyBits: rawKeyLen * 8 || 20736, spkiOid: oid };
  }
  if (oid.startsWith('2.16.840.1.101.3.4.3.')) {
    return { keyAlgorithm: 'SLH-DSA', keyBits: rawKeyLen * 8, spkiOid: oid };
  }
  if (oid === '2.16.840.1.101.3.4.4.2') {
    return { keyAlgorithm: 'ML-KEM-768', keyBits: rawKeyLen * 8 || 9472, spkiOid: oid };
  }
  if (oid === '2.16.840.1.101.3.4.4.3') {
    return { keyAlgorithm: 'ML-KEM-1024', keyBits: rawKeyLen * 8 || 12544, spkiOid: oid };
  }

  return {
    keyAlgorithm: `OID ${oid}`,
    keyBits: rawKeyLen * 8,
    spkiOid: oid,
  };
}

/**
 * Pure-TS ASN.1 SubjectPublicKeyInfo (SPKI) DER decoder (browser-safe, zero Node built-ins).
 * Also returns the raw inner BIT STRING key bytes (e.g. 32-byte Ed25519 key for RFC 8463 DKIM).
 */
export function parseSpkiDerBytes(bytes: Uint8Array): {
  keyAlgorithm: string;
  keyBits: number;
  curve?: string;
  spkiOid?: string;
  rawPublicKeyBytes?: Uint8Array;
} | null {
  const root = readDerNode(bytes, 0);
  if (!root || root.tag !== 0x30) return null;
  const parsed = parseSpkiNode(bytes, root);
  if (!parsed) return null;
  const children = readDerChildren(bytes, root);
  const bitString = children[1];
  const rawPublicKeyBytes =
    bitString && bitString.tag === 0x03 && bitString.valueEnd > bitString.valueStart + 1
      ? bytes.subarray(bitString.valueStart + 1, bitString.valueEnd)
      : undefined;
  return {
    keyAlgorithm: parsed.keyAlgorithm,
    keyBits: parsed.keyBits,
    curve: parsed.curve,
    spkiOid: parsed.spkiOid,
    rawPublicKeyBytes,
  };
}

function parseX509Der(bytes: Uint8Array): ParsedDerKey | null {
  const root = readDerNode(bytes, 0);
  if (!root || root.tag !== 0x30) return null;
  const certChildren = readDerChildren(bytes, root);
  if (certChildren.length < 2) return null;

  const tbs = certChildren[0]!;
  const sigAlgNode = certChildren[1]!;
  if (tbs.tag !== 0x30) return null;

  const tbsChildren = readDerChildren(bytes, tbs);
  if (tbsChildren.length < 6) return null;

  // Version [0] EXPLICIT is optional (v1 certs omit it)
  let idx = 0;
  if (tbsChildren[0]!.tag === 0xa0) {
    idx = 1;
  }
  // serialNumber = idx, signature = idx+1, issuer = idx+2, validity = idx+3, subject = idx+4, spki = idx+5
  const issuerNode = tbsChildren[idx + 2];
  const validityNode = tbsChildren[idx + 3];
  const subjectNode = tbsChildren[idx + 4];
  const spkiNode = tbsChildren[idx + 5];
  if (!spkiNode) return null;

  const parsed = parseSpkiNode(bytes, spkiNode);
  if (!parsed) return null;

  if (sigAlgNode.tag === 0x30) {
    const sigParts = readDerChildren(bytes, sigAlgNode);
    if (sigParts.length >= 1) {
      const sigOid = decodeDerOid(bytes, sigParts[0]!);
      if (sigOid) {
        parsed.signatureOid = sigOid;
        parsed.signatureAlgorithm = KNOWN_SIG_OIDS[sigOid] ?? sigOid;
      }
    }
  }

  if (subjectNode && subjectNode.tag === 0x30) {
    parsed.subject = parseDerDistinguishedName(bytes, subjectNode);
  }
  if (issuerNode && issuerNode.tag === 0x30) {
    parsed.issuer = parseDerDistinguishedName(bytes, issuerNode);
  }
  if (validityNode && validityNode.tag === 0x30) {
    const times = readDerChildren(bytes, validityNode);
    if (times[0]) parsed.validFrom = parseDerTime(bytes, times[0]);
    if (times[1]) parsed.validTo = parseDerTime(bytes, times[1]);
  }

  return parsed;
}

function gradeParsedDerKey(
  parsed: ParsedDerKey,
  isCert: boolean,
): PasteInspectionResult {
  const details: Record<string, string> = {
    keyAlgorithm: parsed.keyAlgorithm,
  };
  if (parsed.keyBits > 0) details.keyBits = `${parsed.keyBits}`;
  if (parsed.curve) details.curve = parsed.curve;
  if (parsed.spkiOid) details.spkiOid = parsed.spkiOid;
  if (parsed.signatureAlgorithm) details.signatureAlgorithm = parsed.signatureAlgorithm;
  if (parsed.signatureOid) details.signatureOid = parsed.signatureOid;
  if (parsed.subject) details.subject = parsed.subject;
  if (parsed.issuer) details.issuer = parsed.issuer;
  if (parsed.validFrom) details.validFrom = parsed.validFrom;
  if (parsed.validTo) {
    details.validTo = parsed.validTo;
    const expMs = Date.parse(parsed.validTo);
    if (Number.isFinite(expMs) && expMs > Date.UTC(2038, 0, 19, 3, 14, 7)) {
      details.y2038Notice =
        'Expires after Jan 19, 2038 — verify 32-bit embedded/IoT clients compile with 64-bit time_t (_TIME_BITS=64) so they do not reject this certificate as expired in 1901.';
    }
  }

  const kindLabel = isCert ? 'X.509 Certificate' : 'Public Key PEM';
  const detectedType = isCert ? 'x509_cert' : 'public_key_pem';

  const hasBrokenSig =
    parsed.signatureAlgorithm === 'sha1WithRSAEncryption' ||
    parsed.signatureAlgorithm === 'md5WithRSAEncryption' ||
    parsed.signatureAlgorithm === 'ecdsa-with-SHA1' ||
    parsed.signatureAlgorithm === 'dsa-with-sha1';

  // Post-quantum algorithms
  if (
    parsed.keyAlgorithm.startsWith('ML-DSA') ||
    parsed.keyAlgorithm.startsWith('SLH-DSA') ||
    parsed.keyAlgorithm.startsWith('ML-KEM')
  ) {
    const isCnsa2Param =
      parsed.keyAlgorithm === 'ML-DSA-87' || parsed.keyAlgorithm === 'ML-KEM-1024';
    return {
      detectedType,
      blockedSensitive: false,
      verdict: 'CNSA_2_READY',
      severity: 'pass',
      clock: 'none',
      title: `${kindLabel} Uses Post-Quantum ${parsed.keyAlgorithm}`,
      summary: isCnsa2Param
        ? `Decoded locally via pure-TS ASN.1 DER parser. ${parsed.keyAlgorithm} meets NIST FIPS 203/204 and NSA CNSA 2.0 parameter requirements.`
        : `Decoded locally via pure-TS ASN.1 DER parser. ${parsed.keyAlgorithm} is a NIST FIPS 204 post-quantum algorithm (note: NSA CNSA 2.0 specifies ML-DSA-87 / ML-KEM-1024 for National Security Systems).`,
      details,
      remediations: [],
    };
  }

  // Broken signature hash or DSA
  if (hasBrokenSig || parsed.keyAlgorithm === 'DSA') {
    return {
      detectedType,
      blockedSensitive: false,
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'critical',
      clock: 'immediate_ecc256',
      title: `${kindLabel} Uses Deprecated ${parsed.keyAlgorithm === 'DSA' ? 'DSA' : parsed.signatureAlgorithm}`,
      summary: `Decoded locally via ASN.1 DER. ${parsed.keyAlgorithm === 'DSA' ? 'DSA is classically weak and deprecated.' : `Signature algorithm ${parsed.signatureAlgorithm} uses a broken digest.`} Replace immediately.`,
      details,
      remediations: [
        {
          id: 'pem-replace-deprecated',
          title: 'Re-issue certificate/key with CNSA 1.0+ or ML-DSA',
          stack: 'PKI / OpenSSL 3.5+',
          severity: 'critical',
          verdict: 'PP_26_4956_EXPOSED',
          clock: 'immediate_ecc256',
          summary:
            'Replace deprecated DSA or SHA-1/MD5 signed material immediately with ECDSA P-384 / RSA-3072+ (interim) or ML-DSA-87 (OpenSSL 3.5+ internal PKI).',
          nsaClause: 'NSA PP-26-4956 Action 3 (Retire Deprecated Algorithms)',
          command: 'openssl genpkey -algorithm ML-DSA-87 -out pq-key.pem',
          watchOutFor:
            'ML-DSA-87 certificates are ~7–10 KB each (15–25 KB full chains) and require OpenSSL 3.5+ on both peers—check embedded TLS buffer caps (MBEDTLS_SSL_IN_CONTENT_LEN) and client trust stores before rolling out.',
        },
      ],
    };
  }

  // 256-bit ECC (P-256, secp256k1, Ed25519, X25519)
  if (
    parsed.keyAlgorithm === 'Ed25519' ||
    parsed.keyAlgorithm === 'X25519' ||
    (parsed.keyAlgorithm === 'EC' && parsed.keyBits > 0 && parsed.keyBits <= 256)
  ) {
    const label = parsed.curve ? `${parsed.keyAlgorithm} (${parsed.curve})` : parsed.keyAlgorithm;
    return {
      detectedType,
      blockedSensitive: false,
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'high',
      clock: isCert ? 'pki_staged' : 'immediate_ecc256',
      title: `${kindLabel} Uses Flagged 256-bit ECC (${label})`,
      summary: isCert
        ? `Decoded locally via ASN.1 DER. 256-bit ECC (${label}) is flagged in NSA PP-26-4956. For internal PKI, rotate to ECDSA P-384 interim or OpenSSL 3.5+ ML-DSA-87; for public WebPKI leaf certs, prioritize hybrid PQ TLS 1.3 KEX (X25519MLKEM768) while tracking CA ML-DSA root availability.`
        : `Decoded locally via ASN.1 DER. 256-bit ECC (${label}) is flagged in NSA PP-26-4956. Migrate to ECDSA P-384 / RSA-4096 interim or ML-DSA-87 on OpenSSL 3.5+.`,
      details,
      remediations: [
        {
          id: 'pem-ecc256-rotate',
          title: `Migrate ${label} to ECDSA P-384 (interim) or ML-DSA-87`,
          stack: 'OpenSSL 3.5+ / PKI',
          severity: 'high',
          verdict: 'PP_26_4956_EXPOSED',
          clock: isCert ? 'pki_staged' : 'immediate_ecc256',
          summary:
            'Move off 256-bit ECC per NSA PP-26-4956. Use ECDSA P-384 for CNSA 1.0 interoperability or ML-DSA-87 for CNSA 2.0 internal PKI.',
          nsaClause: 'NSA PP-26-4956 Action 1 & 4 (256-bit ECC Inventory & PQC PKI)',
          before: 'openssl ecparam -name prime256v1 -genkey -noout -out key.pem',
          after:
            '# CNSA 1.0 interim:\nopenssl ecparam -name secp384r1 -genkey -noout -out key-p384.pem\n# CNSA 2.0 (OpenSSL 3.5+):\nopenssl genpkey -algorithm ML-DSA-87 -out key-mldsa87.pem',
          watchOutFor:
            'ECDSA P-384 is small and fast, whereas ML-DSA-87 certs grow to ~7–10 KB each (breaking <8 KB embedded TLS buffers and exceeding the 14.6 KB TCP first burst). Verify every verifying client supports OpenSSL 3.5+ before deploying ML-DSA certs.',
        },
      ],
    };
  }

  // EC P-384 / P-521 / Ed448 / X448
  if (
    parsed.keyAlgorithm === 'Ed448' ||
    parsed.keyAlgorithm === 'X448' ||
    (parsed.keyAlgorithm === 'EC' && parsed.keyBits >= 384)
  ) {
    const label = parsed.curve ?? parsed.keyAlgorithm;
    return {
      detectedType,
      blockedSensitive: false,
      verdict: 'CNSA_1_INTERIM',
      severity: 'info',
      clock: 'cnsa2_2027',
      title: `${kindLabel} Meets CNSA 1.0 Interim (${label})`,
      summary: `Decoded locally via ASN.1 DER. ${label} (${parsed.keyBits}-bit) satisfies the NSA CNSA 1.0 interim stopgap. Plan migration to FIPS 204 ML-DSA-87 for CNSA 2.0.`,
      details,
      remediations: [
        {
          id: 'pem-cnsa1-plan-mldsa',
          title: 'Plan ML-DSA-87 transition for CNSA 2.0',
          stack: 'OpenSSL 3.5+ / PKI',
          severity: 'info',
          verdict: 'CNSA_1_INTERIM',
          clock: 'cnsa2_2027',
          summary:
            'P-384 / P-521 meets CNSA 1.0 interim guidance only. Test ML-DSA-87 certificates in staging on OpenSSL 3.5+ ahead of Jan 2027.',
          nsaClause: 'NSA PP-26-4956 Action 4 (CNSA 2.0 PKI Transition)',
          command: 'openssl genpkey -algorithm ML-DSA-87 -out key-mldsa87.pem',
          watchOutFor:
            'ML-DSA-87 chains are 5–10× larger than P-384 chains (~20 KB vs ~2.5 KB). Check embedded TLS record buffers, HSM/PKCS#11 support, and DB certificate columns before cutover.',
        },
      ],
    };
  }

  // RSA
  if (parsed.keyAlgorithm === 'RSA') {
    if (parsed.keyBits > 0 && parsed.keyBits < 2048) {
      return {
        detectedType,
        blockedSensitive: false,
        verdict: 'PP_26_4956_EXPOSED',
        severity: 'critical',
        clock: 'immediate_ecc256',
        title: `${kindLabel} Uses Critically Weak RSA-${parsed.keyBits}`,
        summary: `Decoded locally via ASN.1 DER. RSA-${parsed.keyBits} is classically weak and fails NSA PP-26-4956. Rotate immediately.`,
        details,
        remediations: [
          {
            id: 'pem-rsa-weak',
            title: `Replace RSA-${parsed.keyBits} immediately`,
            stack: 'OpenSSL 3.5+ / PKI',
            severity: 'critical',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'immediate_ecc256',
            summary: 'Generate at least RSA-3072 / ECDSA P-384 interim or ML-DSA-87.',
            nsaClause: 'NSA PP-26-4956 Action 3',
            command: 'openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out key.pem',
            watchOutFor:
              'RSA-4096 TLS handshakes cost ~4–6× more server CPU than RSA-2048 and may not fit in older TPMs or YubiKey firmware < 5.7; prefer ECDSA P-384 if high handshake throughput is needed.',
          },
        ],
      };
    }
    if (parsed.keyBits > 0 && parsed.keyBits < 3072) {
      return {
        detectedType,
        blockedSensitive: false,
        verdict: 'PP_26_4956_EXPOSED',
        severity: 'medium',
        clock: isCert ? 'pki_staged' : 'cnsa2_2027',
        title: `${kindLabel} Uses Legacy RSA-${parsed.keyBits} (Below CNSA 1.0 Floor)`,
        summary: `Decoded locally via ASN.1 DER. RSA-${parsed.keyBits} is a legacy stopgap below the CNSA 1.0 3072-bit minimum. Rotate internal keys to RSA-3072+/P-384 interim or ML-DSA-87.`,
        details,
        remediations: [
          {
            id: 'pem-rsa-2048',
            title: `Upgrade RSA-${parsed.keyBits} to RSA-3072+/P-384 or ML-DSA-87`,
            stack: 'OpenSSL 3.5+ / PKI',
            severity: 'medium',
            verdict: 'PP_26_4956_EXPOSED',
            clock: isCert ? 'pki_staged' : 'cnsa2_2027',
            summary:
              'NSA PP-26-4956 notes RSA-2048 as legacy-only. Upgrade to ECDSA P-384 / RSA-4096 interim or OpenSSL 3.5+ ML-DSA-87.',
            nsaClause: 'NSA PP-26-4956 Action 3 & 4',
            before: 'openssl genrsa 2048 > key.pem',
            after: 'openssl genpkey -algorithm ML-DSA-87 -out key-mldsa87.pem',
            watchOutFor:
              'Upgrading TLS certs to RSA-4096 increases handshake CPU ~4–6× and adds ~1 KB to the cert chain; ECDSA P-384 avoids both costs while ML-DSA-87 requires OpenSSL 3.5+ on both ends.',
          },
        ],
      };
    }
    return {
      detectedType,
      blockedSensitive: false,
      verdict: 'CNSA_1_INTERIM',
      severity: 'info',
      clock: 'cnsa2_2027',
      title: `${kindLabel} Meets CNSA 1.0 Interim (RSA-${parsed.keyBits || '3072+'})`,
      summary: `Decoded locally via ASN.1 DER. RSA-${parsed.keyBits || '3072+'} satisfies the NSA CNSA 1.0 interim floor (>= 3072 bits). Plan migration to ML-DSA-87 for CNSA 2.0.`,
      details,
      remediations: [],
    };
  }

  return {
    detectedType,
    blockedSensitive: false,
    verdict: 'INCONCLUSIVE',
    severity: 'info',
    clock: 'none',
    title: `${kindLabel} Inspected (${parsed.keyAlgorithm})`,
    summary: `Decoded locally via ASN.1 DER. Algorithm ${parsed.keyAlgorithm} could not be mapped to a standard PP-26-4956 profile.`,
    details,
    remediations: [],
  };
}

// ---------------------------------------------------------------------------
// WireGuard Configuration Inspector
// ---------------------------------------------------------------------------

function isPlaceholderValue(val: string): boolean {
  const v = val.trim();
  if (!v) return true;
  if (/^<.*>$/.test(v) || /^\[.*\]$/.test(v) || /^\*+$/.test(v) || /^\.{3,}$/.test(v)) {
    return true;
  }
  if (/^(redacted|changeme|placeholder|your[_-]|xxx+|none|null)/i.test(v)) {
    return true;
  }
  return false;
}

function inspectWireGuardConfig(raw: string): PasteInspectionResult {
  const lines = raw.split(/\r?\n/);
  let currentSection: 'none' | 'interface' | 'peer' = 'none';
  let peerCount = 0;
  let peersWithPsk = 0;
  let currentPeerHasPsk = false;
  let hasRealPrivateKey = false;
  let publicKeySeen = false;

  const flushPeer = () => {
    if (currentSection === 'peer') {
      peerCount++;
      if (currentPeerHasPsk) peersWithPsk++;
    }
  };

  for (const line of lines) {
    const clean = line.split('#')[0]!.trim();
    if (!clean) continue;

    const sectionMatch = /^\[(Interface|Peer)\]$/i.exec(clean);
    if (sectionMatch) {
      flushPeer();
      currentSection = sectionMatch[1]!.toLowerCase() === 'peer' ? 'peer' : 'interface';
      currentPeerHasPsk = false;
      continue;
    }

    const kvMatch = /^([A-Za-z0-9_]+)\s*=\s*(.+)$/.exec(clean);
    if (!kvMatch) continue;
    const key = kvMatch[1]!.toLowerCase();
    const val = kvMatch[2]!.trim();

    if (key === 'privatekey' && !isPlaceholderValue(val)) {
      hasRealPrivateKey = true;
    } else if (key === 'publickey') {
      publicKeySeen = true;
    } else if (key === 'presharedkey' && val.length > 0) {
      if (currentSection === 'peer' || currentSection === 'none') {
        currentPeerHasPsk = true;
      }
    }
  }
  flushPeer();

  // Handle pasted single-peer snippet without explicit [Peer] header
  if (peerCount === 0 && publicKeySeen) {
    peerCount = 1;
    if (currentPeerHasPsk) peersWithPsk = 1;
  }

  const missingPsk = peerCount - peersWithPsk;
  const details: Record<string, string> = {
    protocol: 'WireGuard (Noise_IKpsk2 / Curve25519)',
    peersTotal: `${peerCount}`,
    peersWithPresharedKey: `${peersWithPsk}`,
    peersMissingPresharedKey: `${missingPsk}`,
  };
  if (hasRealPrivateKey) {
    details.privateKeyWarning =
      'Real PrivateKey value detected — scrubbed locally and NEVER echoed or transmitted. Remove PrivateKey lines before sharing configs.';
  }

  const privateKeyNote = hasRealPrivateKey
    ? ' Warning: a real PrivateKey line was detected in your paste — it was scrubbed locally and never transmitted; always redact PrivateKey before sharing.'
    : '';

  if (peerCount === 0) {
    return {
      detectedType: 'wireguard_conf',
      blockedSensitive: false,
      verdict: 'INCONCLUSIVE',
      severity: 'info',
      clock: 'hndl_kex',
      title: 'WireGuard [Interface] Detected — No [Peer] Blocks Found',
      summary: `Include your [Peer] blocks (with PrivateKey redacted) to verify whether every peer enforces a 256-bit symmetric PresharedKey.${privateKeyNote}`,
      details,
      remediations: [],
    };
  }

  if (missingPsk > 0) {
    return {
      detectedType: 'wireguard_conf',
      blockedSensitive: false,
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'high',
      clock: 'immediate_ecc256',
      title: `WireGuard Exposed — ${missingPsk} of ${peerCount} Peer(s) Missing PresharedKey`,
      summary: `WireGuard Noise_IKpsk2 relies solely on 256-bit Curve25519 ECDH when PresharedKey is omitted, exposing captured VPN traffic to Harvest-Now-Decrypt-Later and NSA PP-26-4956 256-bit ECC warnings. Add a unique 256-bit symmetric PresharedKey to every [Peer] block immediately.${privateKeyNote}`,
      details,
      remediations: [
        {
          id: 'wg-add-presharedkey',
          title: 'Add 256-bit symmetric PresharedKey to every WireGuard [Peer]',
          stack: 'WireGuard',
          severity: 'high',
          verdict: 'PP_26_4956_EXPOSED',
          clock: 'immediate_ecc256',
          summary:
            'Generate a fresh 256-bit symmetric key with `wg genpsk` and configure it identically on both tunnel endpoints to mix post-quantum symmetric security into WireGuard session keys (or layer Rosenpass for automated ML-KEM key rotation).',
          nsaClause: 'NSA PP-26-4956 Action 1 & 2 (Mitigate 256-bit Curve25519 HNDL)',
          command: 'wg genpsk',
          before: '[Peer]\nPublicKey = <peer-public-key>\nAllowedIPs = 10.0.0.2/32',
          after:
            '[Peer]\nPublicKey = <peer-public-key>\nPresharedKey = <output-of-wg-genpsk>\nAllowedIPs = 10.0.0.2/32',
          watchOutFor:
            'Both endpoints must apply the identical PresharedKey at the same time—updating only one side immediately drops the tunnel until the peer matches. PSK adds 0 bytes on the wire so MTU is unaffected.',
        },
      ],
    };
  }

  return {
    detectedType: 'wireguard_conf',
    blockedSensitive: false,
    verdict: 'RFC_10024_HYBRID',
    severity: 'pass',
    clock: 'none',
    title: `WireGuard Hardened — All ${peerCount} Peer(s) Use PresharedKey`,
    summary: `All ${peerCount} [Peer] block(s) configure a 256-bit symmetric PresharedKey inside WireGuard Noise_IKpsk2, providing symmetric post-quantum defense-in-depth alongside Curve25519. Rotate PSKs periodically or pair with Rosenpass (ML-KEM) for automated PQ rekeying.${privateKeyNote}`,
    details,
    remediations: [],
  };
}

// ---------------------------------------------------------------------------
// JWT Inspector & ML-DSA Token Size Headroom (Pure-TS Base64URL, Zero Buffer)
// ---------------------------------------------------------------------------

export const JWT_COOKIE_LIMIT_BYTES = 4096;
export const JWT_HEADER_LIMIT_BYTES = 8192;

const JWT_PROJECTION_SPECS: ReadonlyArray<{ algorithm: string; sigChars: number; headerDelta: number }> = [
  { algorithm: 'ES384 (P-384)', sigChars: 128, headerDelta: 0 },
  { algorithm: 'ML-DSA-44', sigChars: 3227, headerDelta: 6 },
  { algorithm: 'ML-DSA-65', sigChars: 4412, headerDelta: 6 },
  { algorithm: 'ML-DSA-87', sigChars: 6170, headerDelta: 6 },
];

/**
 * Estimates total serialized JWT byte size when migrating a token's signature
 * to ES384 or NIST FIPS 204 ML-DSA-44/65/87, compared against the 4,096 B
 * browser cookie limit (RFC 6265) and 8,192 B default HTTP header limit.
 */
export function estimateJwtTokenHeadroom(
  headerB64Len: number,
  payloadB64Len: number,
  signatureB64Len: number,
  currentAlg?: string,
): TokenSizeHeadroom {
  const headerPayloadBytes = headerB64Len + 1 + payloadB64Len; // "header.payload"
  const currentBytes = headerPayloadBytes + 1 + signatureB64Len;
  const alreadyMlDsa = Boolean(currentAlg && /^ML-?DSA/i.test(currentAlg));

  const projections: TokenSizeProjection[] = JWT_PROJECTION_SPECS.map((spec) => {
    const delta = alreadyMlDsa ? 0 : spec.headerDelta;
    const totalBytes = headerPayloadBytes + delta + 1 + spec.sigChars;
    const cookieHeadroomBytes = JWT_COOKIE_LIMIT_BYTES - totalBytes;
    const headerHeadroomBytes = JWT_HEADER_LIMIT_BYTES - totalBytes;
    return {
      algorithm: spec.algorithm,
      signatureChars: spec.sigChars,
      totalBytes,
      cookieHeadroomBytes,
      headerHeadroomBytes,
      exceedsCookieLimit: totalBytes > JWT_COOKIE_LIMIT_BYTES,
      exceedsHeaderLimit: totalBytes > JWT_HEADER_LIMIT_BYTES,
    };
  });

  const mldsa44 = projections.find((p) => p.algorithm === 'ML-DSA-44')!;
  const mldsa65 = projections.find((p) => p.algorithm === 'ML-DSA-65')!;
  const mldsa87 = projections.find((p) => p.algorithm === 'ML-DSA-87')!;

  const summary = mldsa87.exceedsHeaderLimit
    ? `Current JWT is ${currentBytes.toLocaleString('en-US')} B. Switching to ML-DSA-65 (~${mldsa65.totalBytes.toLocaleString('en-US')} B) breaks 4 KB browser cookies and ML-DSA-87 (~${mldsa87.totalBytes.toLocaleString('en-US')} B) exceeds even 8 KB default HTTP proxy headers (HTTP 400/431). Trim claims or switch to opaque session IDs.`
    : mldsa44.exceedsCookieLimit
      ? `Current JWT is ${currentBytes.toLocaleString('en-US')} B. Every ML-DSA variant (${mldsa44.totalBytes.toLocaleString('en-US')}–${mldsa87.totalBytes.toLocaleString('en-US')} B) exceeds the 4,096 B browser cookie limit, though all stay under 8 KB HTTP headers (${mldsa87.headerHeadroomBytes.toLocaleString('en-US')} B header headroom at ML-DSA-87).`
      : `Current JWT is ${currentBytes.toLocaleString('en-US')} B. ML-DSA-44 (~${mldsa44.totalBytes.toLocaleString('en-US')} B) barely fits a 4 KB cookie (${mldsa44.cookieHeadroomBytes} B left before cookie attributes), while ML-DSA-65 (~${mldsa65.totalBytes.toLocaleString('en-US')} B) and ML-DSA-87 (~${mldsa87.totalBytes.toLocaleString('en-US')} B) exceed 4 KB cookies and require Authorization headers or opaque session IDs.`;

  return {
    currentBytes,
    headerPayloadBytes,
    signatureBytes: signatureB64Len,
    cookieLimitBytes: JWT_COOKIE_LIMIT_BYTES,
    headerLimitBytes: JWT_HEADER_LIMIT_BYTES,
    projections,
    summary,
  };
}

function inspectJwt(raw: string): PasteInspectionResult | null {
  const match = JWT_RE.exec(raw.trim());
  if (!match) return null;

  const headerPart = match[1]!;
  const payloadPart = match[2]!;
  const sigPart = match[3] ?? '';

  const headerBytes = decodeBase64(headerPart);
  if (!headerBytes) return null;

  let header: Record<string, unknown>;
  try {
    const parsed = JSON.parse(decodeUtf8(headerBytes)) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    header = parsed as Record<string, unknown>;
  } catch {
    return null;
  }

  if (typeof header.alg !== 'string') return null;

  const alg = header.alg;
  const tokenHeadroom = estimateJwtTokenHeadroom(
    headerPart.length,
    payloadPart.length,
    sigPart.length,
    alg,
  );
  const mldsa44 = tokenHeadroom.projections.find((p) => p.algorithm === 'ML-DSA-44')!;
  const mldsa65 = tokenHeadroom.projections.find((p) => p.algorithm === 'ML-DSA-65')!;
  const mldsa87 = tokenHeadroom.projections.find((p) => p.algorithm === 'ML-DSA-87')!;

  const details: Record<string, string> = { alg };
  if (typeof header.typ === 'string') details.typ = header.typ;
  if (typeof header.kid === 'string') details.kid = header.kid;

  // Safely inspect standard public metadata from payload without transmitting anything
  const payloadBytes = decodeBase64(payloadPart);
  if (payloadBytes) {
    try {
      const payload = JSON.parse(decodeUtf8(payloadBytes)) as Record<string, unknown>;
      if (payload && typeof payload === 'object') {
        if (typeof payload.iss === 'string') details.iss = payload.iss;
        if (typeof payload.exp === 'number' && Number.isFinite(payload.exp)) {
          details.exp = new Date(payload.exp * 1000).toISOString();
        }
      }
    } catch {
      // Non-JSON payload is allowed by JWS
    }
  }

  details.currentTokenSize = `${tokenHeadroom.currentBytes.toLocaleString('en-US')} B (claims+header ${tokenHeadroom.headerPayloadBytes} B · sig ${tokenHeadroom.signatureBytes} B)`;
  details.projectedMlDsa44 = `~${mldsa44.totalBytes.toLocaleString('en-US')} B (${mldsa44.exceedsCookieLimit ? 'EXCEEDS 4 KB cookie' : `${mldsa44.cookieHeadroomBytes} B under 4 KB cookie`}; ${mldsa44.exceedsHeaderLimit ? 'EXCEEDS 8 KB header' : `${mldsa44.headerHeadroomBytes.toLocaleString('en-US')} B under 8 KB header`})`;
  details.projectedMlDsa65 = `~${mldsa65.totalBytes.toLocaleString('en-US')} B (${mldsa65.exceedsCookieLimit ? 'EXCEEDS 4 KB cookie' : 'fits 4 KB cookie'}; ${mldsa65.exceedsHeaderLimit ? 'EXCEEDS 8 KB header' : `${mldsa65.headerHeadroomBytes.toLocaleString('en-US')} B under 8 KB header`})`;
  details.projectedMlDsa87 = `~${mldsa87.totalBytes.toLocaleString('en-US')} B (${mldsa87.exceedsCookieLimit ? 'EXCEEDS 4 KB cookie' : 'fits 4 KB cookie'}; ${mldsa87.exceedsHeaderLimit ? 'EXCEEDS 8 KB header (HTTP 400/431 risk!)' : `${mldsa87.headerHeadroomBytes.toLocaleString('en-US')} B under 8 KB header`})`;

  const algUpper = alg.toUpperCase();

  // 1. alg: none
  if (alg.toLowerCase() === 'none') {
    return {
      detectedType: 'jwt',
      blockedSensitive: false,
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'critical',
      clock: 'immediate_ecc256',
      title: 'Unsigned JWT Detected (alg: none)',
      summary:
        'JWT specifies `alg: none`, disabling cryptographic signature verification completely. Reject unsigned tokens immediately and enforce explicit asymmetric or PQ signing algorithms.',
      details,
      tokenHeadroom,
      remediations: [
        {
          id: 'jwt-forbid-none',
          title: 'Reject alg: none and enforce strong JWT signing',
          stack: 'JWT / JOSE',
          severity: 'critical',
          verdict: 'PP_26_4956_EXPOSED',
          clock: 'immediate_ecc256',
          summary:
            'Explicitly pin allowed verification algorithms (ES384 / PS384 interim; ML-DSA when available) and never accept `none`.',
          nsaClause: 'NSA PP-26-4956 Action 3',
          before: "jwt.verify(token, key)",
          after: "jwt.verify(token, key, { algorithms: ['ES384'] })",
          watchOutFor:
            'Ensure every token issuer signs with the pinned algorithm before deploying strict verification so valid users are not logged out.',
        },
      ],
    };
  }

  // 2. Post-quantum ML-DSA JWT
  if (algUpper.startsWith('ML-DSA') || algUpper.startsWith('MLDSA')) {
    return {
      detectedType: 'jwt',
      blockedSensitive: false,
      verdict: 'CNSA_2_READY',
      severity: 'pass',
      clock: 'none',
      title: `Post-Quantum JWT Signature (${alg})`,
      summary: `JWT header specifies NIST FIPS 204 post-quantum signature algorithm ${alg}, ready for CNSA 2.0. ${tokenHeadroom.summary}`,
      details,
      tokenHeadroom,
      remediations: [],
    };
  }

  // 3. 256-bit ECC asymmetric JWTs (ES256, ES256K, EdDSA)
  if (alg === 'ES256' || alg === 'ES256K' || alg === 'EdDSA') {
    return {
      detectedType: 'jwt',
      blockedSensitive: false,
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'high',
      clock: 'immediate_ecc256',
      title: `JWT Uses 256-bit ECC Signature (${alg})`,
      summary: `JWT is signed with ${alg} (256-bit ECC), explicitly flagged in NSA PP-26-4956. Migrate signing keys to ES384 / PS384 (RSA >= 3072) as CNSA 1.0 interim stopgap and prepare JOSE ML-DSA adoption.`,
      details,
      tokenHeadroom,
      remediations: [
        {
          id: `jwt-migrate-${alg.toLowerCase()}`,
          title: `Migrate JWT signing from ${alg} to ES384 (interim) / ML-DSA`,
          stack: 'JWT / JOSE',
          severity: 'high',
          verdict: 'PP_26_4956_EXPOSED',
          clock: 'immediate_ecc256',
          summary:
            'Rotate JWT signing keys off 256-bit ECC (P-256 / Ed25519) to P-384 (ES384) or RSA-3072+ (PS384) interim, and plan JOSE ML-DSA transition.',
          nsaClause: 'NSA PP-26-4956 Action 1 & 4 (Replace 256-bit ECC Signatures)',
          before: `new SignJWT(payload).setProtectedHeader({ alg: '${alg}' }).sign(key)`,
          after: `new SignJWT(payload).setProtectedHeader({ alg: 'ES384' }).sign(p384Key)`,
          watchOutFor:
            `ES384 adds only +42 B, but moving later to ML-DSA grows this token from ${tokenHeadroom.currentBytes} B to ~${mldsa65.totalBytes.toLocaleString('en-US')} B (ML-DSA-65) or ~${mldsa87.totalBytes.toLocaleString('en-US')} B (ML-DSA-87)—overflowing 4 KB cookies${mldsa87.exceedsHeaderLimit ? ' and exceeding 8 KB HTTP headers' : ''}.`,
        },
      ],
    };
  }

  // 4. Symmetric HS256 (explicitly distinguish symmetric vs asymmetric!)
  if (alg === 'HS256') {
    details.cryptographyClass = 'Symmetric HMAC (not vulnerable to Shor ECC/RSA attack)';
    return {
      detectedType: 'jwt',
      blockedSensitive: false,
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'medium',
      clock: 'cnsa2_2027',
      title: 'JWT Uses Symmetric HS256 (Upgrade Hash to SHA-384/512)',
      summary:
        'Note: HS256 is symmetric HMAC-SHA256, NOT asymmetric 256-bit ECC — so it is not broken by Shor’s algorithm. However, NSA CNSA 2.0 / PP-26-4956 specify SHA-384 or SHA-512 (HS384/HS512 with >= 256-bit secret) for full post-quantum security margins.',
      details,
      tokenHeadroom,
      remediations: [
        {
          id: 'jwt-hs256-to-hs384',
          title: 'Upgrade symmetric HMAC JWT from HS256 to HS384 / HS512',
          stack: 'JWT / JOSE',
          severity: 'medium',
          verdict: 'PP_26_4956_EXPOSED',
          clock: 'cnsa2_2027',
          summary:
            'Upgrade HMAC digest from SHA-256 to SHA-384 or SHA-512 with a 384-bit+ shared secret to satisfy CNSA 2.0 symmetric hash requirements.',
          nsaClause: 'NSA CNSA 2.0 Symmetric Hash Floor (SHA-384 / SHA-512)',
          before: "jwt.sign(payload, secret, { algorithm: 'HS256' })",
          after: "jwt.sign(payload, secret384, { algorithm: 'HS384' })",
          watchOutFor:
            'Accept both HS256 and HS384 (keyed by kid) across all verifiers during the active token TTL window so existing user sessions do not fail immediately.',
        },
      ],
    };
  }

  if (alg === 'HS384' || alg === 'HS512') {
    details.cryptographyClass = 'Symmetric HMAC (>= 384-bit digest)';
    return {
      detectedType: 'jwt',
      blockedSensitive: false,
      verdict: 'CNSA_2_READY',
      severity: 'pass',
      clock: 'none',
      title: `Symmetric JWT Uses Quantum-Resilient ${alg}`,
      summary: `${alg} is symmetric HMAC using a >= 384-bit SHA-2 digest, immune to Shor’s algorithm and aligned with CNSA 2.0 symmetric hash guidance (ensure the shared secret has >= 256 bits of entropy).`,
      details,
      tokenHeadroom,
      remediations: [],
    };
  }

  // 5. RS256 / PS256 — RSA key size must be checked externally
  if (alg === 'RS256' || alg === 'PS256') {
    details.keySizeCheck =
      'Required — JWT header omits RSA modulus length (CNSA_1_INTERIM if >= 3072-bit; PP_26_4956_EXPOSED if < 3072-bit)';
    return {
      detectedType: 'jwt',
      blockedSensitive: false,
      verdict: 'CNSA_1_INTERIM',
      severity: 'medium',
      clock: 'cnsa2_2027',
      title: `JWT Uses ${alg} — Verify RSA Key Size (>= 3072-bit Required)`,
      summary: `JWT uses ${alg}, which does not expose the RSA modulus size in the header. It qualifies as CNSA 1.0 interim ONLY if signed with an RSA >= 3072-bit key (it is PP-26-4956 exposed if backed by RSA-2048 or smaller). Upgrade to PS384 / RS384 (>= 3072-bit) or ES384 interim and track JOSE ML-DSA.`,
      details,
      tokenHeadroom,
      remediations: [
        {
          id: `jwt-verify-${alg.toLowerCase()}`,
          title: `Verify RSA >= 3072-bit key & upgrade ${alg} to PS384 / ES384`,
          stack: 'JWT / JOSE',
          severity: 'medium',
          verdict: 'CNSA_1_INTERIM',
          clock: 'cnsa2_2027',
          summary:
            'Audit your JWKS public key modulus length (`>= 3072` bits required for CNSA 1.0 interim) and upgrade digest to SHA-384 (`PS384` or `ES384`).',
          nsaClause: 'NSA PP-26-4956 Action 3 (RSA >= 3072 Interim Floor)',
          before: `jwt.sign(payload, rsa2048Key, { algorithm: '${alg}' })`,
          after: `jwt.sign(payload, rsa4096Key, { algorithm: 'PS384' })`,
          watchOutFor:
            `Moving to RSA-4096 adds ~340 B per token and ~4–6× signing CPU; moving later to ML-DSA-65/87 pushes this token to ~${mldsa65.totalBytes.toLocaleString('en-US')}–${mldsa87.totalBytes.toLocaleString('en-US')} B (exceeding 4 KB cookies${mldsa87.exceedsHeaderLimit ? ' and 8 KB headers' : ''}).`,
        },
      ],
    };
  }

  // 6. CNSA 1.0 interim asymmetric JWTs (ES384, ES512, PS384, PS512, RS384, RS512)
  if (
    alg === 'ES384' ||
    alg === 'ES512' ||
    alg === 'PS384' ||
    alg === 'PS512' ||
    alg === 'RS384' ||
    alg === 'RS512'
  ) {
    return {
      detectedType: 'jwt',
      blockedSensitive: false,
      verdict: 'CNSA_1_INTERIM',
      severity: 'info',
      clock: 'cnsa2_2027',
      title: `JWT Meets CNSA 1.0 Interim Stopgap (${alg})`,
      summary: `${alg} satisfies the NSA CNSA 1.0 interim stopgap (ensure RSA keys are >= 3072 bits for RS384/PS384). Plan migration to FIPS 204 ML-DSA JOSE signatures ahead of CNSA 2.0.`,
      details,
      tokenHeadroom,
      remediations: [
        {
          id: 'jwt-cnsa1-plan-mldsa',
          title: 'Track JOSE ML-DSA migration for CNSA 2.0',
          stack: 'JWT / JOSE',
          severity: 'info',
          verdict: 'CNSA_1_INTERIM',
          clock: 'cnsa2_2027',
          summary:
            'Your JWT signing meets CNSA 1.0 interim guidance. Maintain key-rotation agility (kid/JWKS) to adopt ML-DSA JOSE profiles as libraries ship FIPS 204 support.',
          nsaClause: 'NSA PP-26-4956 Action 4 (Cryptographic Agility)',
          watchOutFor:
            `Switching this ${tokenHeadroom.currentBytes} B token to ML-DSA-65/87 grows it to ~${mldsa65.totalBytes.toLocaleString('en-US')}–${mldsa87.totalBytes.toLocaleString('en-US')} B—audit cookie storage (4,096 B cap) and Nginx/ALB header buffers (8 KB default) first.`,
        },
      ],
    };
  }

  return {
    detectedType: 'jwt',
    blockedSensitive: false,
    verdict: 'INCONCLUSIVE',
    severity: 'info',
    clock: 'none',
    title: `JWT Inspected (alg: ${alg})`,
    summary: `Decoded JWT header locally in-browser. Algorithm "${alg}" is non-standard; verify against NSA PP-26-4956 and NIST FIPS 204.`,
    details,
    tokenHeadroom,
    remediations: [],
  };
}

// ---------------------------------------------------------------------------
// Worst Verdict Helper (Browser-Safe)
// ---------------------------------------------------------------------------

function localVerdictRank(v: PqcVerdict): number {
  switch (v) {
    case 'CNSA_2_READY':
      return 0;
    case 'RFC_10024_HYBRID':
      return 1;
    case 'CNSA_1_INTERIM':
      return 2;
    case 'PP_26_4956_EXPOSED':
      return 3;
    case 'INCONCLUSIVE':
      return 4;
  }
}

function localWorstVerdict(verdicts: PqcVerdict[]): PqcVerdict {
  const definitive = verdicts.filter((v) => v !== 'INCONCLUSIVE');
  if (definitive.length === 0) return 'INCONCLUSIVE';
  return definitive.reduce((worst, cur) =>
    localVerdictRank(cur) > localVerdictRank(worst) ? cur : worst,
  );
}

// ---------------------------------------------------------------------------
// Main Public Inspector Entrypoint
// ---------------------------------------------------------------------------

export function inspectPastedCrypto(raw: string): PasteInspectionResult {
  // 1. CRITICAL PRIVACY SAFETY SHIELD FIRST — intercept ANY private key block!
  if (hasPrivateKeyBlock(raw)) {
    return {
      detectedType: 'private_key_blocked',
      blockedSensitive: true,
      verdict: 'INCONCLUSIVE',
      severity: 'critical',
      clock: 'none',
      title: 'Private Key Detected & Scrubbed Locally',
      summary:
        'Never paste private keys into any web tool. Your input was intercepted and discarded locally inside your browser — zero bytes were transmitted.',
      details: {},
      remediations: [],
    };
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      detectedType: 'unknown',
      blockedSensitive: false,
      verdict: 'INCONCLUSIVE',
      severity: 'info',
      clock: 'none',
      title: 'No Cryptographic Input Provided',
      summary:
        'Paste an OpenSSH public key, JWT token, X.509 certificate PEM, Public Key PEM, or WireGuard wg0.conf to inspect 100% locally in your browser.',
      details: {},
      remediations: [],
    };
  }

  // 2. X.509 Certificate PEM
  const certMatch = CERT_PEM_RE.exec(trimmed);
  if (certMatch) {
    const der = decodeBase64(certMatch[1]!);
    if (der) {
      const parsed = parseX509Der(der);
      if (parsed) {
        return gradeParsedDerKey(parsed, true);
      }
    }
    return {
      detectedType: 'x509_cert',
      blockedSensitive: false,
      verdict: 'INCONCLUSIVE',
      severity: 'info',
      clock: 'none',
      title: 'Malformed X.509 Certificate PEM',
      summary:
        'Found a CERTIFICATE PEM block, but could not parse its ASN.1 DER structure. Ensure the full PEM block was pasted.',
      details: {},
      remediations: [],
    };
  }

  // 3. SubjectPublicKeyInfo PEM or PKCS#1 RSA Public Key PEM
  const spkiMatch = SPKI_PEM_RE.exec(trimmed);
  if (spkiMatch) {
    const der = decodeBase64(spkiMatch[1]!);
    if (der) {
      const root = readDerNode(der, 0);
      const parsed = root ? parseSpkiNode(der, root) : null;
      if (parsed) {
        return gradeParsedDerKey(parsed, false);
      }
    }
    return {
      detectedType: 'public_key_pem',
      blockedSensitive: false,
      verdict: 'INCONCLUSIVE',
      severity: 'info',
      clock: 'none',
      title: 'Malformed Public Key PEM',
      summary:
        'Found a PUBLIC KEY PEM block, but could not parse its ASN.1 SubjectPublicKeyInfo structure.',
      details: {},
      remediations: [],
    };
  }

  const rsaPubMatch = RSA_PUB_PEM_RE.exec(trimmed);
  if (rsaPubMatch) {
    const der = decodeBase64(rsaPubMatch[1]!);
    if (der) {
      const bits = parseRsaPublicKeyBody(der, 0);
      if (bits > 0) {
        return gradeParsedDerKey(
          { keyAlgorithm: 'RSA', keyBits: bits, spkiOid: '1.2.840.113549.1.1.1' },
          false,
        );
      }
    }
  }

  // 4. WireGuard Configuration
  const looksLikeWireGuard =
    /^\s*\[(Interface|Peer)\]\s*$/im.test(trimmed) ||
    (/(?:^|\n)\s*PublicKey\s*=/i.test(trimmed) &&
      /(?:^|\n)\s*(?:AllowedIPs|Endpoint|PresharedKey|PersistentKeepalive|ListenPort|Address)\s*=/i.test(
        trimmed,
      ));
  if (looksLikeWireGuard) {
    return inspectWireGuardConfig(trimmed);
  }

  // 5. JWT Token
  const jwtResult = inspectJwt(trimmed);
  if (jwtResult) {
    return jwtResult;
  }

  // 6. SSH Public Key(s) (single line or multi-line authorized_keys)
  const sshFindings: SshKeyFinding[] = [];
  for (const line of trimmed.split(/\r?\n/)) {
    const parsed = parseSshPublicKeyLine(line, 'paste', 'pasted-ssh-key');
    if (parsed) sshFindings.push(parsed);
  }

  if (sshFindings.length > 0) {
    const primary = sshFindings[0]!;
    const overallVerdict = localWorstVerdict(sshFindings.map((f) => f.verdict));
    const remediations = sshFindings
      .map((f) => f.remediation)
      .filter((r): r is RemediationDiff => Boolean(r));

    const severity: ExposureSeverity =
      overallVerdict === 'CNSA_2_READY' || overallVerdict === 'RFC_10024_HYBRID'
        ? 'pass'
        : overallVerdict === 'CNSA_1_INTERIM'
          ? 'info'
          : primary.remediation?.severity ?? 'high';

    const clock: ThreatClock =
      overallVerdict === 'CNSA_2_READY' || overallVerdict === 'RFC_10024_HYBRID'
        ? 'none'
        : overallVerdict === 'CNSA_1_INTERIM'
          ? 'cnsa2_2027'
          : primary.remediation?.clock ?? 'immediate_ecc256';

    const details: Record<string, string> = {
      keyType: primary.keyType,
    };
    if (primary.bits !== undefined) details.bits = `${primary.bits}`;
    if (primary.fingerprint) details.fingerprint = primary.fingerprint;
    if (primary.comment) details.comment = primary.comment;
    if (sshFindings.length > 1) details.keysInspected = `${sshFindings.length}`;

    const title =
      sshFindings.length === 1
        ? `SSH Public Key: ${primary.keyType}${primary.bits ? ` (${primary.bits}-bit)` : ''}`
        : `${sshFindings.length} SSH Public Keys Inspected (${overallVerdict})`;

    return {
      detectedType: 'ssh_public_key',
      blockedSensitive: false,
      verdict: overallVerdict,
      severity,
      clock,
      title,
      summary: primary.note,
      details,
      remediations,
    };
  }

  // 7. Unknown input
  return {
    detectedType: 'unknown',
    blockedSensitive: false,
    verdict: 'INCONCLUSIVE',
    severity: 'info',
    clock: 'none',
    title: 'Unrecognized Cryptographic Material',
    summary:
      'Supported browser-local formats: OpenSSH public keys (ssh-ed25519, ssh-rsa, ecdsa-sha2-*, ssh-mldsa*), JWTs (eyJ...), X.509 Certificate PEMs, SPKI Public Key PEMs, and WireGuard wg0.conf files.',
    details: {},
    remediations: [],
  };
}

// ---------------------------------------------------------------------------
// Omni-Input Intent Detector (Browser-Safe)
// ---------------------------------------------------------------------------

export function detectOmniInputIntent(
  raw: string,
): 'private_key' | 'paste_crypto' | 'github_user' | 'github_repo' | 'domain' | 'empty' {
  const trimmed = raw.trim();
  if (!trimmed) return 'empty';

  if (hasPrivateKeyBlock(trimmed)) return 'private_key';

  // Crypto paste detection
  if (
    CERT_PEM_RE.test(trimmed) ||
    SPKI_PEM_RE.test(trimmed) ||
    RSA_PUB_PEM_RE.test(trimmed) ||
    /-----BEGIN\s+[A-Z0-9\s-]+-----/i.test(trimmed) ||
    JWT_RE.test(trimmed) ||
    /^\s*\[(Interface|Peer)\]\s*$/im.test(trimmed) ||
    /(?:^|\n)\s*(?:PresharedKey|PrivateKey|PublicKey)\s*=/i.test(trimmed) ||
    SSH_KEY_TYPE_PREFIXES.some((p) => trimmed.startsWith(p))
  ) {
    return 'paste_crypto';
  }

  // Multiline input with crypto markers or multiple SSH lines
  if (trimmed.includes('\n')) {
    const firstNonComment = trimmed
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l && !l.startsWith('#'));
    if (
      firstNonComment &&
      SSH_KEY_TYPE_PREFIXES.some((p) => firstNonComment.includes(p))
    ) {
      return 'paste_crypto';
    }
    return 'paste_crypto';
  }

  // GitHub @user handle
  if (/^@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/.test(trimmed)) {
    return 'github_user';
  }

  // GitHub URL forms
  const ghUrlMatch =
    /^(?:https?:\/\/)?(?:www\.)?github\.com\/([a-zA-Z0-9-]+)(?:\.keys)?(?:\/([a-zA-Z0-9_.-]+))?(?:\/.*)?$/i.exec(
      trimmed,
    );
  if (ghUrlMatch) {
    const firstSeg = ghUrlMatch[1]!;
    const secondSeg = ghUrlMatch[2];
    if (secondSeg) {
      return 'github_repo';
    }
    // Single path segment after github.com/ -> user (strip optional .keys)
    if (!/^(explore|topics|trending|settings|pricing|features|enterprise|login|signup)$/i.test(firstSeg)) {
      return 'github_user';
    }
  }

  // Bare owner/repo shorthand (GitHub owners never contain dots, distinguishing from domain.tld/path)
  if (/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,38})\/[a-zA-Z0-9_.-]+$/.test(trimmed)) {
    return 'github_repo';
  }

  return 'domain';
}
