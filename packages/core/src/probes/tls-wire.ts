import crypto from 'node:crypto';
import net from 'node:net';
import type {
  ExposureSeverity,
  NamedGroupInfo,
  PqcVerdict,
  TlsEndpointResult,
  TlsEndpointRole,
  TlsErrorCode,
  TlsWireTrace,
} from '../types.js';
import {
  buildTlsRemediations,
  detectCdnProvider,
  isCriticallyWeakCert,
} from '../policy/nsa-pp26-4956.js';
import { SsrfBlockedError, normalizeDomainInput, validatePublicHostname } from './ssrf-guard.js';
import { probeTlsCertChain } from './tls-cert.js';

// ---------------------------------------------------------------------------
// IANA TLS Supported Groups (RFC 8446 + RFC 10024 + CNSA 2.0 + Draft Kyber)
// ---------------------------------------------------------------------------

export const GROUP_SECP256R1 = 0x0017;
export const GROUP_SECP384R1 = 0x0018;
export const GROUP_SECP521R1 = 0x0019;
export const GROUP_X25519 = 0x001d;
export const GROUP_X448 = 0x001e;
export const GROUP_FFDHE2048 = 0x0100;
export const GROUP_FFDHE3072 = 0x0101;
export const GROUP_FFDHE4096 = 0x0102;
export const GROUP_MLKEM512 = 0x0200;
export const GROUP_MLKEM768 = 0x0201;
export const GROUP_MLKEM1024 = 0x0202;
export const GROUP_SECP256R1_MLKEM768 = 0x11eb;
export const GROUP_X25519_MLKEM768 = 0x11ec;
export const GROUP_SECP384R1_MLKEM1024 = 0x11ed;
export const GROUP_X25519_KYBER768_DRAFT00 = 0x6399;

export const NAMED_GROUPS: Record<number, NamedGroupInfo> = {
  [GROUP_MLKEM1024]: {
    id: GROUP_MLKEM1024,
    hex: '0x0202',
    name: 'MLKEM1024',
    category: 'cnsa2_pure',
    pqc: true,
  },
  [GROUP_MLKEM768]: {
    id: GROUP_MLKEM768,
    hex: '0x0201',
    name: 'MLKEM768',
    category: 'rfc10024_hybrid',
    pqc: true,
  },
  [GROUP_MLKEM512]: {
    id: GROUP_MLKEM512,
    hex: '0x0200',
    name: 'MLKEM512',
    category: 'rfc10024_hybrid',
    pqc: true,
  },
  [GROUP_SECP384R1_MLKEM1024]: {
    id: GROUP_SECP384R1_MLKEM1024,
    hex: '0x11ed',
    name: 'SecP384r1MLKEM1024',
    category: 'cnsa2_hybrid',
    pqc: true,
  },
  [GROUP_X25519_MLKEM768]: {
    id: GROUP_X25519_MLKEM768,
    hex: '0x11ec',
    name: 'X25519MLKEM768',
    category: 'rfc10024_hybrid',
    pqc: true,
  },
  [GROUP_SECP256R1_MLKEM768]: {
    id: GROUP_SECP256R1_MLKEM768,
    hex: '0x11eb',
    name: 'SecP256r1MLKEM768',
    category: 'rfc10024_hybrid',
    pqc: true,
  },
  [GROUP_X25519_KYBER768_DRAFT00]: {
    id: GROUP_X25519_KYBER768_DRAFT00,
    hex: '0x6399',
    name: 'X25519Kyber768Draft00',
    category: 'deprecated_draft',
    pqc: true,
  },
  [GROUP_SECP384R1]: {
    id: GROUP_SECP384R1,
    hex: '0x0018',
    name: 'secp384r1',
    category: 'cnsa1_interim',
    pqc: false,
  },
  [GROUP_SECP521R1]: {
    id: GROUP_SECP521R1,
    hex: '0x0019',
    name: 'secp521r1',
    category: 'cnsa1_interim',
    pqc: false,
  },
  [GROUP_X448]: {
    id: GROUP_X448,
    hex: '0x001e',
    name: 'X448',
    category: 'cnsa1_interim',
    pqc: false,
  },
  [GROUP_X25519]: {
    id: GROUP_X25519,
    hex: '0x001d',
    name: 'X25519',
    category: 'ecc256_flagged',
    pqc: false,
  },
  [GROUP_SECP256R1]: {
    id: GROUP_SECP256R1,
    hex: '0x0017',
    name: 'secp256r1',
    category: 'ecc256_flagged',
    pqc: false,
  },
  [GROUP_FFDHE2048]: {
    id: GROUP_FFDHE2048,
    hex: '0x0100',
    name: 'ffdhe2048',
    category: 'weak_dh',
    pqc: false,
  },
  [GROUP_FFDHE3072]: {
    id: GROUP_FFDHE3072,
    hex: '0x0101',
    name: 'ffdhe3072',
    category: 'cnsa1_interim',
    pqc: false,
  },
  [GROUP_FFDHE4096]: {
    id: GROUP_FFDHE4096,
    hex: '0x0102',
    name: 'ffdhe4096',
    category: 'cnsa1_interim',
    pqc: false,
  },
};

export function getNamedGroupInfo(id: number): NamedGroupInfo {
  const known = NAMED_GROUPS[id];
  if (known) return known;
  const hex = `0x${id.toString(16).padStart(4, '0')}`;
  return {
    id,
    hex,
    name: `UNKNOWN_${hex}`,
    category: 'unknown',
    pqc: false,
  };
}

// ---------------------------------------------------------------------------
// Cipher Suites & RFC 8446 HelloRetryRequest Magic
// ---------------------------------------------------------------------------

const TLS13_CIPHER_SUITES = [
  0x1302, // TLS_AES_256_GCM_SHA384
  0x1301, // TLS_AES_128_GCM_SHA256
  0x1303, // TLS_CHACHA20_POLY1305_SHA256
];

const TLS12_MODERN_SUITES = [
  0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
  0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
  0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
  0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
];

const TLS12_WEAK_SUITES = [
  0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256 (no PFS)
  0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384 (no PFS)
  0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA (no PFS + CBC + SHA1)
  0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA (no PFS + CBC + SHA1)
  0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA (Sweet32 + no PFS)
  0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (CBC + SHA1)
  0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA (CBC + SHA1)
  0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA (CBC + SHA1)
  0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA (CBC + SHA1)
];

const WEAK_CIPHER_SET = new Set<number>(TLS12_WEAK_SUITES);

const CIPHER_SUITE_NAMES: Record<number, string> = {
  0x1301: 'TLS_AES_128_GCM_SHA256',
  0x1302: 'TLS_AES_256_GCM_SHA384',
  0x1303: 'TLS_CHACHA20_POLY1305_SHA256',
  0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  0xcca8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  0xcca9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
  0x009c: 'TLS_RSA_WITH_AES_128_GCM_SHA256',
  0x009d: 'TLS_RSA_WITH_AES_256_GCM_SHA384',
  0x0035: 'TLS_RSA_WITH_AES_256_CBC_SHA',
  0x002f: 'TLS_RSA_WITH_AES_128_CBC_SHA',
  0x000a: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
  0xc013: 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA',
  0xc014: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',
  0xc009: 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA',
  0xc00a: 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA',
};

function cipherSuiteName(id: number): string {
  return CIPHER_SUITE_NAMES[id] ?? `0x${id.toString(16).padStart(4, '0')}`;
}

/**
 * RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic server_random.
 */
export const HRR_MAGIC_RANDOM = Buffer.from(
  'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c',
  'hex',
);

const SIGNATURE_ALGORITHMS = [
  0x0403, // ecdsa_secp256r1_sha256
  0x0503, // ecdsa_secp384r1_sha384
  0x0603, // ecdsa_secp521r1_sha512
  0x0804, // rsa_pss_rsae_sha256
  0x0805, // rsa_pss_rsae_sha384
  0x0806, // rsa_pss_rsae_sha512
  0x0807, // ed25519
  0x0401, // rsa_pkcs1_sha256
  0x0501, // rsa_pkcs1_sha384
  0x0601, // rsa_pkcs1_sha512
];

// ---------------------------------------------------------------------------
// FIPS 203 ML-KEM & Classical On-Curve Key Share Material (Initialized Once)
// ---------------------------------------------------------------------------

const MLKEM_Q = 3329;

/**
 * Generates a FIPS 203 §7.2-valid ML-KEM encapsulation key (`ek = ByteEncode_12(t_hat) || rho`).
 * Every 12-bit coefficient is strictly `< 3329` so strict BoringSSL / OpenSSL 3.5 / Go 1.24 /
 * aws-lc FIPS 203 modulus checks pass without `illegal_parameter`.
 *
 * Uses native Node crypto ML-KEM keygen when available, falling back cleanly to pure-TS
 * FIPS 203 `ByteEncode_12`.
 */
export function generateValidMlkemEk(variant: 'ml-kem-768' | 'ml-kem-1024'): Buffer {
  const expectedLen = variant === 'ml-kem-768' ? 1184 : 1568;
  const k = variant === 'ml-kem-768' ? 3 : 4;

  // Attempt native OpenSSL 3.5 / Node keygen if exposed by the runtime
  try {
    const gen = crypto.generateKeyPairSync as unknown as (
      type: string,
    ) => { publicKey: crypto.KeyObject };
    const { publicKey } = gen(variant);
    const spki = publicKey.export({ type: 'spki', format: 'der' });
    if (Buffer.isBuffer(spki) && spki.length >= expectedLen) {
      return Buffer.from(spki.subarray(spki.length - expectedLen));
    }
  } catch {
    // Node 22.x does not yet expose 'ml-kem-*' in generateKeyPairSync; use pure-TS FIPS 203 ByteEncode_12
  }

  const out = Buffer.allocUnsafe(expectedLen);
  const numPairs = (k * 256) / 2; // 384 pairs for ML-KEM-768 (1152B), 512 pairs for ML-KEM-1024 (1536B)
  let offset = 0;

  for (let i = 0; i < numPairs; i++) {
    const c0 = crypto.randomInt(0, MLKEM_Q);
    const c1 = crypto.randomInt(0, MLKEM_Q);
    out[offset++] = c0 & 0xff;
    out[offset++] = ((c0 >> 8) & 0x0f) | ((c1 & 0x0f) << 4);
    out[offset++] = (c1 >> 4) & 0xff;
  }

  // Append 32-byte public seed rho
  crypto.randomBytes(32).copy(out, offset);
  return out;
}

interface ProbeKeyMaterial {
  mlkem768: Buffer; // 1184B
  mlkem1024: Buffer; // 1568B
  x25519: Buffer; // 32B
  p256: Buffer; // 65B uncompressed
  p384: Buffer; // 97B uncompressed
}

let cachedKeys: ProbeKeyMaterial | null = null;

function getProbeKeyMaterial(): ProbeKeyMaterial {
  if (cachedKeys) return cachedKeys;

  const mlkem768 = generateValidMlkemEk('ml-kem-768');
  const mlkem1024 = generateValidMlkemEk('ml-kem-1024');

  const x25519Pair = crypto.generateKeyPairSync('x25519');
  const x25519Spki = x25519Pair.publicKey.export({ type: 'spki', format: 'der' });
  const x25519 = Buffer.from(x25519Spki.subarray(x25519Spki.length - 32));

  const ecdh256 = crypto.createECDH('prime256v1');
  ecdh256.generateKeys();
  const p256 = ecdh256.getPublicKey(undefined, 'uncompressed');

  const ecdh384 = crypto.createECDH('secp384r1');
  ecdh384.generateKeys();
  const p384 = ecdh384.getPublicKey(undefined, 'uncompressed');

  cachedKeys = { mlkem768, mlkem1024, x25519, p256, p384 };
  return cachedKeys;
}

/**
 * Returns the exact RFC 8446 / RFC 10024 key_exchange payload for a given NamedGroup ID.
 */
export function buildKeySharePayload(groupId: number): Buffer | null {
  const keys = getProbeKeyMaterial();
  switch (groupId) {
    case GROUP_X25519_MLKEM768:
      // RFC 10024: ML-KEM-768 (1184B) || X25519 (32B) = 1216B
      return Buffer.concat([keys.mlkem768, keys.x25519]);
    case GROUP_SECP256R1_MLKEM768:
      // RFC 10024: P-256 (65B) || ML-KEM-768 (1184B) = 1249B
      return Buffer.concat([keys.p256, keys.mlkem768]);
    case GROUP_SECP384R1_MLKEM1024:
      // RFC 10024: P-384 (97B) || ML-KEM-1024 (1568B) = 1665B
      return Buffer.concat([keys.p384, keys.mlkem1024]);
    case GROUP_MLKEM1024:
      return keys.mlkem1024;
    case GROUP_MLKEM768:
      return keys.mlkem768;
    case GROUP_X25519_KYBER768_DRAFT00:
      // Pre-FIPS draft: X25519 (32B) || Kyber768 (1184B) = 1216B
      return Buffer.concat([keys.x25519, keys.mlkem768]);
    case GROUP_X25519:
      return keys.x25519;
    case GROUP_SECP256R1:
      return keys.p256;
    case GROUP_SECP384R1:
      return keys.p384;
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// Pure-TS TLS 1.3 / 1.2 ClientHello Builder & ServerHello / HRR Parser
// ---------------------------------------------------------------------------

function encodeU16(val: number): Buffer {
  const b = Buffer.allocUnsafe(2);
  b.writeUInt16BE(val, 0);
  return b;
}

function encodeExtension(type: number, data: Buffer): Buffer {
  const header = Buffer.allocUnsafe(4);
  header.writeUInt16BE(type, 0);
  header.writeUInt16BE(data.length, 2);
  return Buffer.concat([header, data]);
}

export interface ClientHelloOptions {
  host: string;
  supportedGroups: number[];
  /** Group IDs for which key_share entries are included. Pass `[]` for empty key_share (HRR probe). Omit to skip key_share extension (TLS 1.2). */
  keyShareGroups?: number[];
  /** TLS versions advertised in `supported_versions` (e.g. `[0x0304]`). Omit for pure TLS 1.2 ClientHello. */
  supportedVersions?: number[];
  cipherSuites?: number[];
}

/**
 * Constructs a complete RFC 8446 / RFC 10024 TLS ClientHello record ready to write
 * directly to a TCP socket.
 */
export function buildClientHello(opts: ClientHelloOptions): Buffer {
  const extensions: Buffer[] = [];

  // 0x0000 server_name (SNI) — only for hostnames, not raw IP literals
  if (opts.host && net.isIP(opts.host) === 0) {
    const nameBytes = Buffer.from(opts.host, 'ascii');
    const sniEntry = Buffer.concat([Buffer.from([0x00]), encodeU16(nameBytes.length), nameBytes]);
    const sniData = Buffer.concat([encodeU16(sniEntry.length), sniEntry]);
    extensions.push(encodeExtension(0x0000, sniData));
  }

  // 0x000a supported_groups
  if (opts.supportedGroups.length > 0) {
    const listBuf = Buffer.allocUnsafe(2 + opts.supportedGroups.length * 2);
    listBuf.writeUInt16BE(opts.supportedGroups.length * 2, 0);
    for (let i = 0; i < opts.supportedGroups.length; i++) {
      listBuf.writeUInt16BE(opts.supportedGroups[i]!, 2 + i * 2);
    }
    extensions.push(encodeExtension(0x000a, listBuf));
  }

  // 0x000b ec_point_formats (uncompressed) — needed for TLS 1.2 interoperability
  extensions.push(encodeExtension(0x000b, Buffer.from([0x01, 0x00])));

  // 0x000d signature_algorithms
  const sigBuf = Buffer.allocUnsafe(2 + SIGNATURE_ALGORITHMS.length * 2);
  sigBuf.writeUInt16BE(SIGNATURE_ALGORITHMS.length * 2, 0);
  for (let i = 0; i < SIGNATURE_ALGORITHMS.length; i++) {
    sigBuf.writeUInt16BE(SIGNATURE_ALGORITHMS[i]!, 2 + i * 2);
  }
  extensions.push(encodeExtension(0x000d, sigBuf));

  // 0x002b supported_versions (TLS 1.3)
  if (opts.supportedVersions && opts.supportedVersions.length > 0) {
    const verBuf = Buffer.allocUnsafe(1 + opts.supportedVersions.length * 2);
    verBuf[0] = opts.supportedVersions.length * 2;
    for (let i = 0; i < opts.supportedVersions.length; i++) {
      verBuf.writeUInt16BE(opts.supportedVersions[i]!, 1 + i * 2);
    }
    extensions.push(encodeExtension(0x002b, verBuf));
  }

  // 0x002d psk_key_exchange_modes (psk_dhe_ke) for TLS 1.3
  if (opts.supportedVersions?.includes(0x0304)) {
    extensions.push(encodeExtension(0x002d, Buffer.from([0x01, 0x01])));
  }

  // 0x0033 key_share (RFC 8446 §4.2.8 / RFC 10024)
  if (opts.keyShareGroups !== undefined) {
    const shareEntries: Buffer[] = [];
    for (const gid of opts.keyShareGroups) {
      const payload = buildKeySharePayload(gid);
      if (!payload) continue;
      shareEntries.push(Buffer.concat([encodeU16(gid), encodeU16(payload.length), payload]));
    }
    const allShares = Buffer.concat(shareEntries);
    const ksData = Buffer.concat([encodeU16(allShares.length), allShares]);
    extensions.push(encodeExtension(0x0033, ksData));
  }

  const extConcat = Buffer.concat(extensions);
  const cipherSuites = opts.cipherSuites ?? TLS13_CIPHER_SUITES;
  const suitesBuf = Buffer.allocUnsafe(2 + cipherSuites.length * 2);
  suitesBuf.writeUInt16BE(cipherSuites.length * 2, 0);
  for (let i = 0; i < cipherSuites.length; i++) {
    suitesBuf.writeUInt16BE(cipherSuites[i]!, 2 + i * 2);
  }

  const clientRandom = crypto.randomBytes(32);
  // RFC 8446 Appendix D.4: 32-byte legacy_session_id for middlebox compatibility
  const legacySessionId = crypto.randomBytes(32);

  const clientHelloBody = Buffer.concat([
    Buffer.from([0x03, 0x03]), // legacy_version = TLS 1.2
    clientRandom,
    Buffer.from([legacySessionId.length]),
    legacySessionId,
    suitesBuf,
    Buffer.from([0x01, 0x00]), // legacy_compression_methods = [null]
    encodeU16(extConcat.length),
    extConcat,
  ]);

  // Handshake header: type=0x01 (ClientHello), uint24 length
  const hsHeader = Buffer.allocUnsafe(4);
  hsHeader[0] = 0x01;
  hsHeader[1] = (clientHelloBody.length >> 16) & 0xff;
  hsHeader[2] = (clientHelloBody.length >> 8) & 0xff;
  hsHeader[3] = clientHelloBody.length & 0xff;

  const handshakeMsg = Buffer.concat([hsHeader, clientHelloBody]);

  // TLS Plaintext Record header: contentType=0x16 (Handshake), legacy_record_version=0x0301
  const recordHeader = Buffer.allocUnsafe(5);
  recordHeader[0] = 0x16;
  recordHeader[1] = 0x03;
  recordHeader[2] = 0x01;
  recordHeader.writeUInt16BE(handshakeMsg.length, 3);

  return Buffer.concat([recordHeader, handshakeMsg]);
}

export interface ParsedServerHello {
  kind: 'server_hello' | 'alert' | 'incomplete' | 'invalid';
  isHrr?: boolean;
  negotiatedVersion?: string;
  cipherSuiteId?: number;
  cipherSuiteName?: string;
  selectedGroupId?: number;
  selectedGroup?: NamedGroupInfo;
  alertLevel?: number;
  alertDescription?: number;
  error?: string;
}

function versionCodeToString(ver: number): string {
  switch (ver) {
    case 0x0304:
      return 'TLSv1.3';
    case 0x0303:
      return 'TLSv1.2';
    case 0x0302:
      return 'TLSv1.1';
    case 0x0301:
      return 'TLSv1.0';
    default:
      return `0x${ver.toString(16).padStart(4, '0')}`;
  }
}

/**
 * Parses one or more TLS records from `buf` to extract a `ServerHello`,
 * `HelloRetryRequest`, or TLS `Alert`. Returns `{ kind: 'incomplete' }` if more
 * TCP bytes are needed.
 */
export function parseServerHelloRecord(buf: Buffer): ParsedServerHello {
  if (buf.length < 5) {
    return { kind: 'incomplete' };
  }

  const contentType = buf[0]!;
  const recordLen = buf.readUInt16BE(3);

  // TLS Alert record (0x15)
  if (contentType === 0x15) {
    if (buf.length < 5 + recordLen) return { kind: 'incomplete' };
    if (recordLen < 2) {
      return { kind: 'invalid', error: 'Malformed TLS alert record' };
    }
    return {
      kind: 'alert',
      alertLevel: buf[5],
      alertDescription: buf[6],
    };
  }

  // Must be Handshake record (0x16)
  if (contentType !== 0x16) {
    return {
      kind: 'invalid',
      error: `Unexpected TLS record contentType 0x${contentType.toString(16).padStart(2, '0')}`,
    };
  }

  // Reassemble fragmented Handshake records if the ServerHello spans multiple TLS records
  const handshakeChunks: Buffer[] = [];
  let offset = 0;
  let handshakeTotalNeeded = -1;
  let accumulated = 0;

  while (offset + 5 <= buf.length) {
    const recType = buf[offset]!;
    const recLen = buf.readUInt16BE(offset + 3);
    if (recType !== 0x16) break;
    if (offset + 5 + recLen > buf.length) {
      return { kind: 'incomplete' };
    }
    const payload = buf.subarray(offset + 5, offset + 5 + recLen);
    handshakeChunks.push(payload);
    accumulated += payload.length;
    offset += 5 + recLen;

    if (handshakeTotalNeeded === -1 && accumulated >= 4) {
      const mergedHead = Buffer.concat(handshakeChunks);
      const hsLen = (mergedHead[1]! << 16) | (mergedHead[2]! << 8) | mergedHead[3]!;
      handshakeTotalNeeded = 4 + hsLen;
    }

    if (handshakeTotalNeeded !== -1 && accumulated >= handshakeTotalNeeded) {
      break;
    }
  }

  if (handshakeTotalNeeded === -1 || accumulated < handshakeTotalNeeded) {
    return { kind: 'incomplete' };
  }

  const hs = Buffer.concat(handshakeChunks);
  const hsType = hs[0]!;
  if (hsType !== 0x02) {
    return {
      kind: 'invalid',
      error: `Expected ServerHello (0x02), received handshake type 0x${hsType.toString(16)}`,
    };
  }

  const bodyEnd = handshakeTotalNeeded;
  let pos = 4;

  // Minimum ServerHello: version(2) + random(32) + session_id_len(1) + cipher(2) + comp(1) = 38
  if (pos + 38 > bodyEnd) {
    return { kind: 'invalid', error: 'Truncated ServerHello body' };
  }

  const legacyVersion = hs.readUInt16BE(pos);
  pos += 2;

  const serverRandom = hs.subarray(pos, pos + 32);
  pos += 32;
  const isHrr = serverRandom.equals(HRR_MAGIC_RANDOM);

  const sessionIdLen = hs[pos++]!;
  if (pos + sessionIdLen + 3 > bodyEnd) {
    return { kind: 'invalid', error: 'Truncated ServerHello session_id' };
  }
  pos += sessionIdLen;

  const cipherSuiteId = hs.readUInt16BE(pos);
  pos += 2;

  // compression_method (1 byte)
  pos += 1;

  let selectedVersion = legacyVersion;
  let selectedGroupId: number | undefined;

  if (pos + 2 <= bodyEnd) {
    const extTotalLen = hs.readUInt16BE(pos);
    pos += 2;
    const extEnd = Math.min(bodyEnd, pos + extTotalLen);

    while (pos + 4 <= extEnd) {
      const extType = hs.readUInt16BE(pos);
      const extLen = hs.readUInt16BE(pos + 2);
      pos += 4;
      if (pos + extLen > extEnd) break;

      const extData = hs.subarray(pos, pos + extLen);
      pos += extLen;

      if (extType === 0x002b && extLen === 2) {
        // supported_versions
        selectedVersion = extData.readUInt16BE(0);
      } else if (extType === 0x0033 && extLen >= 2) {
        // key_share:
        // - In HelloRetryRequest: 2-byte selected_group
        // - In ServerHello: 2-byte group + 2-byte key_exchange_len + key_exchange
        selectedGroupId = extData.readUInt16BE(0);
      }
    }
  }

  return {
    kind: 'server_hello',
    isHrr,
    negotiatedVersion: versionCodeToString(selectedVersion),
    cipherSuiteId,
    cipherSuiteName: cipherSuiteName(cipherSuiteId),
    selectedGroupId,
    selectedGroup: selectedGroupId !== undefined ? getNamedGroupInfo(selectedGroupId) : undefined,
  };
}

// ---------------------------------------------------------------------------
// Single-Handshake Wire Execution Helpers
// ---------------------------------------------------------------------------

interface SingleHandshakeResult {
  parsed?: ParsedServerHello;
  errorCode?: 'timeout' | 'reset' | 'refused' | 'error';
  errorMessage?: string;
  latencyMs: number;
}

function runHandshakeOnSocket(
  socket: net.Socket,
  clientHello: Buffer,
  timeoutMs: number,
): Promise<SingleHandshakeResult> {
  const startedAt = Date.now();
  return new Promise((resolve) => {
    let settled = false;
    const chunks: Buffer[] = [];
    let totalLen = 0;

    const finish = (result: SingleHandshakeResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.removeListener('data', onData);
      socket.removeListener('error', onError);
      socket.removeListener('close', onClose);
      socket.removeListener('end', onEnd);
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({
        errorCode: 'timeout',
        errorMessage: `TLS handshake timed out after ${timeoutMs}ms`,
        latencyMs: Date.now() - startedAt,
      });
    }, timeoutMs);

    const onData = (chunk: Buffer) => {
      chunks.push(chunk);
      totalLen += chunk.length;
      const merged = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, totalLen);
      const parsed = parseServerHelloRecord(merged);
      if (parsed.kind !== 'incomplete') {
        finish({ parsed, latencyMs: Date.now() - startedAt });
        return;
      }
      // Safety cap: ServerHello + HRR should never exceed 16 KB
      if (totalLen > 16384) {
        finish({
          errorCode: 'error',
          errorMessage: 'Server response exceeded 16 KB without completing ServerHello',
          latencyMs: Date.now() - startedAt,
        });
      }
    };

    const onError = (err: NodeJS.ErrnoException) => {
      const code = err.code;
      let errorCode: SingleHandshakeResult['errorCode'] = 'error';
      if (code === 'ECONNRESET' || code === 'EPIPE') errorCode = 'reset';
      else if (code === 'ECONNREFUSED') errorCode = 'refused';
      else if (code === 'ETIMEDOUT') errorCode = 'timeout';
      finish({
        errorCode,
        errorMessage: err.message,
        latencyMs: Date.now() - startedAt,
      });
    };

    const onEnd = () => {
      finish({
        errorCode: 'reset',
        errorMessage: 'Peer closed TCP connection before completing TLS ServerHello',
        latencyMs: Date.now() - startedAt,
      });
    };

    const onClose = () => {
      finish({
        errorCode: 'reset',
        errorMessage: 'TCP socket closed before completing TLS ServerHello',
        latencyMs: Date.now() - startedAt,
      });
    };

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
    socket.once('close', onClose);

    socket.write(clientHello);
  });
}

function runSingleWireProbe(
  pinnedIp: string,
  port: number,
  clientHello: Buffer,
  timeoutMs: number,
): Promise<SingleHandshakeResult> {
  const startedAt = Date.now();
  return new Promise((resolve) => {
    let settled = false;
    const socket = net.connect({ host: pinnedIp, port });
    socket.setNoDelay(true);

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve({
        errorCode: 'timeout',
        errorMessage: `TCP connect timed out after ${timeoutMs}ms`,
        latencyMs: Date.now() - startedAt,
      });
    }, timeoutMs);

    socket.once('error', (err: NodeJS.ErrnoException) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const code = err.code;
      let errorCode: SingleHandshakeResult['errorCode'] = 'error';
      if (code === 'ECONNREFUSED') errorCode = 'refused';
      else if (code === 'ECONNRESET' || code === 'EPIPE') errorCode = 'reset';
      else if (code === 'ETIMEDOUT') errorCode = 'timeout';
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve({
        errorCode,
        errorMessage: err.message,
        latencyMs: Date.now() - startedAt,
      });
    });

    socket.once('connect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const remaining = Math.max(400, timeoutMs - (Date.now() - startedAt));
      void runHandshakeOnSocket(socket, clientHello, remaining).then((res) => {
        resolve({ ...res, latencyMs: Date.now() - startedAt });
      });
    });
  });
}

// ---------------------------------------------------------------------------
// Public Socket-Reuse Prober (Used by SMTP STARTTLS)
// ---------------------------------------------------------------------------

const PREFERENCE_GROUPS = [
  GROUP_MLKEM1024,
  GROUP_SECP384R1_MLKEM1024,
  GROUP_X25519_MLKEM768,
  GROUP_SECP256R1_MLKEM768,
  GROUP_X25519_KYBER768_DRAFT00,
  GROUP_SECP384R1,
  GROUP_X25519,
  GROUP_SECP256R1,
];

const TARGETED_PQC_GROUPS = [
  GROUP_MLKEM1024,
  GROUP_SECP384R1_MLKEM1024,
  GROUP_X25519_MLKEM768,
  GROUP_SECP256R1_MLKEM768,
  GROUP_X25519_KYBER768_DRAFT00,
];

const CLASSICAL_GROUPS = [GROUP_SECP384R1, GROUP_X25519, GROUP_SECP256R1];

function buildOpensslReproCommand(host: string, port: number): string {
  return `openssl s_client -connect ${host}:${port} -tls1_3 -groups X25519MLKEM768`;
}

/**
 * Runs a TLS 1.3 RFC 10024 preference handshake directly on an already-connected
 * (e.g., SMTP STARTTLS-upgraded) raw `net.Socket`.
 */
export async function probeTlsOnSocket(
  socket: net.Socket,
  host: string,
  port: number,
  resolvedIp: string,
  timeoutMs = 3500,
): Promise<TlsWireTrace> {
  // Advertise both TLS 1.3 and TLS 1.2 on single-shot upgraded sockets so TLS 1.2-only
  // mail servers still return a clean ServerHello rather than an opaque alert.
  const hello = buildClientHello({
    host,
    supportedGroups: PREFERENCE_GROUPS,
    keyShareGroups: [GROUP_X25519_MLKEM768, GROUP_X25519],
    supportedVersions: [0x0304, 0x0303],
    cipherSuites: [...TLS13_CIPHER_SUITES, ...TLS12_MODERN_SUITES, ...TLS12_WEAK_SUITES],
  });

  const res = await runHandshakeOnSocket(socket, hello, timeoutMs);
  const parsed = res.parsed;

  const offeredGroups = PREFERENCE_GROUPS.map((g) => getNamedGroupInfo(g).name);
  const opensslReproCmd = buildOpensslReproCommand(host, port);

  if (!parsed || parsed.kind !== 'server_hello') {
    const isDrop = res.errorCode === 'timeout' || res.errorCode === 'reset';
    return {
      targetHost: host,
      resolvedIp,
      port,
      offeredGroups,
      negotiatedVersion: 'unknown',
      supportedPqcGroups: [],
      supportedClassicalGroups: [],
      tls12Supported: false,
      hrrTriggered: false,
      middleboxDropDetected: isDrop,
      clientHelloBytes: hello.length,
      latencyMs: res.latencyMs,
      opensslReproCmd,
    };
  }

  const negotiatedGroup = parsed.selectedGroup;
  const supportedPqcGroups = negotiatedGroup?.pqc ? [negotiatedGroup] : [];
  const supportedClassicalGroups =
    negotiatedGroup && !negotiatedGroup.pqc ? [negotiatedGroup] : [];
  const isTls12 = parsed.negotiatedVersion === 'TLSv1.2';
  const tls12WeakCiphers =
    isTls12 && parsed.cipherSuiteId && WEAK_CIPHER_SET.has(parsed.cipherSuiteId)
      ? [parsed.cipherSuiteName ?? cipherSuiteName(parsed.cipherSuiteId)]
      : undefined;

  return {
    targetHost: host,
    resolvedIp,
    port,
    offeredGroups,
    negotiatedVersion: parsed.negotiatedVersion ?? 'unknown',
    negotiatedGroup,
    negotiatedCipher: parsed.cipherSuiteName,
    supportedPqcGroups,
    supportedClassicalGroups,
    tls12Supported: isTls12,
    tls12WeakCiphers,
    hrrTriggered: Boolean(parsed.isHrr),
    middleboxDropDetected: false,
    clientHelloBytes: hello.length,
    latencyMs: res.latencyMs,
    opensslReproCmd,
  };
}

// ---------------------------------------------------------------------------
// Verdict Grading & Full Differential Endpoint Prober
// ---------------------------------------------------------------------------

export function classifyTlsWireTrace(
  wire: TlsWireTrace,
): { verdict: PqcVerdict; severity: ExposureSeverity; summary: string; errorCode?: TlsErrorCode } {
  if (wire.middleboxDropDetected && !wire.negotiatedGroup?.pqc) {
    return {
      verdict: 'INCONCLUSIVE',
      severity: 'info',
      errorCode: 'middlebox_drop',
      summary: `Middlebox interference detected on ${wire.targetHost}:${wire.port}: large RFC 10024 ML-KEM ClientHello timed out/reset while classical TLS succeeded.`,
    };
  }

  if (wire.negotiatedVersion === 'TLSv1.3' && wire.negotiatedGroup) {
    const g = wire.negotiatedGroup;
    const isCnsa2Cipher = wire.negotiatedCipher === 'TLS_AES_256_GCM_SHA384';

    if (g.category === 'cnsa2_pure') {
      return {
        verdict: 'CNSA_2_READY',
        severity: 'pass',
        summary: `TLS 1.3 negotiated pure CNSA 2.0 ${g.name} (${g.hex}) with ${wire.negotiatedCipher ?? 'AEAD'}.`,
      };
    }

    if (g.category === 'cnsa2_hybrid') {
      return {
        verdict: isCnsa2Cipher ? 'CNSA_2_READY' : 'RFC_10024_HYBRID',
        severity: 'pass',
        summary: `TLS 1.3 negotiated high-security hybrid ${g.name} (${g.hex}) with ${wire.negotiatedCipher ?? 'AEAD'}.`,
      };
    }

    if (g.category === 'rfc10024_hybrid') {
      return {
        verdict: 'RFC_10024_HYBRID',
        severity: 'pass',
        summary: `TLS 1.3 negotiated IETF RFC 10024 hybrid ${g.name} (${g.hex}) with ${wire.negotiatedCipher ?? 'AEAD'}.`,
      };
    }

    if (g.category === 'deprecated_draft') {
      return {
        verdict: 'CNSA_1_INTERIM',
        severity: 'medium',
        summary: `TLS 1.3 negotiated deprecated pre-FIPS draft ${g.name} (${g.hex}); upgrade to finalized RFC 10024 X25519MLKEM768 (0x11ec).`,
      };
    }

    if (g.category === 'cnsa1_interim') {
      return {
        verdict: 'CNSA_1_INTERIM',
        severity: 'medium',
        summary: `TLS 1.3 classical-only ${g.name} (${g.hex}) meets CNSA 1.0 interim stopgap, but lacks ML-KEM HNDL protection.`,
      };
    }

    return {
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'high',
      summary: `TLS 1.3 negotiated classical 256-bit ECC ${g.name} (${g.hex}) without post-quantum key exchange (flagged by NSA PP-26-4956).`,
    };
  }

  if (wire.negotiatedVersion === 'TLSv1.2' || wire.tls12Supported) {
    const weakNote =
      wire.tls12WeakCiphers && wire.tls12WeakCiphers.length > 0
        ? ` including weak ciphers (${wire.tls12WeakCiphers.slice(0, 2).join(', ')})`
        : '';
    return {
      verdict: 'PP_26_4956_EXPOSED',
      severity: wire.tls12WeakCiphers && wire.tls12WeakCiphers.length > 0 ? 'critical' : 'high',
      summary: `Endpoint negotiated legacy ${wire.negotiatedVersion} without TLS 1.3 or ML-KEM PQC${weakNote}.`,
    };
  }

  return {
    verdict: 'INCONCLUSIVE',
    severity: 'info',
    errorCode: 'tls_error',
    summary: `Unable to determine TLS key exchange posture on ${wire.targetHost}:${wire.port}.`,
  };
}

/**
 * Performs a full differential TLS 1.3 PQC wire probe, X.509 certificate chain inspection,
 * middlebox drop check, TLS 1.2 downgrade check, CDN detection, and NSA PP-26-4956 grading.
 */
export async function probeTlsEndpoint(
  host: string,
  options?: {
    port?: number;
    role?: TlsEndpointRole;
    timeoutMs?: number;
    skipSsrfCheck?: boolean;
  },
): Promise<TlsEndpointResult> {
  const port = options?.port ?? 443;
  const role: TlsEndpointRole = options?.role ?? 'apex';
  const timeoutMs = options?.timeoutMs ?? 4500;
  const startedAt = Date.now();

  let targetHost = host.trim();
  let resolvedIp = targetHost;

  // Step 0: SSRF guard & DNS pinning (unless explicitly skipped for local/internal testing)
  if (!options?.skipSsrfCheck) {
    try {
      const validated = await validatePublicHostname(host);
      targetHost = validated.hostname;
      resolvedIp = validated.ip;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const isSsrf = err instanceof SsrfBlockedError || /ssrf|private|reserved|raw ip|single-label|blocked/i.test(message);
      const errorCode: TlsErrorCode = isSsrf ? 'ssrf_blocked' : 'dns_failed';
      return {
        host: targetHost,
        port,
        role,
        verdict: 'INCONCLUSIVE',
        severity: 'info',
        error: message,
        errorCode,
        summary: isSsrf
          ? `Blocked non-public target "${host}" (SSRF safeguard).`
          : `DNS resolution failed for "${host}": ${message}`,
        remediations: [],
      };
    }
  } else {
    try {
      if (net.isIP(targetHost) === 0) {
        targetHost = normalizeDomainInput(targetHost);
      }
    } catch {
      // Allow raw localhost / test hostnames when skipSsrfCheck is explicitly true
    }
  }

  const probeTimeout = Math.min(timeoutMs, 3500);
  const offeredGroups = PREFERENCE_GROUPS.map((g) => getNamedGroupInfo(g).name);
  const opensslReproCmd = buildOpensslReproCommand(targetHost, port);

  // Phase 1 (Parallel):
  //   1) Preference Probe (PQC + classical groups, key_share: X25519MLKEM768 + X25519)
  //   2) Classical TLS 1.3 Baseline (small <300B packet — detects middlebox drop!)
  //   3) TLS 1.2 Downgrade Probe
  //   4) X.509 Certificate Chain + lightweight HTTP Server header
  const prefHello = buildClientHello({
    host: targetHost,
    supportedGroups: PREFERENCE_GROUPS,
    keyShareGroups: [GROUP_X25519_MLKEM768, GROUP_X25519],
    supportedVersions: [0x0304],
    cipherSuites: TLS13_CIPHER_SUITES,
  });

  const classicalHello = buildClientHello({
    host: targetHost,
    supportedGroups: CLASSICAL_GROUPS,
    keyShareGroups: [GROUP_X25519, GROUP_SECP256R1],
    supportedVersions: [0x0304],
    cipherSuites: TLS13_CIPHER_SUITES,
  });

  const tls12Hello = buildClientHello({
    host: targetHost,
    supportedGroups: CLASSICAL_GROUPS,
    cipherSuites: [...TLS12_MODERN_SUITES, ...TLS12_WEAK_SUITES],
  });

  const [prefRes, classicalRes, tls12Res, certRes] = await Promise.all([
    runSingleWireProbe(resolvedIp, port, prefHello, probeTimeout),
    runSingleWireProbe(resolvedIp, port, classicalHello, probeTimeout),
    runSingleWireProbe(resolvedIp, port, tls12Hello, probeTimeout),
    probeTlsCertChain(targetHost, resolvedIp, port, timeoutMs),
  ]);

  const cdnProvider = detectCdnProvider(targetHost, {
    server: certRes.serverHeader,
    via: certRes.viaHeader,
    issuer: certRes.cert?.leaf.issuer,
  });

  // Check if host is completely unreachable on TCP
  const prefOk = prefRes.parsed?.kind === 'server_hello';
  const classicalOk = classicalRes.parsed?.kind === 'server_hello';
  const tls12Ok =
    tls12Res.parsed?.kind === 'server_hello' &&
    tls12Res.parsed.negotiatedVersion === 'TLSv1.2';

  if (!prefOk && !classicalOk && !tls12Ok) {
    // Determine cleanest error code
    const firstErr = prefRes.errorCode ?? classicalRes.errorCode ?? tls12Res.errorCode;
    const errorCode: TlsErrorCode =
      firstErr === 'refused'
        ? 'refused'
        : firstErr === 'timeout'
          ? 'timeout'
          : 'tls_error';
    const errMsg =
      prefRes.errorMessage ??
      classicalRes.errorMessage ??
      (prefRes.parsed?.kind === 'alert'
        ? `TLS alert description ${prefRes.parsed.alertDescription}`
        : 'TLS handshake failed');

    return {
      host: targetHost,
      port,
      role,
      verdict: 'INCONCLUSIVE',
      severity: 'info',
      cdnProvider,
      cert: certRes.cert,
      error: errMsg,
      errorCode,
      summary: `Could not complete TLS handshake with ${targetHost}:${port} (${errMsg}).`,
      remediations: [],
    };
  }

  let hrrTriggered = Boolean(prefRes.parsed?.isHrr);
  let middleboxDropDetected = false;
  let negotiatedVersion = prefOk
    ? (prefRes.parsed?.negotiatedVersion ?? 'TLSv1.3')
    : classicalOk
      ? (classicalRes.parsed?.negotiatedVersion ?? 'TLSv1.3')
      : 'TLSv1.2';
  let negotiatedGroup: NamedGroupInfo | undefined = prefOk
    ? prefRes.parsed?.selectedGroup
    : classicalOk
      ? classicalRes.parsed?.selectedGroup
      : undefined;
  let negotiatedCipher: string | undefined = prefOk
    ? prefRes.parsed?.cipherSuiteName
    : classicalOk
      ? classicalRes.parsed?.cipherSuiteName
      : tls12Res.parsed?.cipherSuiteName;

  // Middlebox drop detection & HRR-capable small-packet fallback (<300B ClientHello with empty key_share)
  const prefDroppedOnWire =
    !prefOk &&
    (prefRes.errorCode === 'timeout' || prefRes.errorCode === 'reset') &&
    (classicalOk || tls12Ok);

  if (prefDroppedOnWire) {
    const hrrSmallHello = buildClientHello({
      host: targetHost,
      supportedGroups: PREFERENCE_GROUPS,
      keyShareGroups: [], // Empty key_share keeps ClientHello < 260B to trigger HRR past MTU/DPI middleboxes
      supportedVersions: [0x0304],
      cipherSuites: TLS13_CIPHER_SUITES,
    });
    const hrrFallbackRes = await runSingleWireProbe(resolvedIp, port, hrrSmallHello, Math.min(2000, probeTimeout));
    if (hrrFallbackRes.parsed?.kind === 'server_hello' && hrrFallbackRes.parsed.selectedGroup) {
      hrrTriggered = Boolean(hrrFallbackRes.parsed.isHrr);
      negotiatedVersion = hrrFallbackRes.parsed.negotiatedVersion ?? 'TLSv1.3';
      negotiatedGroup = hrrFallbackRes.parsed.selectedGroup;
      negotiatedCipher = hrrFallbackRes.parsed.cipherSuiteName ?? negotiatedCipher;
      // Large ClientHello dropped while small HRR probe succeeded -> real middlebox interference!
      middleboxDropDetected = !negotiatedGroup.pqc;
    } else {
      middleboxDropDetected = true;
    }
  }

  // Phase 2 (Parallel): Targeted capability matrix for all 5 PQC groups + classical groups + weak TLS 1.2 probe
  const supportedPqcMap = new Map<number, NamedGroupInfo>();
  const supportedClassicalMap = new Map<number, NamedGroupInfo>();

  if (negotiatedGroup) {
    if (negotiatedGroup.pqc) supportedPqcMap.set(negotiatedGroup.id, negotiatedGroup);
    else supportedClassicalMap.set(negotiatedGroup.id, negotiatedGroup);
  }
  if (classicalOk && classicalRes.parsed?.selectedGroup) {
    const cg = classicalRes.parsed.selectedGroup;
    supportedClassicalMap.set(cg.id, cg);
  }

  const tls12WeakCiphers: string[] = [];
  if (tls12Ok && tls12Res.parsed?.cipherSuiteId && WEAK_CIPHER_SET.has(tls12Res.parsed.cipherSuiteId)) {
    tls12WeakCiphers.push(tls12Res.parsed.cipherSuiteName ?? cipherSuiteName(tls12Res.parsed.cipherSuiteId));
  }

  // Only run Phase 2 targeted probes when TLS 1.3 is reachable and not middlebox-dropped
  if (!middleboxDropDetected && (prefOk || classicalOk)) {
    const phase2Timeout = Math.min(2200, probeTimeout);
    const pqcTargets = TARGETED_PQC_GROUPS.filter((gid) => !supportedPqcMap.has(gid));
    const classicalTargets = CLASSICAL_GROUPS.filter((gid) => !supportedClassicalMap.has(gid));

    const pqcPromises = pqcTargets.map(async (gid) => {
      const hello = buildClientHello({
        host: targetHost,
        supportedGroups: [gid],
        keyShareGroups: [gid],
        supportedVersions: [0x0304],
        cipherSuites: TLS13_CIPHER_SUITES,
      });
      const r = await runSingleWireProbe(resolvedIp, port, hello, phase2Timeout);
      if (r.parsed?.kind === 'server_hello' && r.parsed.selectedGroupId === gid) {
        supportedPqcMap.set(gid, getNamedGroupInfo(gid));
      }
    });

    const classicalPromises = classicalTargets.map(async (gid) => {
      const hello = buildClientHello({
        host: targetHost,
        supportedGroups: [gid],
        keyShareGroups: [gid],
        supportedVersions: [0x0304],
        cipherSuites: TLS13_CIPHER_SUITES,
      });
      const r = await runSingleWireProbe(resolvedIp, port, hello, phase2Timeout);
      if (r.parsed?.kind === 'server_hello' && r.parsed.selectedGroupId === gid) {
        supportedClassicalMap.set(gid, getNamedGroupInfo(gid));
      }
    });

    const weakTls12Promise =
      tls12Ok && tls12WeakCiphers.length === 0
        ? (async () => {
            const weakHello = buildClientHello({
              host: targetHost,
              supportedGroups: CLASSICAL_GROUPS,
              cipherSuites: TLS12_WEAK_SUITES,
            });
            const r = await runSingleWireProbe(resolvedIp, port, weakHello, phase2Timeout);
            if (
              r.parsed?.kind === 'server_hello' &&
              r.parsed.negotiatedVersion === 'TLSv1.2' &&
              r.parsed.cipherSuiteId &&
              WEAK_CIPHER_SET.has(r.parsed.cipherSuiteId)
            ) {
              tls12WeakCiphers.push(
                r.parsed.cipherSuiteName ?? cipherSuiteName(r.parsed.cipherSuiteId),
              );
            }
          })()
        : Promise.resolve();

    await Promise.all([...pqcPromises, ...classicalPromises, weakTls12Promise]);
  }

  // Order supported groups canonically by strength
  const supportedPqcGroups = TARGETED_PQC_GROUPS.filter((id) => supportedPqcMap.has(id)).map(
    (id) => supportedPqcMap.get(id)!,
  );
  const supportedClassicalGroups = CLASSICAL_GROUPS.filter((id) =>
    supportedClassicalMap.has(id),
  ).map((id) => supportedClassicalMap.get(id)!);

  const wire: TlsWireTrace = {
    targetHost,
    resolvedIp,
    port,
    offeredGroups,
    negotiatedVersion,
    negotiatedGroup,
    negotiatedCipher,
    supportedPqcGroups,
    supportedClassicalGroups,
    tls12Supported: tls12Ok,
    tls12WeakCiphers: tls12WeakCiphers.length > 0 ? tls12WeakCiphers : undefined,
    hrrTriggered,
    middleboxDropDetected,
    clientHelloBytes: prefHello.length,
    latencyMs: Date.now() - startedAt,
    opensslReproCmd,
  };

  let { verdict, severity, summary, errorCode } = classifyTlsWireTrace(wire);

  // Escalate if the certificate chain uses genuinely broken legacy cryptography (RSA < 2048, DSA, SHA-1)
  if (certRes.cert && certRes.cert.chain.some((c) => isCriticallyWeakCert(c))) {
    verdict = 'PP_26_4956_EXPOSED';
    severity = 'critical';
    summary = `${summary} Critically weak certificate detected in X.509 chain (${certRes.cert.leaf.keyAlgorithm}-${certRes.cert.leaf.keyBits} / ${certRes.cert.leaf.signatureAlgorithm}).`;
  }

  const remediations = buildTlsRemediations(targetHost, cdnProvider, wire, certRes.cert);

  return {
    host: targetHost,
    port,
    role,
    verdict,
    severity,
    cdnProvider,
    wire,
    cert: certRes.cert,
    errorCode,
    summary,
    remediations,
  };
}
