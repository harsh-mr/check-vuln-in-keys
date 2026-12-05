/**
 * Port-25-independent Email Transport Security & DNSSEC Auditor.
 *
 * Audits:
 *  - DNSSEC via DoH (Cloudflare primary -> Google fallback), AD flag & DNSKEY algorithm grading
 *  - MTA-STS TXT record + HTTPS policy (`redirect: 'error'`, 2.5s cap)
 *  - DANE / TLSA over DoH (`_25._tcp.<mx>`)
 *  - SPF & DMARC TXT records
 *  - DKIM public key SPKI DER parsing across common + SPF-inferred selectors
 *  - Opportunistic MX STARTTLS on top 2 MX hosts (never penalizes if port 25 egress is blocked)
 */

import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import * as net from 'node:net';
import type {
  DaneInfo,
  DaneTlsaRecord,
  DkimRecordInfo,
  DnsTcpStatus,
  DnssecAlgorithmInfo,
  DnssecInfo,
  DnssecSizeCheck,
  DnssecSizeProjection,
  EmailDnsAudit,
  MtaStsInfo,
  MxHostResult,
  Port25Status,
  PqcVerdict,
  RemediationDiff,
} from '../types.js';
import {
  parseSpkiDerDetails,
  probeSmtpStarttls,
  validatePublicHostname,
} from '../probes/index.js';
import { worstVerdict } from '../policy/nsa-pp26-4956.js';

export const DNS_UDP_LIMIT_BYTES = 1232;
const DNS_TYPE_SOA = 6;
const DNS_TYPE_RRSIG = 46;
const DNS_TYPE_DNSKEY = 48;
const DNS_TCP_TIMEOUT_MS = 1800;
const DNS_WIRE_MAX_BYTES = 16384;

/** Reads at most `maxBytes` of a response body, then cancels the stream. */
async function readTextCapped(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const allowed = Math.min(value.byteLength, maxBytes - total);
      total += allowed;
      text += decoder.decode(value.subarray(0, allowed), { stream: true });
    }
    text += decoder.decode();
  } finally {
    await reader.cancel().catch(() => {});
  }
  return text;
}

/** Reads at most `maxBytes` of binary response bytes, then cancels the stream. */
async function readBytesCapped(res: Response, maxBytes: number): Promise<Buffer> {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const allowed = Math.min(value.byteLength, maxBytes - total);
      chunks.push(Buffer.from(value.subarray(0, allowed)));
      total += allowed;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return Buffer.concat(chunks, total);
}

const DOH_TIMEOUT_MS = 2800;
const DNS_TIMEOUT_MS = 1800;
const MTA_STS_FETCH_TIMEOUT_MS = 2500;
const SMTP_TIMEOUT_MS = 2200;

const BASE_DKIM_SELECTORS = [
  'google',
  'selector1',
  'selector2',
  'default',
  'k1',
  's1',
  's2',
  'dkim',
  'pm',
  'mandrill',
  'resend',
  'mail',
] as const;

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohResponse {
  Status?: number;
  AD?: boolean;
  Answer?: DohAnswer[];
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return new Promise<T | null>((resolve) => {
    timer = setTimeout(() => resolve(null), timeoutMs);
    promise
      .then((value) => {
        if (timer) clearTimeout(timer);
        resolve(value);
      })
      .catch(() => {
        if (timer) clearTimeout(timer);
        resolve(null);
      });
  });
}

async function queryDoh(name: string, type: 'DNSKEY' | 'TLSA'): Promise<DohResponse | null> {
  const endpoints = [
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}&do=1`,
    `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}&do=1`,
  ];

  for (const url of endpoints) {
    try {
      const res = await fetch(url, {
        headers: {
          Accept: 'application/dns-json',
          'User-Agent': 'quantafeed/0.1.0',
        },
        signal: AbortSignal.timeout(DOH_TIMEOUT_MS),
      });
      if (!res.ok) continue;
      const json = (await res.json()) as DohResponse;
      if (json && typeof json === 'object') {
        return json;
      }
    } catch {
      // Fall through to secondary DoH resolver
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Pure-TS RFC 1035 / RFC 6891 Wire DNS Builder, Parser & Authoritative TCP/53
// ---------------------------------------------------------------------------

/**
 * Encodes a standard DNS query packet with an EDNS0 OPT record (RFC 6891)
 * and optional DNSSEC OK (`DO=1`) flag for exact wire-size measurement.
 */
export function buildDnsQueryPacket(
  domain: string,
  qtype: number,
  options?: { doBit?: boolean; recursionDesired?: boolean; udpPayloadSize?: number; id?: number },
): Buffer {
  const labels = domain
    .trim()
    .replace(/\.$/, '')
    .split('.')
    .filter(Boolean);

  const nameParts: Buffer[] = [];
  for (const label of labels) {
    const b = Buffer.from(label, 'ascii');
    if (b.length === 0 || b.length > 63) continue;
    nameParts.push(Buffer.from([b.length]), b);
  }
  nameParts.push(Buffer.from([0x00]));
  const qname = Buffer.concat(nameParts);

  const header = Buffer.alloc(12);
  const id = options?.id ?? crypto.randomBytes(2).readUInt16BE(0);
  const rd = options?.recursionDesired !== false;
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(rd ? 0x0100 : 0x0000, 2);
  header.writeUInt16BE(1, 4); // QDCOUNT = 1
  header.writeUInt16BE(0, 6); // ANCOUNT
  header.writeUInt16BE(0, 8); // NSCOUNT
  header.writeUInt16BE(1, 10); // ARCOUNT = 1 (EDNS0 OPT)

  const questionTail = Buffer.alloc(4);
  questionTail.writeUInt16BE(qtype, 0);
  questionTail.writeUInt16BE(1, 2); // IN

  const opt = Buffer.alloc(11);
  opt[0] = 0x00; // root name
  opt.writeUInt16BE(41, 1); // TYPE = OPT
  opt.writeUInt16BE(options?.udpPayloadSize ?? 4096, 3);
  opt[5] = 0x00; // extended RCODE
  opt[6] = 0x00; // EDNS version 0
  opt.writeUInt16BE(options?.doBit === false ? 0x0000 : 0x8000, 7); // DO bit
  opt.writeUInt16BE(0, 9); // RDLENGTH = 0

  return Buffer.concat([header, qname, questionTail, opt]);
}

export interface ParsedDnsWireResponse {
  totalBytes: number;
  rcode: number;
  truncated: boolean;
  authenticatedData: boolean;
  answerCount: number;
  dnskeyCount: number;
  dnskeyRdataBytes: number;
  rrsigCount: number;
  rrsigRdataBytes: number;
}

function skipDnsName(buf: Buffer, startOffset: number): number {
  let pos = startOffset;
  let steps = 0;
  while (pos < buf.length && steps < 128) {
    steps++;
    const len = buf[pos]!;
    if (len === 0) return pos + 1;
    if ((len & 0xc0) === 0xc0) {
      return pos + 2 <= buf.length ? pos + 2 : -1;
    }
    if ((len & 0xc0) !== 0) return -1;
    pos += 1 + len;
  }
  return -1;
}

/**
 * Parses an RFC 1035/4035 wire DNS response to measure total wire bytes
 * and extract exact DNSKEY / RRSIG record counts and RDATA byte sizes.
 */
export function parseDnsWireResponse(packet: Buffer): ParsedDnsWireResponse | null {
  if (!Buffer.isBuffer(packet) || packet.length < 12) return null;

  const flags = packet.readUInt16BE(2);
  const rcode = flags & 0x000f;
  const truncated = (flags & 0x0200) !== 0;
  const authenticatedData = (flags & 0x0020) !== 0;
  const qdcount = packet.readUInt16BE(4);
  const ancount = packet.readUInt16BE(6);

  let pos = 12;
  for (let i = 0; i < qdcount; i++) {
    pos = skipDnsName(packet, pos);
    if (pos < 0 || pos + 4 > packet.length) return null;
    pos += 4; // QTYPE + QCLASS
  }

  let dnskeyCount = 0;
  let dnskeyRdataBytes = 0;
  let rrsigCount = 0;
  let rrsigRdataBytes = 0;

  for (let i = 0; i < ancount; i++) {
    pos = skipDnsName(packet, pos);
    if (pos < 0 || pos + 10 > packet.length) break;
    const type = packet.readUInt16BE(pos);
    const rdlength = packet.readUInt16BE(pos + 8);
    pos += 10;
    if (pos + rdlength > packet.length) break;
    if (type === DNS_TYPE_DNSKEY) {
      dnskeyCount++;
      dnskeyRdataBytes += rdlength;
    } else if (type === DNS_TYPE_RRSIG) {
      rrsigCount++;
      rrsigRdataBytes += rdlength;
    }
    pos += rdlength;
  }

  return {
    totalBytes: packet.length,
    rcode,
    truncated,
    authenticatedData,
    answerCount: ancount,
    dnskeyCount,
    dnskeyRdataBytes,
    rrsigCount,
    rrsigRdataBytes,
  };
}

/**
 * Queries a pinned public DNS server IP over TCP port 53 (RFC 1035 §4.2.2).
 * Callers MUST validate the server hostname via `validatePublicHostname` first.
 */
async function queryDnsTcp(
  pinnedIp: string,
  queryPacket: Buffer,
  timeoutMs = DNS_TCP_TIMEOUT_MS,
): Promise<{ status: DnsTcpStatus; packet?: Buffer }> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (res: { status: DnsTcpStatus; packet?: Buffer }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.destroy();
      } catch {
        // ignore cleanup error
      }
      resolve(res);
    };

    const socket = net.connect({ host: pinnedIp, port: 53 });
    socket.setNoDelay(true);
    let buf = Buffer.alloc(0);

    const timer = setTimeout(() => {
      finish({ status: 'blocked_or_timeout' });
    }, timeoutMs);

    socket.once('error', (err: NodeJS.ErrnoException) => {
      finish({ status: err.code === 'ECONNREFUSED' ? 'refused' : 'blocked_or_timeout' });
    });

    socket.once('connect', () => {
      const lenPrefix = Buffer.alloc(2);
      lenPrefix.writeUInt16BE(queryPacket.length, 0);
      socket.write(Buffer.concat([lenPrefix, queryPacket]));
    });

    socket.on('data', (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length < 2) return;
      const expectedLen = buf.readUInt16BE(0);
      if (expectedLen < 12 || expectedLen > DNS_WIRE_MAX_BYTES) {
        finish({ status: 'blocked_or_timeout' });
        return;
      }
      if (buf.length >= 2 + expectedLen) {
        finish({ status: 'open', packet: buf.subarray(2, 2 + expectedLen) });
      }
    });

    socket.once('end', () => {
      finish({ status: 'blocked_or_timeout' });
    });
  });
}

async function queryDohWire(domain: string, qtype: number): Promise<Buffer | null> {
  const queryPacket = buildDnsQueryPacket(domain, qtype, {
    doBit: true,
    recursionDesired: true,
    udpPayloadSize: 4096,
  });
  const encoded = queryPacket.toString('base64url');
  const endpoints = [
    `https://cloudflare-dns.com/dns-query?dns=${encoded}`,
    `https://dns.google/dns-query?dns=${encoded}`,
  ];

  for (const url of endpoints) {
    try {
      const res = await fetch(url, {
        headers: {
          Accept: 'application/dns-message',
          'User-Agent': 'quantafeed/0.1.0',
        },
        signal: AbortSignal.timeout(DOH_TIMEOUT_MS),
      });
      if (!res.ok) continue;
      const bytes = await readBytesCapped(res, DNS_WIRE_MAX_BYTES);
      if (bytes.length >= 12) return bytes;
    } catch {
      // Fall through to secondary DoH endpoint
    }
  }
  return null;
}

/**
 * Extracts exact RSA modulus bit length from RFC 3110 DNSKEY public key bytes,
 * or standard curve bit lengths for ECDSA/EdDSA DNSSEC algorithms.
 */
export function extractDnskeyKeySize(
  algId: number,
  keyBase64: string,
): { keyBits?: number; keyBytes: number } {
  const buf = Buffer.from(keyBase64.replace(/\s+/g, ''), 'base64');
  const keyBytes = buf.length;
  if (keyBytes === 0) return { keyBytes: 0 };

  if (algId === 13 || algId === 15) return { keyBits: 256, keyBytes };
  if (algId === 14) return { keyBits: 384, keyBytes };
  if (algId === 16) return { keyBits: 448, keyBytes };

  // RFC 3110 RSA DNSKEY format: 1-byte exponent len (or 0 + 2-byte len), exponent, modulus
  if (algId === 5 || algId === 7 || algId === 8 || algId === 10) {
    let offset = 0;
    let expLen = buf[0]!;
    if (expLen === 0) {
      if (buf.length < 3) return { keyBytes };
      expLen = buf.readUInt16BE(1);
      offset = 3 + expLen;
    } else {
      offset = 1 + expLen;
    }
    if (offset >= buf.length) return { keyBytes };
    const modulus = buf.subarray(offset);
    let i = 0;
    while (i < modulus.length && modulus[i] === 0) i++;
    if (i >= modulus.length) return { keyBytes };
    const bits = (modulus.length - i - 1) * 8 + (32 - Math.clz32(modulus[i]!));
    return { keyBits: bits, keyBytes };
  }

  return { keyBytes };
}

/**
 * Builds the DNSSEC 1,232-byte EDNS0 UDP MTU headroom check and size projections
 * for upgrading DNSKEY algorithms (ECDSA P-384, RSA-3072, RSA-4096, ML-DSA-44).
 */
export function buildDnssecSizeCheck(params: {
  enabled: boolean;
  algorithms: DnssecAlgorithmInfo[];
  dnskeyResponseBytes?: number;
  signedAnswerBytes?: number;
  rrsigCount?: number;
  rrsigRdataBytes?: number;
  source: 'authoritative_tcp' | 'doh_wire' | 'estimated';
  tcpFallbackStatus: DnsTcpStatus;
  tcpTestedServer?: string;
}): DnssecSizeCheck {
  const {
    enabled,
    algorithms,
    dnskeyResponseBytes,
    signedAnswerBytes,
    tcpFallbackStatus,
    tcpTestedServer,
    source,
  } = params;

  const keyCount = Math.max(1, enabled ? algorithms.length : 2); // Typical KSK + ZSK pair if unsigned
  const kskCount = enabled
    ? Math.max(1, algorithms.filter((a) => a.flags === 257).length || 1)
    : 1;
  const sigCount = Math.max(1, params.rrsigCount ?? kskCount);

  const currentKeyBytesTotal = enabled
    ? algorithms.reduce((sum, a) => sum + (a.keyBytes ?? (a.id === 13 || a.id === 15 ? 64 : a.id === 14 ? 96 : 260)), 0)
    : 0;
  const currentSigBytesTotal =
    params.rrsigRdataBytes !== undefined && params.rrsigRdataBytes > 0
      ? params.rrsigRdataBytes
      : enabled
        ? sigCount * (30 + (algorithms[0]?.id === 13 || algorithms[0]?.id === 15 ? 64 : algorithms[0]?.id === 14 ? 96 : 256))
        : 0;

  // Non-key/sig packet framing (header + question + RR headers + OPT)
  const baseOverhead =
    dnskeyResponseBytes !== undefined
      ? Math.max(80, dnskeyResponseBytes - currentKeyBytesTotal - currentSigBytesTotal)
      : 65 + keyCount * 16 + sigCount * 42;

  const project = (
    algorithm: string,
    perKeyBytes: number,
    perSigBytes: number,
    note: string,
    overrideKeys?: number,
    overrideSigs?: number,
  ): DnssecSizeProjection => {
    const k = overrideKeys ?? keyCount;
    const s = overrideSigs ?? sigCount;
    const estimatedBytes = Math.round(baseOverhead + k * perKeyBytes + s * (30 + perSigBytes));
    return {
      algorithm,
      estimatedBytes,
      exceedsUdpLimit: estimatedBytes > DNS_UDP_LIMIT_BYTES,
      note,
    };
  };

  const projections: DnssecSizeProjection[] = [
    project(
      'ECDSA P-384 (Alg 14)',
      96,
      96,
      'Fits comfortably inside 1,232 B UDP MTU even during KSK/ZSK rollover.',
    ),
    project(
      'RSA-3072 (Alg 8)',
      388,
      384,
      'Near or above 1,232 B with KSK+ZSK; requires TCP/53 during key rollovers.',
    ),
    project(
      'RSA-4096 (Alg 8)',
      516,
      512,
      'Exceeds 1,232 B EDNS0 UDP limit — forces TC=1 truncation and TCP/53 fallback.',
    ),
    project(
      'ML-DSA-44 (Draft PQC)',
      1312,
      2420,
      'Even a single combined signing key (CSK) exceeds 3.8 KB (>3× UDP MTU); wait for IETF DNSOP PQC DNSSEC.',
      1,
      1,
    ),
  ];

  const headroomBytes =
    dnskeyResponseBytes !== undefined ? DNS_UDP_LIMIT_BYTES - dnskeyResponseBytes : undefined;
  const exceedsUdpLimit =
    dnskeyResponseBytes !== undefined ? dnskeyResponseBytes > DNS_UDP_LIMIT_BYTES : undefined;

  const rsa4096 = projections.find((p) => p.algorithm.startsWith('RSA-4096'));
  const tcpNote =
    tcpFallbackStatus === 'open'
      ? `Authoritative TCP/53 answered${tcpTestedServer ? ` (${tcpTestedServer})` : ''}.`
      : tcpFallbackStatus === 'refused'
        ? `WARNING: Authoritative TCP/53 refused connections${tcpTestedServer ? ` (${tcpTestedServer})` : ''} — large DNSSEC responses will fail resolution.`
        : tcpFallbackStatus === 'blocked_or_timeout'
          ? 'Authoritative TCP/53 could not be verified from this network (timeout or blocked egress).'
          : '';

  let summary: string;
  if (enabled && dnskeyResponseBytes !== undefined && headroomBytes !== undefined) {
    const sizePhrase =
      headroomBytes >= 0
        ? `Your DNSKEY answer is ${dnskeyResponseBytes.toLocaleString('en-US')} of ${DNS_UDP_LIMIT_BYTES.toLocaleString('en-US')} bytes (${headroomBytes.toLocaleString('en-US')} B headroom).`
        : `Your DNSKEY answer is ${dnskeyResponseBytes.toLocaleString('en-US')} bytes — ${Math.abs(headroomBytes).toLocaleString('en-US')} B over the ${DNS_UDP_LIMIT_BYTES.toLocaleString('en-US')} B UDP limit (triggers TCP fallback).`;
    const rsaPhrase = rsa4096
      ? ` RSA-4096 would push it to about ${rsa4096.estimatedBytes.toLocaleString('en-US')} bytes.`
      : '';
    const signedPhrase =
      signedAnswerBytes !== undefined
        ? ` Signed SOA answer: ${signedAnswerBytes.toLocaleString('en-US')} B.`
        : '';
    summary = `${sizePhrase}${rsaPhrase}${signedPhrase}${tcpNote ? ` ${tcpNote}` : ''}`;
  } else {
    summary = `Zone is currently unsigned. Enabling ECDSA P-384 (Alg 14) stays ~${projections[0]?.estimatedBytes ?? 340} B (fits 1,232 B UDP), whereas RSA-4096 reaches ~${rsa4096?.estimatedBytes ?? 1650} B.${tcpNote ? ` ${tcpNote}` : ''}`;
  }

  return {
    udpLimitBytes: DNS_UDP_LIMIT_BYTES,
    ...(dnskeyResponseBytes !== undefined ? { dnskeyResponseBytes } : {}),
    ...(signedAnswerBytes !== undefined ? { signedAnswerBytes } : {}),
    ...(headroomBytes !== undefined ? { headroomBytes } : {}),
    ...(exceedsUdpLimit !== undefined ? { exceedsUdpLimit } : {}),
    source,
    tcpFallbackStatus,
    ...(tcpTestedServer ? { tcpTestedServer } : {}),
    projections,
    summary,
  };
}

/**
 * Computes RFC 4034 Appendix B key tag for a DNSKEY RDATA record.
 */
function computeDnskeyTag(
  flags: number,
  protocol: number,
  algorithm: number,
  keyBase64: string,
): number | undefined {
  try {
    const keyBytes = Buffer.from(keyBase64.replace(/\s+/g, ''), 'base64');
    const rdata = Buffer.alloc(4 + keyBytes.length);
    rdata.writeUInt16BE(flags, 0);
    rdata.writeUInt8(protocol, 2);
    rdata.writeUInt8(algorithm, 3);
    keyBytes.copy(rdata, 4);

    let ac = 0;
    for (let i = 0; i < rdata.length; i++) {
      ac += (i & 1) === 1 ? rdata[i]! : rdata[i]! << 8;
    }
    ac += (ac >>> 16) & 0xffff;
    return ac & 0xffff;
  } catch {
    return undefined;
  }
}

/**
 * Classifies an IANA DNSSEC algorithm number under NSA PP-26-4956 / CNSA 1.0 guidance.
 */
export function classifyDnssecAlgorithm(
  algId: number,
  keyTag?: number,
  flags?: number,
  keyBits?: number,
  keyBytes?: number,
): DnssecAlgorithmInfo {
  const sizeFields = {
    ...(keyBits !== undefined ? { keyBits } : {}),
    ...(keyBytes !== undefined ? { keyBytes } : {}),
  };

  switch (algId) {
    case 13:
      return {
        id: 13,
        name: 'ECDSAP256SHA256',
        keyTag,
        flags,
        ...sizeFields,
        verdict: 'PP_26_4956_EXPOSED',
        note: '256-bit ECC (P-256) DNSSEC key — inventoried under NSA PP-26-4956. Consider ECDSAP384SHA384 (Alg 14) interim migration and track IETF DNSOP PQC DNSSEC.',
      };
    case 15:
      return {
        id: 15,
        name: 'ED25519',
        keyTag,
        flags,
        ...sizeFields,
        verdict: 'PP_26_4956_EXPOSED',
        note: '256-bit ECC (Ed25519) DNSSEC key — inventoried under NSA PP-26-4956. Track IETF DNSOP ML-DSA/SLH-DSA DNSSEC standardization.',
      };
    case 14:
      return {
        id: 14,
        name: 'ECDSAP384SHA384',
        keyTag,
        flags,
        ...sizeFields,
        verdict: 'CNSA_1_INTERIM',
        note: '384-bit ECC (P-384) DNSSEC key — aligns with CNSA 1.0 interim floor while staying compact inside the 1,232 B UDP MTU.',
      };
    case 16:
      return {
        id: 16,
        name: 'ED448',
        keyTag,
        flags,
        ...sizeFields,
        verdict: 'CNSA_1_INTERIM',
        note: 'Ed448 DNSSEC key — exceeds 256-bit ECC floor as an interim posture.',
      };
    case 5:
      return {
        id: 5,
        name: 'RSASHA1',
        keyTag,
        flags,
        ...sizeFields,
        verdict: 'PP_26_4956_EXPOSED',
        note: 'Deprecated SHA-1 DNSSEC signing algorithm — rotate off SHA-1 immediately.',
      };
    case 7:
      return {
        id: 7,
        name: 'RSASHA1-NSEC3-SHA1',
        keyTag,
        flags,
        ...sizeFields,
        verdict: 'PP_26_4956_EXPOSED',
        note: 'Deprecated SHA-1 DNSSEC signing algorithm — rotate off SHA-1 immediately.',
      };
    case 3:
    case 6:
      return {
        id: algId,
        name: algId === 3 ? 'DSA' : 'DSA-NSEC3-SHA1',
        keyTag,
        flags,
        ...sizeFields,
        verdict: 'PP_26_4956_EXPOSED',
        note: 'Deprecated DSA DNSSEC algorithm — replace immediately.',
      };
    case 8:
    case 10: {
      const algName = algId === 8 ? 'RSASHA256' : 'RSASHA512';
      if (keyBits !== undefined && keyBits > 0 && keyBits < 2048) {
        return {
          id: algId,
          name: algName,
          keyTag,
          flags,
          ...sizeFields,
          verdict: 'PP_26_4956_EXPOSED',
          note: `CRITICAL: ${algName} uses a classically weak RSA-${keyBits} key (< 2048 bits) — rotate to ECDSA P-384 (Alg 14) to strengthen without blowing the 1,232 B UDP MTU.`,
        };
      }
      return {
        id: algId,
        name: algName,
        keyTag,
        flags,
        ...sizeFields,
        verdict: 'CNSA_1_INTERIM',
        note: keyBits
          ? `${algName} (RSA-${keyBits}) DNSSEC signing key — ${keyBits >= 3072 ? 'meets CNSA 1.0 3072-bit interim floor' : 'below 3072-bit interim floor; prefer ECDSA P-384 (Alg 14) to avoid >1,232 B UDP fragmentation'}.`
          : `${algName} DNSSEC signing key — meets interim floor when KSK/ZSK modulus >= 3072 bits.`,
      };
    }
    default:
      return {
        id: algId,
        name: `DNSSEC-ALG-${algId}`,
        keyTag,
        flags,
        ...sizeFields,
        verdict: 'INCONCLUSIVE',
        note: `Unclassified DNSSEC algorithm ID ${algId}.`,
      };
  }
}

async function measureDnsWireAndTcp(
  domain: string,
  enabled: boolean,
  algorithms: DnssecAlgorithmInfo[],
): Promise<DnssecSizeCheck> {
  // 1. Resolve authoritative NS records and validate public IP via SSRF guard before dialing TCP/53
  let tcpFallbackStatus: DnsTcpStatus = 'skipped';
  let tcpTestedServer: string | undefined;
  let dnskeyPacket: Buffer | undefined;
  let soaPacket: Buffer | undefined;
  let source: DnssecSizeCheck['source'] = 'estimated';

  const nsList = await withTimeout(dns.promises.resolveNs(domain), DNS_TIMEOUT_MS);
  const candidateNs = (nsList ?? [])
    .map((ns) => ns.trim().toLowerCase().replace(/\.$/, ''))
    .filter(Boolean)
    .slice(0, 2);

  for (const nsHost of candidateNs) {
    try {
      const validated = await validatePublicHostname(nsHost);
      tcpTestedServer = nsHost;
      const dnskeyQuery = buildDnsQueryPacket(domain, DNS_TYPE_DNSKEY, {
        doBit: true,
        recursionDesired: false,
        udpPayloadSize: 4096,
      });
      const soaQuery = buildDnsQueryPacket(domain, DNS_TYPE_SOA, {
        doBit: true,
        recursionDesired: false,
        udpPayloadSize: 4096,
      });

      const [dnskeyTcp, soaTcp] = await Promise.all([
        queryDnsTcp(validated.ip, dnskeyQuery, DNS_TCP_TIMEOUT_MS),
        queryDnsTcp(validated.ip, soaQuery, DNS_TCP_TIMEOUT_MS),
      ]);

      tcpFallbackStatus = dnskeyTcp.status === 'open' || soaTcp.status === 'open' ? 'open' : dnskeyTcp.status;
      if (dnskeyTcp.status === 'open' && dnskeyTcp.packet) {
        dnskeyPacket = dnskeyTcp.packet;
        source = 'authoritative_tcp';
      }
      if (soaTcp.status === 'open' && soaTcp.packet) {
        soaPacket = soaTcp.packet;
      }
      if (tcpFallbackStatus === 'open') break;
    } catch {
      // SSRF blocked or NS lookup failed — skip this NS
    }
  }

  // 2. Fallback to RFC 8484 binary DoH for exact wire-format byte count if TCP/53 was unavailable
  if (enabled && (!dnskeyPacket || !soaPacket)) {
    const [dohDnskey, dohSoa] = await Promise.all([
      dnskeyPacket ? Promise.resolve(dnskeyPacket) : queryDohWire(domain, DNS_TYPE_DNSKEY),
      soaPacket ? Promise.resolve(soaPacket) : queryDohWire(domain, DNS_TYPE_SOA),
    ]);
    if (!dnskeyPacket && dohDnskey) {
      dnskeyPacket = dohDnskey;
      source = 'doh_wire';
    }
    if (!soaPacket && dohSoa) {
      soaPacket = dohSoa;
    }
  }

  const parsedDnskey = dnskeyPacket ? parseDnsWireResponse(dnskeyPacket) : null;
  const parsedSoa = soaPacket ? parseDnsWireResponse(soaPacket) : null;

  return buildDnssecSizeCheck({
    enabled,
    algorithms,
    dnskeyResponseBytes: enabled ? parsedDnskey?.totalBytes : undefined,
    signedAnswerBytes: enabled && parsedSoa?.rrsigCount ? parsedSoa.totalBytes : undefined,
    rrsigCount: parsedDnskey?.rrsigCount,
    rrsigRdataBytes: parsedDnskey?.rrsigRdataBytes,
    source,
    tcpFallbackStatus,
    tcpTestedServer,
  });
}

async function auditDnssec(domain: string): Promise<DnssecInfo> {
  const res = await queryDoh(domain, 'DNSKEY');
  if (!res) {
    return {
      enabled: false,
      authenticatedData: false,
      algorithms: [],
      verdict: 'INCONCLUSIVE',
      summary: 'DoH DNSKEY lookup unavailable or timed out.',
      error: 'doh_unavailable',
    };
  }

  const ad = Boolean(res.AD);
  const answers = (res.Answer ?? []).filter((a) => a.type === 48);

  if (answers.length === 0) {
    const sizeCheck = await measureDnsWireAndTcp(domain, false, []).catch(() => undefined);
    return {
      enabled: false,
      authenticatedData: ad,
      algorithms: [],
      ...(sizeCheck ? { sizeCheck } : {}),
      verdict: 'INCONCLUSIVE',
      summary: 'DNSSEC is not enabled for this zone (no DNSKEY records published).',
    };
  }

  const algorithms: DnssecAlgorithmInfo[] = [];
  const seenKeyFingerprints = new Set<string>();

  for (const ans of answers) {
    const parts = ans.data.trim().split(/\s+/);
    if (parts.length < 4) continue;
    const flags = Number.parseInt(parts[0]!, 10);
    const protocol = Number.parseInt(parts[1]!, 10);
    const algId = Number.parseInt(parts[2]!, 10);
    const pubKey = parts.slice(3).join('');
    if (!Number.isFinite(algId)) continue;

    const keyTag =
      Number.isFinite(flags) && Number.isFinite(protocol)
        ? computeDnskeyTag(flags, protocol, algId, pubKey)
        : undefined;
    const dedupeKey = `${algId}:${flags}:${keyTag ?? pubKey.slice(0, 12)}`;
    if (seenKeyFingerprints.has(dedupeKey)) continue;
    seenKeyFingerprints.add(dedupeKey);

    const { keyBits, keyBytes } = extractDnskeyKeySize(algId, pubKey);
    algorithms.push(
      classifyDnssecAlgorithm(
        algId,
        keyTag,
        Number.isFinite(flags) ? flags : undefined,
        keyBits,
        keyBytes,
      ),
    );
  }

  if (algorithms.length === 0) {
    return {
      enabled: true,
      authenticatedData: ad,
      algorithms: [],
      verdict: 'INCONCLUSIVE',
      summary: 'DNSKEY records present but could not parse algorithm identifiers.',
    };
  }

  const sizeCheck = await measureDnsWireAndTcp(domain, true, algorithms).catch(() => undefined);
  const verdict = worstVerdict(algorithms.map((a) => a.verdict));
  const uniqueNames = [
    ...new Set(
      algorithms.map((a) => `${a.name}${a.keyBits && (a.id === 8 || a.id === 10) ? ` RSA-${a.keyBits}` : ''} (Alg ${a.id})`),
    ),
  ].join(', ');
  const summary =
    verdict === 'PP_26_4956_EXPOSED'
      ? `DNSSEC active (AD=${ad ? 'true' : 'false'}) using ${uniqueNames} — flagged in PP-26-4956 256-bit ECC / legacy inventory.`
      : `DNSSEC active (AD=${ad ? 'true' : 'false'}) using ${uniqueNames} — CNSA 1.0 interim posture.`;

  return {
    enabled: true,
    authenticatedData: ad,
    algorithms,
    ...(sizeCheck ? { sizeCheck } : {}),
    verdict,
    summary,
  };
}

/**
 * Pure parser for an RFC 8461 MTA-STS policy file (`/.well-known/mta-sts.txt`).
 */
export function parseMtaStsPolicy(text: string): {
  mode?: 'enforce' | 'testing' | 'none';
  maxAge?: number;
  mxPatterns: string[];
} {
  let mode: 'enforce' | 'testing' | 'none' | undefined;
  let maxAge: number | undefined;
  const mxPatterns: string[] = [];

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || !line.includes(':')) continue;
    const idx = line.indexOf(':');
    const key = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();

    if (key === 'mode') {
      const m = value.toLowerCase();
      if (m === 'enforce' || m === 'testing' || m === 'none') {
        mode = m;
      }
    } else if (key === 'max_age') {
      const parsed = Number.parseInt(value, 10);
      if (Number.isFinite(parsed) && parsed >= 0) {
        maxAge = parsed;
      }
    } else if (key === 'mx' && value) {
      mxPatterns.push(value);
    }
  }

  return { mode, maxAge, mxPatterns };
}

export async function resolveTxtRecordsWithChunks(hostname: string): Promise<string[][]> {
  const records = await withTimeout(dns.promises.resolveTxt(hostname), DNS_TIMEOUT_MS);
  return records ?? [];
}

async function resolveTxtStrings(hostname: string): Promise<string[]> {
  const records = await resolveTxtRecordsWithChunks(hostname);
  return records.map((chunks) => chunks.join(''));
}

async function auditMtaSts(domain: string): Promise<MtaStsInfo> {
  const txts = await resolveTxtStrings(`_mta-sts.${domain}`);
  const stsRecord = txts.find((t) => /^v=STSv1\b/i.test(t.trim()));

  if (!stsRecord) {
    return {
      hasRecord: false,
      policyFetched: false,
      verdict: 'PP_26_4956_EXPOSED',
      summary:
        'No _mta-sts TXT record published — inbound SMTP lacks anti-downgrade STARTTLS enforcement.',
    };
  }

  const policyHost = `mta-sts.${domain}`;
  try {
    await validatePublicHostname(policyHost);
    const res = await fetch(`https://${policyHost}/.well-known/mta-sts.txt`, {
      redirect: 'error',
      headers: {
        Accept: 'text/plain',
        'User-Agent': 'quantafeed/0.1.0',
      },
      signal: AbortSignal.timeout(MTA_STS_FETCH_TIMEOUT_MS),
    });

    if (!res.ok) {
      return {
        hasRecord: true,
        record: stsRecord,
        policyFetched: false,
        verdict: 'PP_26_4956_EXPOSED',
        summary: `_mta-sts TXT exists, but https://${policyHost}/.well-known/mta-sts.txt returned HTTP ${res.status}.`,
      };
    }

    // The policy host is attacker-controlled: never buffer more than 64 KB of it.
    const body = await readTextCapped(res, 64 * 1024);
    const parsed = parseMtaStsPolicy(body);

    if (parsed.mode === 'enforce') {
      return {
        hasRecord: true,
        record: stsRecord,
        policyFetched: true,
        mode: parsed.mode,
        maxAge: parsed.maxAge,
        mxPatterns: parsed.mxPatterns,
        verdict: 'CNSA_1_INTERIM',
        summary: `MTA-STS enforced (max_age=${parsed.maxAge ?? 0}s, ${parsed.mxPatterns.length} MX pattern(s)) — blocks plaintext SMTP downgrade.`,
      };
    }

    if (parsed.mode === 'testing') {
      return {
        hasRecord: true,
        record: stsRecord,
        policyFetched: true,
        mode: parsed.mode,
        maxAge: parsed.maxAge,
        mxPatterns: parsed.mxPatterns,
        verdict: 'CNSA_1_INTERIM',
        summary:
          'MTA-STS policy is in testing mode — upgrade to mode: enforce once TLS-RPT telemetry is clean.',
      };
    }

    return {
      hasRecord: true,
      record: stsRecord,
      policyFetched: true,
      mode: parsed.mode ?? 'none',
      maxAge: parsed.maxAge,
      mxPatterns: parsed.mxPatterns,
      verdict: 'PP_26_4956_EXPOSED',
      summary: 'MTA-STS policy sets mode: none — STARTTLS downgrade protection is inactive.',
    };
  } catch {
    return {
      hasRecord: true,
      record: stsRecord,
      policyFetched: false,
      verdict: 'PP_26_4956_EXPOSED',
      summary: `_mta-sts TXT exists, but policy fetch from https://${policyHost}/.well-known/mta-sts.txt failed or redirected.`,
    };
  }
}

async function auditDane(primaryMx?: string): Promise<DaneInfo> {
  if (!primaryMx) {
    return {
      hasTlsa: false,
      records: [],
      verdict: 'INCONCLUSIVE',
      summary: 'No MX host available to query DANE/TLSA records.',
    };
  }

  const cleanMx = primaryMx.toLowerCase().replace(/\.$/, '');
  const res = await queryDoh(`_25._tcp.${cleanMx}`, 'TLSA');
  const answers = (res?.Answer ?? []).filter((a) => a.type === 52);

  if (answers.length === 0) {
    return {
      hasTlsa: false,
      records: [],
      verdict: 'INCONCLUSIVE',
      summary: `No DANE/TLSA record published at _25._tcp.${cleanMx} (optional defense-in-depth requiring DNSSEC).`,
    };
  }

  const records: DaneTlsaRecord[] = [];
  for (const ans of answers) {
    const parts = ans.data.trim().split(/\s+/);
    if (parts.length < 4) continue;
    const usage = Number.parseInt(parts[0]!, 10);
    const selector = Number.parseInt(parts[1]!, 10);
    const matchingType = Number.parseInt(parts[2]!, 10);
    if (!Number.isFinite(usage) || !Number.isFinite(selector) || !Number.isFinite(matchingType)) {
      continue;
    }
    records.push({
      mxHost: cleanMx,
      usage,
      selector,
      matchingType,
      raw: ans.data.trim(),
    });
  }

  return {
    hasTlsa: records.length > 0,
    records,
    verdict: records.length > 0 ? 'CNSA_1_INTERIM' : 'INCONCLUSIVE',
    summary:
      records.length > 0
        ? `DANE/TLSA published for ${cleanMx} (${records.length} record(s), DNSSEC-authenticated SMTP TLS pinning).`
        : `No valid DANE/TLSA record parsed for ${cleanMx}.`,
  };
}

/**
 * Infers likely DKIM selectors from SPF include directives.
 */
export function inferDkimSelectorsFromSpf(spfRecord?: string): string[] {
  if (!spfRecord) return [];
  const lower = spfRecord.toLowerCase();
  const extra: string[] = [];

  if (lower.includes('mailgun')) extra.push('smtp', 'krs', 'pic', 'mg');
  if (lower.includes('sendgrid')) extra.push('em', 's1', 's2');
  if (lower.includes('amazonses')) extra.push('amazonses');
  if (lower.includes('mtasv.net') || lower.includes('postmark')) extra.push('pm', '20230601');
  if (lower.includes('hubspot')) extra.push('hs1', 'hs2');
  if (lower.includes('zendesk')) extra.push('zendesk1', 'zendesk2');
  if (lower.includes('protonmail')) extra.push('protonmail', 'protonmail2');
  if (lower.includes('zoho')) extra.push('zmail');
  if (lower.includes('fastmail')) extra.push('fm1', 'fm2');

  return extra;
}

/**
 * Parses a DKIM TXT record (`v=DKIM1; k=rsa; p=...`), validates RFC 1035 split-TXT
 * reassembly health, and extracts exact key type and bit length from its SPKI DER
 * public key (or raw 32-byte RFC 8463 Ed25519 key).
 */
export function parseDkimRecord(
  selector: string,
  recordName: string,
  txtInput: string | string[],
): DkimRecordInfo | null {
  const chunks = Array.isArray(txtInput) ? txtInput : [txtInput];
  const txtValue = chunks.join('');
  const chunkCount = chunks.length;
  const maxChunkBytes = chunks.reduce((max, c) => Math.max(max, Buffer.byteLength(c, 'utf8')), 0);
  const totalTxtBytes = Buffer.byteLength(txtValue, 'utf8');

  const tags = new Map<string, string>();
  for (const part of txtValue.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const k = part.slice(0, eqIdx).trim().toLowerCase();
    const v = part.slice(eqIdx + 1).trim();
    if (k) tags.set(k, v);
  }

  const pRaw = tags.get('p');
  if (pRaw === undefined) return null;
  const pClean = pRaw.replace(/\s+/g, '');
  if (!pClean) {
    // Empty p= means explicitly revoked DKIM key — not an active signing key
    return null;
  }

  const declaredK = (tags.get('k') ?? 'rsa').toLowerCase();
  const hasStrayQuotes = /["']/.test(pClean);
  const base64SyntaxValid =
    !hasStrayQuotes &&
    /^[A-Za-z0-9+/]+={0,2}$/.test(pClean) &&
    pClean.length % 4 !== 1;
  const der = base64SyntaxValid ? Buffer.from(pClean, 'base64') : Buffer.alloc(0);
  const rawKeyPrefix = pClean.slice(0, 24);

  const chunkMeta = {
    chunkCount,
    totalTxtBytes,
    maxChunkBytes,
  };

  // RFC 8463: DKIM Ed25519 encodes the raw 32-byte public key directly in p=
  if (declaredK === 'ed25519' && base64SyntaxValid && der.length === 32) {
    const healthNote =
      chunkCount > 1
        ? `${chunkCount} split TXT chunks (${totalTxtBytes} B total) reassembled cleanly into a valid 32-byte Ed25519 key.`
        : `Single TXT string (${totalTxtBytes} B) decoded cleanly into a valid 32-byte Ed25519 key.`;
    return {
      selector,
      recordName,
      keyType: 'Ed25519',
      keyBits: 256,
      rawKeyPrefix,
      ...chunkMeta,
      reassemblyValid: true,
      healthNote,
      verdict: 'PP_26_4956_EXPOSED',
      note: '256-bit ECC Ed25519 DKIM key — inventoried under NSA PP-26-4956 (classical 256-bit ECC).',
    };
  }

  let keyType = declaredK.toUpperCase();
  let keyBits: number | undefined;
  let spkiParsedCleanly = false;

  if (base64SyntaxValid && der.length > 0) {
    // Primary: Node crypto SPKI parser for exact RSA modulus / EC / EdDSA details
    try {
      const pubKey = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
      const details = pubKey.asymmetricKeyDetails;
      const asymType = pubKey.asymmetricKeyType;

      if (asymType === 'rsa' || asymType === 'rsa-pss') {
        keyType = 'RSA';
        keyBits = details?.modulusLength;
        spkiParsedCleanly = Boolean(keyBits && keyBits >= 512);
      } else if (asymType === 'ed25519') {
        keyType = 'Ed25519';
        keyBits = 256;
        spkiParsedCleanly = true;
      } else if (asymType === 'ed448') {
        keyType = 'Ed448';
        keyBits = 448;
        spkiParsedCleanly = true;
      } else if (asymType === 'ec') {
        keyType = `EC (${details?.namedCurve ?? 'unknown'})`;
        if (details?.namedCurve === 'prime256v1' || details?.namedCurve === 'P-256') keyBits = 256;
        else if (details?.namedCurve === 'secp384r1' || details?.namedCurve === 'P-384') keyBits = 384;
        else if (details?.namedCurve === 'secp521r1' || details?.namedCurve === 'P-521') keyBits = 521;
        spkiParsedCleanly = true;
      }
    } catch {
      // Fallback to pure-TS ASN.1 SPKI DER parser
      try {
        const parsed = parseSpkiDerDetails(der);
        keyType = parsed.keyAlgorithm;
        keyBits = parsed.keyBits || undefined;
        spkiParsedCleanly = Boolean(keyType && (keyType !== 'RSA' || (keyBits && keyBits >= 512)));
      } catch {
        spkiParsedCleanly = false;
      }
    }
  }

  const keyTypeMismatch =
    spkiParsedCleanly &&
    ((declaredK === 'rsa' && keyType !== 'RSA') ||
      (declaredK === 'ed25519' && keyType !== 'Ed25519'));

  const reassemblyValid = base64SyntaxValid && spkiParsedCleanly && !keyTypeMismatch;

  let healthWarning: string | undefined;
  let healthNote: string;

  if (!reassemblyValid) {
    const looksTruncatedAt255 =
      totalTxtBytes >= 240 && totalTxtBytes <= 265 && chunkCount === 1;
    healthWarning = hasStrayQuotes
      ? `DKIM p= contains stray quote characters after TXT reassembly — likely broken multi-string quoting across the 255-byte RFC 1035 TXT limit.`
      : looksTruncatedAt255
        ? `DKIM public key failed SPKI decoding at ${totalTxtBytes} B in 1 TXT chunk — record appears truncated at the 255-byte DNS TXT string limit.`
        : keyTypeMismatch
          ? `DKIM declares k=${declaredK} but reassembled SPKI key decoded as ${keyType}.`
          : `DKIM p= (${chunkCount} TXT chunk${chunkCount === 1 ? '' : 's'}, ${totalTxtBytes} B) did not reassemble into a valid ${declaredK.toUpperCase()} public key — receivers will fail DKIM verification.`;
    healthNote = healthWarning;
  } else if (chunkCount > 1) {
    healthNote = `${chunkCount} split TXT chunks (${totalTxtBytes} B total, max chunk ${maxChunkBytes} B <= 255 B) reassembled cleanly into a valid ${keyType}${keyBits ? `-${keyBits}` : ''} public key.`;
  } else {
    healthNote = `Single TXT string (${totalTxtBytes} B) decoded cleanly into a valid ${keyType}${keyBits ? `-${keyBits}` : ''} public key.${keyType === 'RSA' && (keyBits ?? 0) <= 1024 ? ' Upgrading to RSA-2048/3072 will require splitting across 2–3 quoted <=255 B TXT strings.' : ''}`;
  }

  let verdict: PqcVerdict;
  let note: string;

  if (!reassemblyValid) {
    verdict = 'PP_26_4956_EXPOSED';
    note = `BROKEN DKIM RECORD: ${healthWarning}`;
  } else if (keyType === 'RSA') {
    if ((keyBits ?? 0) > 0 && (keyBits ?? 0) < 2048) {
      verdict = 'PP_26_4956_EXPOSED';
      note = `CRITICAL: RSA-${keyBits} DKIM key is classically weak and easily factored — rotate immediately to RSA-2048 or RSA-3072+.`;
    } else if ((keyBits ?? 0) < 3072) {
      verdict = 'PP_26_4956_EXPOSED';
      note = `RSA-${keyBits ?? 2048} legacy stopgap — below CNSA 1.0 3072-bit interim floor. Plan migration to RSA-3072+ where DNS provider & ESP allow, and verify split-TXT reassembly after rotating.`;
    } else {
      verdict = 'CNSA_1_INTERIM';
      note = `RSA-${keyBits} DKIM key meets NSA CNSA 1.0 3072-bit interim floor.`;
    }
  } else if (keyType === 'Ed25519' || (keyType.startsWith('EC') && (keyBits ?? 256) <= 256)) {
    verdict = 'PP_26_4956_EXPOSED';
    note = `${keyType} (256-bit ECC) DKIM key — inventoried under NSA PP-26-4956.`;
  } else if (keyType === 'Ed448' || (keyType.startsWith('EC') && (keyBits ?? 0) >= 384)) {
    verdict = 'CNSA_1_INTERIM';
    note = `${keyType} DKIM key meets CNSA 1.0 interim curve floor.`;
  } else {
    verdict = 'INCONCLUSIVE';
    note = `DKIM key (${keyType}${keyBits ? `-${keyBits}` : ''}) detected.`;
  }

  return {
    selector,
    recordName,
    keyType,
    keyBits,
    rawKeyPrefix,
    ...chunkMeta,
    reassemblyValid,
    healthNote,
    ...(healthWarning ? { healthWarning } : {}),
    verdict,
    note,
  };
}

async function auditDkimSelectors(domain: string, spfRecord?: string): Promise<DkimRecordInfo[]> {
  const selectorSet = new Set<string>([
    ...BASE_DKIM_SELECTORS,
    ...inferDkimSelectorsFromSpf(spfRecord),
  ]);
  const selectors = [...selectorSet].slice(0, 18);

  const results = await Promise.all(
    selectors.map(async (selector) => {
      const recordName = `${selector}._domainkey.${domain}`;
      const txtRecords = await resolveTxtRecordsWithChunks(recordName);
      for (const chunks of txtRecords) {
        const joined = chunks.join('');
        if (joined.includes('p=')) {
          const parsed = parseDkimRecord(selector, recordName, chunks);
          if (parsed) return parsed;
        }
      }
      return null;
    }),
  );

  return results.filter((item): item is DkimRecordInfo => item !== null);
}

function detectMailProvider(exchange: string): string | undefined {
  const lower = exchange.toLowerCase().replace(/\.$/, '');
  if (lower.endsWith('google.com') || lower.endsWith('googlemail.com')) return 'Google Workspace';
  if (lower.endsWith('protection.outlook.com')) return 'Microsoft 365';
  if (lower.endsWith('pphosted.com')) return 'Proofpoint';
  if (lower.endsWith('mimecast.com')) return 'Mimecast';
  if (lower.endsWith('messagingengine.com')) return 'Fastmail';
  if (lower.endsWith('protonmail.ch')) return 'Proton Mail';
  if (lower.endsWith('mx.cloudflare.net')) return 'Cloudflare Email Routing';
  if (lower.endsWith('amazonses.com')) return 'Amazon SES';
  if (lower.endsWith('mailgun.org')) return 'Mailgun';
  if (lower.endsWith('postmarkapp.com')) return 'Postmark';
  if (lower.endsWith('sendgrid.net')) return 'Twilio SendGrid';
  if (lower.endsWith('zoho.com')) return 'Zoho Mail';
  return undefined;
}

function buildDkimVerifyCommand(recordName: string): string {
  return `dig +short TXT ${recordName} | tr -d '" \\n' | sed 's/.*p=\\([^;]*\\).*/\\1/' | base64 -d | openssl pkey -pubin -inform DER -text -noout | head -n 2`;
}

function buildEmailDnsRemediations(
  domain: string,
  dnssec: DnssecInfo,
  mtaSts: MtaStsInfo,
  dkim: DkimRecordInfo[],
  mxHosts: MxHostResult[],
): RemediationDiff[] {
  const remediations: RemediationDiff[] = [];

  if (!mtaSts.hasRecord || mtaSts.mode !== 'enforce') {
    remediations.push({
      id: `email-mta-sts-${domain}`,
      title: !mtaSts.hasRecord
        ? 'Publish enforced MTA-STS policy to block STARTTLS downgrade'
        : 'Promote MTA-STS policy from testing/none to enforce',
      stack: 'Email Transport (MTA-STS)',
      severity: !mtaSts.hasRecord ? 'high' : 'medium',
      verdict: !mtaSts.hasRecord ? 'PP_26_4956_EXPOSED' : 'CNSA_1_INTERIM',
      clock: 'hndl_kex',
      summary:
        'Without enforced MTA-STS, active network attackers can strip STARTTLS and force plaintext SMTP delivery.',
      nsaClause: 'NSA PP-26-4956 Action 2 (Protect Transport Channels)',
      before: mtaSts.hasRecord ? `mode: ${mtaSts.mode ?? 'testing'}` : '; No _mta-sts TXT record',
      after: [
        `_mta-sts.${domain}. 300 IN TXT "v=STSv1; id=20261203"`,
        `# https://mta-sts.${domain}/.well-known/mta-sts.txt`,
        'version: STSv1',
        'mode: enforce',
        `mx: ${mxHosts[0]?.exchange ?? `*.${domain}`}`,
        'max_age: 604800',
      ].join('\n'),
      docsUrl: 'https://datatracker.ietf.org/doc/html/rfc8461',
      watchOutFor:
        'Roll out in mode: testing with a _smtp._tls TLS-RPT record first; jumping straight to mode: enforce with a stale MX pattern or mismatched MX certificate will bounce inbound mail.',
    });
  }

  const brokenDkim = dkim.filter((d) => d.reassemblyValid === false);
  for (const key of brokenDkim) {
    remediations.push({
      id: `email-dkim-broken-${key.selector}`,
      title: `Fix malformed split-TXT DKIM record "${key.selector}"`,
      stack: 'Email Authentication (DKIM)',
      severity: 'critical',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary:
        key.healthWarning ??
        `DKIM selector ${key.recordName} did not reassemble into a valid public key; receiving mail servers will fail DKIM signature verification.`,
      nsaClause: 'RFC 6376 / RFC 1035 (DKIM TXT Chunk Reassembly)',
      command: buildDkimVerifyCommand(key.recordName),
      docsUrl: 'https://datatracker.ietf.org/doc/html/rfc6376',
      watchOutFor:
        'DNS TXT strings max out at 255 bytes each. Ensure your DNS provider splits p= into adjacent quoted strings without injecting spaces, stray quotes, or truncation, then re-verify with dig + openssl before routing mail.',
    });
  }

  const weakDkim = dkim.filter(
    (d) => d.reassemblyValid !== false && d.keyType === 'RSA' && (d.keyBits ?? 0) < 2048,
  );
  for (const key of weakDkim) {
    remediations.push({
      id: `email-dkim-weak-${key.selector}`,
      title: `Rotate critical RSA-${key.keyBits} DKIM selector "${key.selector}" immediately`,
      stack: 'Email Authentication (DKIM)',
      severity: 'critical',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary: `DKIM selector ${key.recordName} uses a classically weak RSA-${key.keyBits} key that can be factored to forge domain email. Publish a new RSA-2048/3072 selector, verify split-TXT reassembly, then switch signing.`,
      nsaClause: 'NSA PP-26-4956 Action 1 & CNSA 1.0 Minimum Key Sizes',
      before: `${key.recordName} ; RSA-${key.keyBits}`,
      after: `${key.recordName} ; Rotate to RSA-2048/3072 in email provider DKIM settings, then verify reassembly`,
      command: buildDkimVerifyCommand(key.recordName),
      docsUrl: 'https://datatracker.ietf.org/doc/html/rfc8301',
      watchOutFor:
        'RSA-2048 (~392 chars) and RSA-3072 (~550 chars) exceed the 255-byte RFC 1035 TXT string limit and must be split into 2–3 quoted chunks. Always verify the live record reassembles cleanly with dig + openssl after rotating.',
    });
  }

  const rsa2048Dkim = dkim.filter(
    (d) =>
      d.reassemblyValid !== false &&
      d.keyType === 'RSA' &&
      (d.keyBits ?? 0) >= 2048 &&
      (d.keyBits ?? 0) < 3072,
  );
  for (const key of rsa2048Dkim.slice(0, 2)) {
    remediations.push({
      id: `email-dkim-3072-${key.selector}`,
      title: `Plan RSA-3072 DKIM upgrade for selector "${key.selector}" (verify split TXT after rotating)`,
      stack: 'Email Authentication (DKIM)',
      severity: 'medium',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'cnsa2_2027',
      summary: `DKIM selector ${key.recordName} uses RSA-${key.keyBits}, below the CNSA 1.0 3072-bit interim floor. Rotate via a new selector where your email provider supports 3072-bit keys, then verify the split TXT record reassembles to a valid 3072-bit key before switching active signing.`,
      nsaClause: 'NSA PP-26-4956 Action 1 & CNSA 1.0 Minimum Key Sizes',
      before: `${key.recordName} ; RSA-${key.keyBits} (2 TXT chunks)`,
      after: `${key.selector}2._domainkey.${domain} ; RSA-3072 (3 split <=255 B TXT chunks) — verify reassembly before cutover`,
      command: buildDkimVerifyCommand(key.recordName),
      docsUrl: 'https://datatracker.ietf.org/doc/html/rfc8301',
      watchOutFor:
        'DKIM RSA-3072 (~550 chars) requires 3 split <=255-byte TXT chunks—check that your DNS host does not silently truncate or misquote chunks, verify reassembly after rotating, and confirm provider support (Microsoft 365 and some ESPs currently cap DKIM at 2048-bit).',
    });
  }

  const dnssecTcpWarn =
    dnssec.sizeCheck?.tcpFallbackStatus === 'refused'
      ? ' Authoritative TCP/53 refused connections—fix TCP/53 first or large DNSSEC answers will fail.'
      : '';

  if (dnssec.enabled && dnssec.verdict === 'PP_26_4956_EXPOSED') {
    const algs = [...new Set(dnssec.algorithms.map((a) => a.name))].join(', ');
    remediations.push({
      id: `dnssec-alg-inventory-${domain}`,
      title: `Inventory DNSSEC ${algs} keys & evaluate Alg 14 (ECDSAP384SHA384)`,
      stack: 'DNSSEC',
      severity: 'info',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'pki_staged',
      summary:
        'DNSSEC currently signs the zone with 256-bit ECC or legacy SHA-1 keys. Rotate SHA-1 immediately; for Alg 13/15 track IETF DNSOP PQC DNSSEC and consider Alg 14 interim.',
      nsaClause: 'NSA PP-26-4956 Action 1 (256-bit ECC Inventory)',
      before: `DNSKEY Algorithm: ${algs}`,
      after: 'DNSKEY Algorithm: 14 (ECDSAP384SHA384) interim -> ML-DSA / SLH-DSA when standardized',
      watchOutFor: `Wait for the finalized IETF DNSOP standard before attempting PQC ML-DSA in DNSSEC (ML-DSA keys + signatures exceed 3.8 KB, >3× the 1,232 B UDP limit). Even for Alg 14, follow RFC 6781 double-signing rollover and confirm authoritative TCP/53 works.${dnssecTcpWarn}`,
    });
  } else if (!dnssec.enabled && !dnssec.error) {
    remediations.push({
      id: `dnssec-enable-${domain}`,
      title: 'Enable DNSSEC (Algorithm 14 ECDSAP384SHA384)',
      stack: 'DNSSEC',
      severity: 'info',
      verdict: 'INCONCLUSIVE',
      clock: 'cnsa2_2027',
      summary:
        'Enabling DNSSEC protects DNS lookups and is a prerequisite for DANE/TLSA email certificate pinning.',
      nsaClause: 'NSA PP-26-4956 Action 2 (Infrastructure Integrity)',
      watchOutFor: `Choose ECDSA P-384 (Alg 14) rather than RSA-4096 to stay well under the 1,232 B EDNS0 UDP MTU, verify your registrar accepts Alg 14 DS records, and confirm TCP/53 is open before publishing DS records.${dnssecTcpWarn}`,
    });
  }

  for (const mx of mxHosts) {
    if (mx.port25Status === 'open' && mx.tlsResult && mx.verdict === 'PP_26_4956_EXPOSED') {
      remediations.push({
        id: `smtp-starttls-pqc-${mx.exchange}`,
        title: `Enable TLS 1.3 X25519MLKEM768 STARTTLS on MX ${mx.exchange}`,
        stack: 'SMTP STARTTLS',
        severity: 'high',
        verdict: 'PP_26_4956_EXPOSED',
        clock: 'hndl_kex',
        summary: `MX ${mx.exchange} accepted STARTTLS over port 25 using classical-only key exchange. Upgrade MTA to OpenSSL 3.5+ with X25519MLKEM768 enabled.`,
        nsaClause: 'NSA PP-26-4956 Action 2 (Hybrid PQC TLS 1.3)',
        before: 'tls_eecdh_auto_curves = X25519 prime256v1',
        after: 'tls_eecdh_auto_curves = X25519MLKEM768 X25519 secp384r1',
        watchOutFor:
          'Some older mail gateways choke on multi-packet ~1.5 KB ML-KEM ClientHellos and fall back to plaintext SMTP; keep classical curves in the fallback list and watch MTA TLS logs after rollout.',
      });
    }
  }

  return remediations;
}

/**
 * Runs a complete port-25-independent Email Transport & DNSSEC audit for a domain.
 */
export async function auditEmailAndDns(
  domain: string,
  options?: { skipPort25?: boolean },
): Promise<EmailDnsAudit> {
  const normalized = domain.trim().toLowerCase().replace(/\.$/, '');

  // Kick off root DNS lookups, DNSSEC DoH, MTA-STS, and MX resolution in parallel
  const [rootTxts, dmarcTxts, mxRecordsRaw, dnssec, mtaSts] = await Promise.all([
    resolveTxtStrings(normalized),
    resolveTxtStrings(`_dmarc.${normalized}`),
    withTimeout(dns.promises.resolveMx(normalized), DNS_TIMEOUT_MS),
    auditDnssec(normalized),
    auditMtaSts(normalized),
  ]);

  const spfRecord = rootTxts.find((t) => /^v=spf1\b/i.test(t.trim()));
  const dmarcRecord = dmarcTxts.find((t) => /^v=DMARC1\b/i.test(t.trim()));

  const sortedMx = [...(mxRecordsRaw ?? [])]
    .filter((m) => m.exchange && m.exchange.trim() !== '' && m.exchange !== '.')
    .sort((a, b) => a.priority - b.priority);

  const primaryMxExchange = sortedMx[0]?.exchange?.toLowerCase().replace(/\.$/, '');

  // Run DANE/TLSA, DKIM selector audit, and opportunistic Port 25 STARTTLS (top 2 MX) in parallel
  const mxToProbe = sortedMx.slice(0, 2);
  const [dane, dkim, probedTopMx] = await Promise.all([
    auditDane(primaryMxExchange),
    auditDkimSelectors(normalized, spfRecord),
    Promise.all(
      mxToProbe.map(async (mx): Promise<MxHostResult> => {
        const exchange = mx.exchange.toLowerCase().replace(/\.$/, '');
        const provider = detectMailProvider(exchange);

        if (options?.skipPort25) {
          return {
            exchange,
            priority: mx.priority,
            provider,
            port25Status: 'skipped',
            verdict: 'INCONCLUSIVE',
            summary: 'Port 25 STARTTLS probe skipped by configuration.',
          };
        }

        try {
          const smtpRes = await probeSmtpStarttls(exchange, 25, SMTP_TIMEOUT_MS);
          if (smtpRes.status === 'egress_blocked' || smtpRes.status === 'timeout') {
            return {
              exchange,
              priority: mx.priority,
              provider,
              port25Status: smtpRes.status,
              verdict: 'INCONCLUSIVE',
              summary:
                smtpRes.status === 'egress_blocked'
                  ? 'Outbound TCP/25 blocked by scanner network egress — not penalized; verify via MTA-STS/DANE or local CLI.'
                  : 'TCP/25 probe timed out (common when cloud egress filters port 25) — not penalized.',
            };
          }

          if (smtpRes.tlsResult) {
            return {
              exchange,
              priority: mx.priority,
              provider,
              port25Status: 'open',
              starttlsSupported: smtpRes.supported,
              tlsResult: smtpRes.tlsResult,
              verdict: smtpRes.tlsResult.verdict,
              summary: smtpRes.tlsResult.summary,
            };
          }

          return {
            exchange,
            priority: mx.priority,
            provider,
            port25Status: smtpRes.status,
            starttlsSupported: smtpRes.supported,
            verdict: smtpRes.supported ? 'INCONCLUSIVE' : 'PP_26_4956_EXPOSED',
            summary: smtpRes.supported
              ? `STARTTLS advertised by ${exchange}, but TLS handshake trace was inconclusive.`
              : `MX ${exchange} did not advertise STARTTLS over port 25.`,
          };
        } catch {
          return {
            exchange,
            priority: mx.priority,
            provider,
            port25Status: 'egress_blocked',
            verdict: 'INCONCLUSIVE',
            summary: 'Outbound TCP/25 unavailable from scanner environment — not penalized.',
          };
        }
      }),
    ),
  ]);

  // Append remaining MX records as skipped inventory entries
  const remainingMx: MxHostResult[] = sortedMx.slice(2, 6).map((mx) => {
    const exchange = mx.exchange.toLowerCase().replace(/\.$/, '');
    return {
      exchange,
      priority: mx.priority,
      provider: detectMailProvider(exchange),
      port25Status: 'skipped',
      verdict: 'INCONCLUSIVE',
      summary: 'Secondary MX recorded in inventory (top 2 MX hosts prioritized for probe).',
    };
  });

  const mxHosts = [...probedTopMx, ...remainingMx];

  // Aggregate port25Status across probed MX hosts
  let port25Status: Port25Status = 'skipped';
  if (probedTopMx.some((m) => m.port25Status === 'open')) {
    port25Status = 'open';
  } else if (probedTopMx.some((m) => m.port25Status === 'egress_blocked')) {
    port25Status = 'egress_blocked';
  } else if (probedTopMx.some((m) => m.port25Status === 'timeout')) {
    port25Status = 'timeout';
  }

  const effectiveMtaSts: MtaStsInfo =
    sortedMx.length === 0 && !mtaSts.hasRecord
      ? {
          ...mtaSts,
          verdict: 'INCONCLUSIVE',
          summary: 'No MX records published — domain does not receive inbound SMTP mail (MTA-STS not applicable).',
        }
      : mtaSts;

  // Compute overall verdict — NEVER penalizing when Port 25 egress is blocked/timed out
  const verdictInputs: PqcVerdict[] = [
    ...(sortedMx.length > 0 || effectiveMtaSts.hasRecord ? [effectiveMtaSts.verdict] : []),
    ...(dnssec.enabled ? [dnssec.verdict] : []),
    ...dkim.map((d) => d.verdict),
    ...mxHosts.filter((m) => m.port25Status === 'open').map((m) => m.verdict),
  ];
  const verdict = worstVerdict(verdictInputs);

  const remediations = buildEmailDnsRemediations(
    normalized,
    dnssec,
    effectiveMtaSts,
    dkim,
    mxHosts,
  ).filter((r) => !(sortedMx.length === 0 && r.id.startsWith('email-mta-sts-')));

  const summaryParts: string[] = [];
  summaryParts.push(
    dnssec.enabled
      ? `DNSSEC ${dnssec.algorithms.map((a) => a.name).join('/')}`
      : 'DNSSEC unsigned',
  );
  summaryParts.push(
    sortedMx.length === 0 && !effectiveMtaSts.hasRecord
      ? 'no MX (inbound email unused)'
      : effectiveMtaSts.policyFetched && effectiveMtaSts.mode
        ? `MTA-STS ${effectiveMtaSts.mode}`
        : effectiveMtaSts.hasRecord
          ? 'MTA-STS policy unreachable'
          : 'no MTA-STS',
  );
  summaryParts.push(`${dkim.length} DKIM key(s)`);
  if (port25Status === 'egress_blocked') {
    summaryParts.push('TCP/25 egress blocked (not penalized)');
  }

  return {
    domain: normalized,
    dnssec,
    mtaSts: effectiveMtaSts,
    dane,
    spfRecord,
    dmarcRecord,
    dkim,
    mxHosts,
    port25Status,
    verdict,
    summary: summaryParts.join(' · '),
    remediations,
  };
}
