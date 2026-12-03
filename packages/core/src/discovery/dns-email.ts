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
import type {
  DaneInfo,
  DaneTlsaRecord,
  DkimRecordInfo,
  DnssecAlgorithmInfo,
  DnssecInfo,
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
): DnssecAlgorithmInfo {
  switch (algId) {
    case 13:
      return {
        id: 13,
        name: 'ECDSAP256SHA256',
        keyTag,
        flags,
        verdict: 'PP_26_4956_EXPOSED',
        note: '256-bit ECC (P-256) DNSSEC key — inventoried under NSA PP-26-4956. Consider ECDSAP384SHA384 (Alg 14) interim migration and track IETF DNSOP PQC DNSSEC.',
      };
    case 15:
      return {
        id: 15,
        name: 'ED25519',
        keyTag,
        flags,
        verdict: 'PP_26_4956_EXPOSED',
        note: '256-bit ECC (Ed25519) DNSSEC key — inventoried under NSA PP-26-4956. Track IETF DNSOP ML-DSA/SLH-DSA DNSSEC standardization.',
      };
    case 14:
      return {
        id: 14,
        name: 'ECDSAP384SHA384',
        keyTag,
        flags,
        verdict: 'CNSA_1_INTERIM',
        note: '384-bit ECC (P-384) DNSSEC key — aligns with CNSA 1.0 interim floor while PQC DNSSEC standards finalize.',
      };
    case 16:
      return {
        id: 16,
        name: 'ED448',
        keyTag,
        flags,
        verdict: 'CNSA_1_INTERIM',
        note: 'Ed448 DNSSEC key — exceeds 256-bit ECC floor as an interim posture.',
      };
    case 5:
      return {
        id: 5,
        name: 'RSASHA1',
        keyTag,
        flags,
        verdict: 'PP_26_4956_EXPOSED',
        note: 'Deprecated SHA-1 DNSSEC signing algorithm — rotate off SHA-1 immediately.',
      };
    case 7:
      return {
        id: 7,
        name: 'RSASHA1-NSEC3-SHA1',
        keyTag,
        flags,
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
        verdict: 'PP_26_4956_EXPOSED',
        note: 'Deprecated DSA DNSSEC algorithm — replace immediately.',
      };
    case 8:
      return {
        id: 8,
        name: 'RSASHA256',
        keyTag,
        flags,
        verdict: 'CNSA_1_INTERIM',
        note: 'RSA/SHA-256 DNSSEC signing key — meets interim floor when KSK/ZSK modulus >= 3072 bits.',
      };
    case 10:
      return {
        id: 10,
        name: 'RSASHA512',
        keyTag,
        flags,
        verdict: 'CNSA_1_INTERIM',
        note: 'RSA/SHA-512 DNSSEC signing key — meets interim floor when KSK/ZSK modulus >= 3072 bits.',
      };
    default:
      return {
        id: algId,
        name: `DNSSEC-ALG-${algId}`,
        keyTag,
        flags,
        verdict: 'INCONCLUSIVE',
        note: `Unclassified DNSSEC algorithm ID ${algId}.`,
      };
  }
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
    return {
      enabled: false,
      authenticatedData: ad,
      algorithms: [],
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

    algorithms.push(classifyDnssecAlgorithm(algId, keyTag, Number.isFinite(flags) ? flags : undefined));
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

  const verdict = worstVerdict(algorithms.map((a) => a.verdict));
  const uniqueNames = [...new Set(algorithms.map((a) => `${a.name} (Alg ${a.id})`))].join(', ');
  const summary =
    verdict === 'PP_26_4956_EXPOSED'
      ? `DNSSEC active (AD=${ad ? 'true' : 'false'}) using ${uniqueNames} — flagged in PP-26-4956 256-bit ECC / legacy inventory.`
      : `DNSSEC active (AD=${ad ? 'true' : 'false'}) using ${uniqueNames} — CNSA 1.0 interim posture.`;

  return {
    enabled: true,
    authenticatedData: ad,
    algorithms,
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

async function resolveTxtStrings(hostname: string): Promise<string[]> {
  const records = await withTimeout(dns.promises.resolveTxt(hostname), DNS_TIMEOUT_MS);
  if (!records) return [];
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
 * Parses a DKIM TXT record (`v=DKIM1; k=rsa; p=...`) and extracts exact key type
 * and bit length from its SPKI DER public key (or raw 32-byte RFC 8463 Ed25519 key).
 */
export function parseDkimRecord(
  selector: string,
  recordName: string,
  txtValue: string,
): DkimRecordInfo | null {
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
  const der = Buffer.from(pClean, 'base64');
  const rawKeyPrefix = pClean.slice(0, 24);

  // RFC 8463: DKIM Ed25519 encodes the raw 32-byte public key directly in p=
  if (declaredK === 'ed25519' && der.length === 32) {
    return {
      selector,
      recordName,
      keyType: 'Ed25519',
      keyBits: 256,
      rawKeyPrefix,
      verdict: 'PP_26_4956_EXPOSED',
      note: '256-bit ECC Ed25519 DKIM key — inventoried under NSA PP-26-4956 (classical 256-bit ECC).',
    };
  }

  let keyType = declaredK.toUpperCase();
  let keyBits: number | undefined;

  // Primary: Node crypto SPKI parser for exact RSA modulus / EC / EdDSA details
  try {
    const pubKey = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    const details = pubKey.asymmetricKeyDetails;
    const asymType = pubKey.asymmetricKeyType;

    if (asymType === 'rsa' || asymType === 'rsa-pss') {
      keyType = 'RSA';
      keyBits = details?.modulusLength;
    } else if (asymType === 'ed25519') {
      keyType = 'Ed25519';
      keyBits = 256;
    } else if (asymType === 'ed448') {
      keyType = 'Ed448';
      keyBits = 448;
    } else if (asymType === 'ec') {
      keyType = `EC (${details?.namedCurve ?? 'unknown'})`;
      if (details?.namedCurve === 'prime256v1' || details?.namedCurve === 'P-256') keyBits = 256;
      else if (details?.namedCurve === 'secp384r1' || details?.namedCurve === 'P-384') keyBits = 384;
      else if (details?.namedCurve === 'secp521r1' || details?.namedCurve === 'P-521') keyBits = 521;
    }
  } catch {
    // Fallback to pure-TS ASN.1 SPKI DER parser
    try {
      const parsed = parseSpkiDerDetails(der);
      keyType = parsed.keyAlgorithm;
      keyBits = parsed.keyBits || undefined;
    } catch {
      // Fall back to byte-length heuristic if non-standard ASN.1
      if (declaredK === 'rsa' && der.length > 0) {
        if (der.length <= 180) keyBits = 1024;
        else if (der.length <= 320) keyBits = 2048;
        else if (der.length <= 460) keyBits = 3072;
        else keyBits = 4096;
      }
    }
  }

  let verdict: PqcVerdict;
  let note: string;

  if (keyType === 'RSA') {
    if ((keyBits ?? 0) > 0 && (keyBits ?? 0) < 2048) {
      verdict = 'PP_26_4956_EXPOSED';
      note = `CRITICAL: RSA-${keyBits} DKIM key is classically weak and easily factored — rotate immediately to RSA-2048 or RSA-3072+.`;
    } else if ((keyBits ?? 0) < 3072) {
      verdict = 'PP_26_4956_EXPOSED';
      note = `RSA-${keyBits ?? 2048} legacy stopgap — below CNSA 1.0 3072-bit interim floor. Plan migration to RSA-3072+ where DNS TXT size permits.`;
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
      const txts = await resolveTxtStrings(recordName);
      for (const txt of txts) {
        if (txt.includes('p=')) {
          const parsed = parseDkimRecord(selector, recordName, txt);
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
    });
  }

  const weakDkim = dkim.filter((d) => d.keyType === 'RSA' && (d.keyBits ?? 0) < 2048);
  for (const key of weakDkim) {
    remediations.push({
      id: `email-dkim-weak-${key.selector}`,
      title: `Rotate critical RSA-${key.keyBits} DKIM selector "${key.selector}" immediately`,
      stack: 'Email Authentication (DKIM)',
      severity: 'critical',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary: `DKIM selector ${key.recordName} uses a classically weak RSA-${key.keyBits} key that can be factored to forge domain email.`,
      nsaClause: 'NSA PP-26-4956 Action 1 & CNSA 1.0 Minimum Key Sizes',
      before: `${key.recordName} ; RSA-${key.keyBits}`,
      after: `${key.recordName} ; Rotate to RSA-2048/3072 in email provider DKIM settings`,
      docsUrl: 'https://datatracker.ietf.org/doc/html/rfc8301',
    });
  }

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
