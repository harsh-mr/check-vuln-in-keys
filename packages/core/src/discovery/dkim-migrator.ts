/**
 * 100% Browser-Safe DKIM Public-Key Validator & 255-Byte Multi-Provider TXT Splitter.
 *
 * Strictly Zero-Trust:
 * - Accepts ONLY public keys (SPKI PEM, existing `v=DKIM1; ... p=...` TXT records, or raw base64).
 * - Immediately refuses private key PEM blocks via Private Key Shield.
 * - Uses ZERO Node.js built-ins so `@quantafeed/core/browser` bundles cleanly for Web & Edge.
 */

import type {
  DkimProviderFormatEntry,
  DkimProviderFormats,
  DkimPublicKeyValidation,
  DkimTxtSplitResult,
  PqcVerdict,
} from '../types.js';
import {
  decodeBase64Bytes,
  encodeBase64Std,
  encodeUtf8Bytes,
  hasPrivateKeyBlock,
  parseSpkiDerBytes,
  sha256Hex,
} from '../scanners/paste-inspector.js';

const SPKI_PEM_BLOCK_RE =
  /-----BEGIN\s+PUBLIC KEY-----([\s\S]*?)-----END\s+PUBLIC KEY-----/i;

const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/i;

/**
 * Validates and sanitizes an RFC 6376 DKIM selector label.
 */
export function sanitizeDkimSelector(raw: string): string | null {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/\._domainkey\..*$/i, '')
    .replace(/\.+$/, '');
  if (!cleaned || !SELECTOR_RE.test(cleaned)) return null;
  return cleaned;
}

/**
 * Normalizes a domain label safely (pure-TS, zero Node built-ins).
 */
export function sanitizeDkimDomain(raw: string): string | null {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]!
    .split(':')[0]!
    .replace(/\.+$/, '');
  if (
    !cleaned ||
    cleaned.length > 253 ||
    !cleaned.includes('.') ||
    !/^[a-z0-9.-]+$/.test(cleaned) ||
    cleaned.startsWith('.') ||
    cleaned.includes('..')
  ) {
    return null;
  }
  return cleaned;
}

/**
 * Splits a DKIM TXT record string into RFC 1035–compliant `<= 255`-byte UTF-8 chunks.
 * Defaults to 250 bytes per chunk to leave a safety margin for DNS UI escaping.
 */
export function splitDkimTxtValue(
  value: string,
  maxChunkBytes = 250,
): DkimTxtSplitResult {
  const clampedMax = Math.max(64, Math.min(255, Math.floor(maxChunkBytes)));
  const clean = value.replace(/\r?\n/g, '').trim();
  const chunks: string[] = [];
  const chunkByteLengths: number[] = [];

  if (clean.length > 0) {
    let cur = '';
    let curBytes = 0;
    for (const ch of clean) {
      const chBytes = encodeUtf8Bytes(ch).length;
      if (curBytes + chBytes > clampedMax && cur.length > 0) {
        chunks.push(cur);
        chunkByteLengths.push(curBytes);
        cur = ch;
        curBytes = chBytes;
      } else {
        cur += ch;
        curBytes += chBytes;
      }
    }
    if (cur.length > 0) {
      chunks.push(cur);
      chunkByteLengths.push(curBytes);
    }
  }

  const totalBytes = chunkByteLengths.reduce((sum, n) => sum + n, 0);
  // Estimate wire DNS TXT response size:
  // 12 B DNS header + ~45 B question (`<sel>._domainkey.<domain>`) + 12 B RR header
  // + 1 B length prefix per TXT chunk + total TXT bytes + 11 B EDNS0 OPT record
  const estimatedDnsResponseBytes = 80 + chunks.length + totalBytes;

  return {
    chunks,
    chunkByteLengths,
    totalBytes,
    chunkCount: chunks.length,
    maxChunkBytes: clampedMax,
    exceedsSingleTxtString: totalBytes > 255,
    estimatedDnsResponseBytes,
  };
}

/**
 * Extracts and validates a DKIM public key from:
 *   1. Standard `-----BEGIN PUBLIC KEY-----` SPKI PEM (RSA or Ed25519)
 *   2. An existing DKIM TXT record (`v=DKIM1; k=rsa; p=...` — including split quoted chunks)
 *   3. Raw base64 SPKI (or raw 32-byte Ed25519 key)
 *
 * Refuses private key blocks immediately.
 */
export function validateDkimPublicKeyInput(rawInput: string): DkimPublicKeyValidation {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      ok: false,
      error: 'Paste an SPKI public key PEM (-----BEGIN PUBLIC KEY-----) or a DKIM TXT record (v=DKIM1; ... p=...).',
    };
  }

  if (hasPrivateKeyBlock(trimmed)) {
    return {
      ok: false,
      privateKeyBlocked: true,
      error:
        'Private Key Shield blocked this input: private keys must NEVER be pasted into a web tool. Extract the public key locally with `openssl pkey -in private.pem -pubout` and paste only the public key.',
    };
  }

  let declaredK: 'rsa' | 'ed25519' | undefined;
  let candidateBase64 = '';

  const pemMatch = SPKI_PEM_BLOCK_RE.exec(trimmed);
  if (pemMatch) {
    candidateBase64 = pemMatch[1]!.replace(/\s+/g, '');
  } else if (/(?:^|[;\s"])p\s*=/i.test(trimmed)) {
    // Reassemble quoted/parenthesized TXT chunks such as BIND or Route 53 exports
    const unwrapped = trimmed
      .replace(/^\s*\(/, '')
      .replace(/\)\s*$/, '')
      .replace(/"\s*"/g, '')
      .replace(/^"|"$/g, '')
      .replace(/\r?\n/g, '');
    const tags = new Map<string, string>();
    for (const part of unwrapped.split(';')) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim().toLowerCase();
      const v = part.slice(idx + 1).trim();
      if (k) tags.set(k, v);
    }
    const kTag = tags.get('k')?.toLowerCase();
    if (kTag === 'rsa' || kTag === 'ed25519') {
      declaredK = kTag;
    }
    const pTag = tags.get('p');
    if (!pTag) {
      return {
        ok: false,
        error: 'DKIM TXT record is missing a non-empty `p=` public key tag (an empty `p=` revokes the selector).',
      };
    }
    candidateBase64 = pTag.replace(/["'\s]+/g, '');
  } else {
    candidateBase64 = trimmed.replace(/\s+/g, '');
  }

  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(candidateBase64) || candidateBase64.length % 4 === 1) {
    return {
      ok: false,
      error: 'Input is not valid base64, PEM SPKI, or a DKIM TXT record (`v=DKIM1; p=...`).',
    };
  }

  const bytes = decodeBase64Bytes(candidateBase64);
  if (!bytes || bytes.length === 0) {
    return { ok: false, error: 'Failed to decode base64 key bytes.' };
  }

  // Case 1: Raw 32-byte RFC 8463 Ed25519 DKIM key
  if (bytes.length === 32 && (declaredK === 'ed25519' || !pemMatch)) {
    const pValue = encodeBase64Std(bytes);
    return {
      ok: true,
      keyType: 'ed25519',
      keyBits: 256,
      pValue,
      dkimValue: `v=DKIM1; k=ed25519; p=${pValue}`,
      keySha256: sha256Hex(bytes),
      verdict: 'PP_26_4956_EXPOSED',
      warning:
        'Ed25519 DKIM (RFC 8463) uses 256-bit ECC and is not supported by all mail receivers — keep an RSA-2048/3072 selector published alongside it.',
    };
  }

  // Case 2: ASN.1 SubjectPublicKeyInfo (SPKI) DER
  const spki = parseSpkiDerBytes(bytes);
  if (!spki) {
    return {
      ok: false,
      error:
        'Could not decode valid ASN.1 SubjectPublicKeyInfo (SPKI) public key bytes. Ensure the key is not truncated.',
    };
  }

  if (spki.keyAlgorithm === 'Ed25519') {
    const rawEd = spki.rawPublicKeyBytes;
    if (!rawEd || rawEd.length !== 32) {
      return { ok: false, error: 'Ed25519 SPKI did not contain a 32-byte raw public key.' };
    }
    // RFC 8463 encodes ONLY the raw 32-byte Ed25519 key in DKIM p=
    const pValue = encodeBase64Std(rawEd);
    return {
      ok: true,
      keyType: 'ed25519',
      keyBits: 256,
      pValue,
      dkimValue: `v=DKIM1; k=ed25519; p=${pValue}`,
      keySha256: sha256Hex(rawEd),
      verdict: 'PP_26_4956_EXPOSED',
      warning:
        'Extracted raw 32-byte Ed25519 key per RFC 8463. Note that Ed25519 is 256-bit ECC and many receivers still require a companion RSA-2048/3072 selector.',
    };
  }

  if (spki.keyAlgorithm !== 'RSA' || !spki.keyBits || spki.keyBits < 512) {
    return {
      ok: false,
      error: `Unsupported DKIM key algorithm "${spki.keyAlgorithm}". RFC 6376 / RFC 8463 DKIM supports RSA or Ed25519 public keys.`,
    };
  }

  const pValue = encodeBase64Std(bytes);
  const verdict: PqcVerdict =
    spki.keyBits >= 3072
      ? 'CNSA_1_INTERIM'
      : 'PP_26_4956_EXPOSED';

  let warning: string | undefined;
  if (spki.keyBits <= 1024) {
    warning =
      'CRITICAL: RSA-1024 is weak even against classical attackers. Generate at least RSA-2048 (or RSA-3072 where your mail provider supports it).';
  } else if (spki.keyBits < 3072) {
    warning =
      'RSA-2048 works with all major ESPs (Google Workspace, M365, SES, SendGrid), but sits below the 3072-bit CNSA 1.0 interim floor.';
  } else if (spki.keyBits >= 4096) {
    warning =
      'RSA-4096 DKIM keys require 4 split TXT chunks (~750+ B) and may exceed some legacy ESP/DNS panel limits; verify live DNS reassembly before cutover.';
  }

  return {
    ok: true,
    keyType: 'rsa',
    keyBits: spki.keyBits,
    pValue,
    dkimValue: `v=DKIM1; k=rsa; p=${pValue}`,
    keySha256: sha256Hex(bytes),
    verdict,
    warning,
  };
}

/**
 * Builds ready-to-paste DNS TXT records across 6 DNS providers from a validated DKIM public key.
 */
export function formatDkimDnsRecords(opts: {
  domain: string;
  selector: string;
  validation: DkimPublicKeyValidation;
  maxChunkBytes?: number;
  ttl?: number;
}): DkimProviderFormats | null {
  if (
    !opts.validation.ok ||
    !opts.validation.dkimValue ||
    !opts.validation.keyType ||
    !opts.validation.keyBits ||
    !opts.validation.keySha256
  ) {
    return null;
  }

  const domain = sanitizeDkimDomain(opts.domain) ?? 'example.com';
  const selector = sanitizeDkimSelector(opts.selector) ?? 's202612';
  const ttl = Math.max(60, Math.min(86400, opts.ttl ?? 3600));
  const recordName = `${selector}._domainkey.${domain}`;
  const dkimValue = opts.validation.dkimValue;
  const split = splitDkimTxtValue(dkimValue, opts.maxChunkBytes ?? 250);
  const quotedInline = split.chunks.map((c) => `"${c}"`).join(' ');
  const bindMultiline =
    split.chunks.length === 1
      ? `${recordName}. ${ttl} IN TXT "${split.chunks[0]}"`
      : `${recordName}. ${ttl} IN TXT (\n${split.chunks.map((c) => `    "${c}"`).join('\n')}\n)`;

  const route53Json = JSON.stringify(
    {
      Changes: [
        {
          Action: 'UPSERT',
          ResourceRecordSet: {
            Name: `${recordName}.`,
            Type: 'TXT',
            TTL: ttl,
            ResourceRecords: [{ Value: quotedInline }],
          },
        },
      ],
    },
    null,
    2,
  );

  const terraformSnippet = `# Cloudflare (Terraform) — pass the single unquoted value; Cloudflare auto-splits at 255 B
resource "cloudflare_dns_record" "dkim_${selector.replace(/[^a-z0-9_]/gi, '_')}" {
  zone_id = var.cloudflare_zone_id
  name    = "${selector}._domainkey"
  type    = "TXT"
  ttl     = ${ttl}
  content = "${dkimValue}"
}

# AWS Route 53 (Terraform) — Route 53 requires explicit <=255 B quoted strings
resource "aws_route53_record" "dkim_${selector.replace(/[^a-z0-9_]/gi, '_')}" {
  zone_id = var.route53_zone_id
  name    = "${recordName}"
  type    = "TXT"
  ttl     = ${ttl}
  records = [${JSON.stringify(quotedInline)}]
}`;

  const gcloudCmd = `gcloud dns record-sets create ${recordName}. \\
  --zone="YOUR_MANAGED_ZONE" \\
  --type="TXT" \\
  --ttl="${ttl}" \\
  --rrdatas='${quotedInline}'`;

  const formats: DkimProviderFormatEntry[] = [
    {
      id: 'cloudflare',
      label: 'Cloudflare',
      recordName: `${selector}._domainkey`,
      content: dkimValue,
      note:
        split.exceedsSingleTxtString
          ? 'Paste as ONE unquoted string in the Cloudflare DNS UI — Cloudflare automatically splits TXT records >255 B on the wire. Adding manual quotes inside Cloudflare UI corrupts the p= key.'
          : 'Fits inside a single 255 B TXT string — paste unquoted into the Cloudflare DNS UI.',
    },
    {
      id: 'route53',
      label: 'AWS Route 53',
      recordName,
      content: `# Route 53 Console Value (exact quoted chunks):\n${quotedInline}\n\n# Or via AWS CLI (save as dkim-change.json):\n${route53Json}`,
      note:
        'Route 53 rejects unsplit TXT values >255 characters. Each quoted chunk above stays under 255 bytes and reassembles cleanly on receivers.',
    },
    {
      id: 'bind',
      label: 'BIND / Zone File',
      recordName: `${recordName}.`,
      content: bindMultiline,
      note: 'Standard RFC 1035 zone syntax with parenthesized multi-line <=255 B character strings.',
    },
    {
      id: 'gcloud',
      label: 'Google Cloud DNS',
      recordName: `${recordName}.`,
      content: gcloudCmd,
      note: 'Single-quoted --rrdatas preserves the inner RFC 1035 double-quoted TXT chunks in bash/zsh.',
    },
    {
      id: 'terraform',
      label: 'Terraform',
      recordName,
      content: terraformSnippet,
      note: 'Includes both Cloudflare (unquoted auto-split) and Route 53 (explicit quoted chunks) HCL blocks.',
    },
    {
      id: 'generic',
      label: 'Generic Split TXT',
      recordName,
      content: quotedInline,
      note: 'Space-separated <=255 B quoted strings for PowerDNS, DigitalOcean, DNSimple, and Namecheap.',
    },
  ];

  const verifyCommand =
    opts.validation.keyType === 'rsa'
      ? `dig +short TXT ${recordName} | tr -d '" \\n' | sed -n 's/.*p=\\([^;]*\\).*/\\1/p' | fold -w 64 | (echo '-----BEGIN PUBLIC KEY-----'; cat; echo '-----END PUBLIC KEY-----') | openssl pkey -pubin -text -noout | head -n 3`
      : `dig +short TXT ${recordName}`;

  const localKeygenCommand = `# Generate a fresh RSA-3072 DKIM keypair locally on YOUR machine (never in a browser):
openssl genrsa -out dkim-${selector}.private.pem 3072
openssl pkey -in dkim-${selector}.private.pem -pubout -out dkim-${selector}.public.pem
# Then paste ONLY dkim-${selector}.public.pem above to format split DNS TXT records.`;

  return {
    domain,
    selector,
    recordName,
    dkimValue,
    keyType: opts.validation.keyType,
    keyBits: opts.validation.keyBits,
    keySha256: opts.validation.keySha256,
    split,
    formats,
    verifyCommand,
    localKeygenCommand,
  };
}
