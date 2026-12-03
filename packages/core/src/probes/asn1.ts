/**
 * Minimal pure-TypeScript ASN.1 DER parser for X.509 certificates and
 * SubjectPublicKeyInfo (SPKI) structures (including DKIM `p=` Base64 public keys).
 * Zero external dependencies.
 */

export interface SpkiDetails {
  keyAlgorithm: string;
  keyBits: number;
  curve?: string;
  spkiOid?: string;
}

export interface CertDerDetails extends SpkiDetails {
  signatureAlgorithm: string;
  signatureOid?: string;
}

interface DerNode {
  tag: number;
  headerLen: number;
  valueStart: number;
  valueEnd: number;
  end: number;
}

const EC_CURVE_OIDS: Record<string, { name: string; bits: number }> = {
  '1.2.840.10045.3.1.1': { name: 'P-192', bits: 192 },
  '1.3.132.0.33': { name: 'P-224', bits: 224 },
  '1.2.840.10045.3.1.7': { name: 'P-256', bits: 256 },
  '1.3.132.0.34': { name: 'P-384', bits: 384 },
  '1.3.132.0.35': { name: 'P-521', bits: 521 },
  '1.3.132.0.10': { name: 'secp256k1', bits: 256 },
  '1.3.36.3.3.2.8.1.1.7': { name: 'brainpoolP256r1', bits: 256 },
  '1.3.36.3.3.2.8.1.1.11': { name: 'brainpoolP384r1', bits: 384 },
  '1.3.36.3.3.2.8.1.1.13': { name: 'brainpoolP512r1', bits: 512 },
};

const PQC_KEY_OIDS: Record<string, { name: string; defaultBits: number }> = {
  // NIST FIPS 204 — ML-DSA
  '2.16.840.1.101.3.4.3.17': { name: 'ML-DSA-44', defaultBits: 1312 * 8 },
  '2.16.840.1.101.3.4.3.18': { name: 'ML-DSA-65', defaultBits: 1952 * 8 },
  '2.16.840.1.101.3.4.3.19': { name: 'ML-DSA-87', defaultBits: 2592 * 8 },
  // NIST FIPS 205 — SLH-DSA
  '2.16.840.1.101.3.4.3.20': { name: 'SLH-DSA-SHA2-128s', defaultBits: 32 * 8 },
  '2.16.840.1.101.3.4.3.21': { name: 'SLH-DSA-SHA2-128f', defaultBits: 32 * 8 },
  '2.16.840.1.101.3.4.3.22': { name: 'SLH-DSA-SHA2-192s', defaultBits: 48 * 8 },
  '2.16.840.1.101.3.4.3.23': { name: 'SLH-DSA-SHA2-192f', defaultBits: 48 * 8 },
  '2.16.840.1.101.3.4.3.24': { name: 'SLH-DSA-SHA2-256s', defaultBits: 64 * 8 },
  '2.16.840.1.101.3.4.3.25': { name: 'SLH-DSA-SHA2-256f', defaultBits: 64 * 8 },
  '2.16.840.1.101.3.4.3.26': { name: 'SLH-DSA-SHAKE-128s', defaultBits: 32 * 8 },
  '2.16.840.1.101.3.4.3.27': { name: 'SLH-DSA-SHAKE-128f', defaultBits: 32 * 8 },
  '2.16.840.1.101.3.4.3.28': { name: 'SLH-DSA-SHAKE-192s', defaultBits: 48 * 8 },
  '2.16.840.1.101.3.4.3.29': { name: 'SLH-DSA-SHAKE-192f', defaultBits: 48 * 8 },
  '2.16.840.1.101.3.4.3.30': { name: 'SLH-DSA-SHAKE-256s', defaultBits: 64 * 8 },
  '2.16.840.1.101.3.4.3.31': { name: 'SLH-DSA-SHAKE-256f', defaultBits: 64 * 8 },
  // NIST FIPS 203 — ML-KEM
  '2.16.840.1.101.3.4.4.1': { name: 'ML-KEM-512', defaultBits: 800 * 8 },
  '2.16.840.1.101.3.4.4.2': { name: 'ML-KEM-768', defaultBits: 1184 * 8 },
  '2.16.840.1.101.3.4.4.3': { name: 'ML-KEM-1024', defaultBits: 1568 * 8 },
};

const SIGNATURE_OIDS: Record<string, string> = {
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'rsassaPss',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.14': 'sha224WithRSAEncryption',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.1': 'ecdsa-with-SHA224',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.2.840.10040.4.3': 'dsa-with-sha1',
  '2.16.840.1.101.3.4.3.1': 'dsa-with-sha224',
  '2.16.840.1.101.3.4.3.2': 'dsa-with-sha256',
  '1.3.101.112': 'id-Ed25519',
  '1.3.101.113': 'id-Ed448',
  // PQC signature OIDs
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
  '2.16.840.1.101.3.4.3.20': 'SLH-DSA-SHA2-128s',
  '2.16.840.1.101.3.4.3.21': 'SLH-DSA-SHA2-128f',
  '2.16.840.1.101.3.4.3.22': 'SLH-DSA-SHA2-192s',
  '2.16.840.1.101.3.4.3.23': 'SLH-DSA-SHA2-192f',
  '2.16.840.1.101.3.4.3.24': 'SLH-DSA-SHA2-256s',
  '2.16.840.1.101.3.4.3.25': 'SLH-DSA-SHA2-256f',
  '2.16.840.1.101.3.4.3.26': 'SLH-DSA-SHAKE-128s',
  '2.16.840.1.101.3.4.3.27': 'SLH-DSA-SHAKE-128f',
  '2.16.840.1.101.3.4.3.28': 'SLH-DSA-SHAKE-192s',
  '2.16.840.1.101.3.4.3.29': 'SLH-DSA-SHAKE-192f',
  '2.16.840.1.101.3.4.3.30': 'SLH-DSA-SHAKE-256s',
  '2.16.840.1.101.3.4.3.31': 'SLH-DSA-SHAKE-256f',
};

function readDerNode(buf: Buffer, offset: number, limit: number): DerNode | null {
  if (offset >= limit || offset < 0) return null;

  let pos = offset;
  const tag = buf[pos++]!;

  // Handle high-tag-number form (rare in X.509)
  if ((tag & 0x1f) === 0x1f) {
    while (pos < limit && (buf[pos]! & 0x80) !== 0) {
      pos++;
    }
    if (pos >= limit) return null;
    pos++;
  }

  if (pos >= limit) return null;
  const lenByte = buf[pos++]!;
  let length = 0;

  if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || pos + numOctets > limit) {
      return null;
    }
    for (let i = 0; i < numOctets; i++) {
      length = length * 256 + buf[pos++]!;
    }
  }

  const valueStart = pos;
  const valueEnd = valueStart + length;
  if (valueEnd > limit) return null;

  return {
    tag,
    headerLen: valueStart - offset,
    valueStart,
    valueEnd,
    end: valueEnd,
  };
}

function readChildren(buf: Buffer, parent: DerNode): DerNode[] {
  const children: DerNode[] = [];
  let pos = parent.valueStart;
  while (pos < parent.valueEnd) {
    const child = readDerNode(buf, pos, parent.valueEnd);
    if (!child) break;
    children.push(child);
    pos = child.end;
  }
  return children;
}

function decodeOid(buf: Buffer, start: number, end: number): string {
  if (start >= end) return '';

  // First subidentifier encodes first*40 + second (may be multi-byte base-128 for arc 2)
  let pos = start;
  let firstVal = 0;
  while (pos < end) {
    const b = buf[pos++]!;
    firstVal = firstVal * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) break;
  }

  const arcs: number[] = [];
  if (firstVal < 40) {
    arcs.push(0, firstVal);
  } else if (firstVal < 80) {
    arcs.push(1, firstVal - 40);
  } else {
    arcs.push(2, firstVal - 80);
  }

  let value = 0;
  let inProgress = false;
  while (pos < end) {
    const b = buf[pos++]!;
    value = value * 128 + (b & 0x7f);
    inProgress = true;
    if ((b & 0x80) === 0) {
      arcs.push(value);
      value = 0;
      inProgress = false;
    }
  }
  if (inProgress) {
    arcs.push(value);
  }

  return arcs.join('.');
}

/**
 * Computes exact bit length of a positive DER INTEGER payload (skipping leading 0x00 sign bytes).
 */
function derIntegerBitLength(buf: Buffer, start: number, end: number): number {
  let pos = start;
  while (pos < end && buf[pos] === 0) {
    pos++;
  }
  if (pos >= end) return 0;
  const firstByte = buf[pos]!;
  const msbBits = 32 - Math.clz32(firstByte);
  return (end - pos - 1) * 8 + msbBits;
}

function parseRsaPublicKeyBits(buf: Buffer, start: number, end: number): number {
  const seq = readDerNode(buf, start, end);
  if (!seq || seq.tag !== 0x30) return 0;
  const modulus = readDerNode(buf, seq.valueStart, seq.valueEnd);
  if (!modulus || modulus.tag !== 0x02) return 0;
  return derIntegerBitLength(buf, modulus.valueStart, modulus.valueEnd);
}

function parseSpkiNode(buf: Buffer, spkiNode: DerNode): SpkiDetails {
  const spkiChildren = readChildren(buf, spkiNode);
  if (spkiChildren.length < 2) {
    return { keyAlgorithm: 'unknown', keyBits: 0 };
  }

  const first = spkiChildren[0]!;
  const second = spkiChildren[1]!;

  // Fallback: raw PKCS#1 RSAPublicKey (SEQUENCE { modulus INTEGER, exponent INTEGER })
  // occasionally encountered in legacy DKIM `p=` TXT records.
  if (first.tag === 0x02 && second.tag === 0x02) {
    return {
      keyAlgorithm: 'RSA',
      keyBits: derIntegerBitLength(buf, first.valueStart, first.valueEnd),
      spkiOid: '1.2.840.113549.1.1.1',
    };
  }

  if (first.tag !== 0x30 || second.tag !== 0x03) {
    return { keyAlgorithm: 'unknown', keyBits: 0 };
  }

  const algChildren = readChildren(buf, first);
  const algOidNode = algChildren[0];
  if (!algOidNode || algOidNode.tag !== 0x06) {
    return { keyAlgorithm: 'unknown', keyBits: 0 };
  }

  const spkiOid = decodeOid(buf, algOidNode.valueStart, algOidNode.valueEnd);
  const paramNode = algChildren[1];

  // BIT STRING payload starts with 1 byte specifying unused trailing bits
  const bitStrStart = second.valueStart < second.valueEnd ? second.valueStart + 1 : second.valueStart;
  const bitStrEnd = second.valueEnd;
  const bitStrByteLen = Math.max(0, bitStrEnd - bitStrStart);

  // RSA (rsaEncryption, RSASSA-PSS, RSAES-OAEP)
  if (
    spkiOid === '1.2.840.113549.1.1.1' ||
    spkiOid === '1.2.840.113549.1.1.10' ||
    spkiOid === '1.2.840.113549.1.1.7'
  ) {
    const keyBits = parseRsaPublicKeyBits(buf, bitStrStart, bitStrEnd);
    return { keyAlgorithm: 'RSA', keyBits, spkiOid };
  }

  // Elliptic Curve (id-ecPublicKey)
  if (spkiOid === '1.2.840.10045.2.1') {
    if (paramNode && paramNode.tag === 0x06) {
      const curveOid = decodeOid(buf, paramNode.valueStart, paramNode.valueEnd);
      const known = EC_CURVE_OIDS[curveOid];
      if (known) {
        return {
          keyAlgorithm: 'EC',
          keyBits: known.bits,
          curve: known.name,
          spkiOid,
        };
      }
      // Infer approximate field bit size from uncompressed point (0x04 || X || Y)
      const inferredBits =
        bitStrByteLen > 1 && buf[bitStrStart] === 0x04 ? Math.floor(((bitStrByteLen - 1) / 2) * 8) : 0;
      return {
        keyAlgorithm: 'EC',
        keyBits: inferredBits,
        curve: curveOid,
        spkiOid,
      };
    }
    const inferredBits =
      bitStrByteLen > 1 && buf[bitStrStart] === 0x04 ? Math.floor(((bitStrByteLen - 1) / 2) * 8) : 0;
    return { keyAlgorithm: 'EC', keyBits: inferredBits, spkiOid };
  }

  // Edwards & Montgomery curves (RFC 8410)
  if (spkiOid === '1.3.101.112') {
    return { keyAlgorithm: 'Ed25519', keyBits: 256, curve: 'Ed25519', spkiOid };
  }
  if (spkiOid === '1.3.101.113') {
    return { keyAlgorithm: 'Ed448', keyBits: 448, curve: 'Ed448', spkiOid };
  }
  if (spkiOid === '1.3.101.110') {
    return { keyAlgorithm: 'X25519', keyBits: 256, curve: 'X25519', spkiOid };
  }
  if (spkiOid === '1.3.101.111') {
    return { keyAlgorithm: 'X448', keyBits: 448, curve: 'X448', spkiOid };
  }

  // DSA (id-dsa)
  if (spkiOid === '1.2.840.10040.4.1') {
    let keyBits = 0;
    if (paramNode && paramNode.tag === 0x30) {
      const dsaParams = readChildren(buf, paramNode);
      const pNode = dsaParams[0];
      if (pNode && pNode.tag === 0x02) {
        keyBits = derIntegerBitLength(buf, pNode.valueStart, pNode.valueEnd);
      }
    }
    if (keyBits === 0) {
      const pubInt = readDerNode(buf, bitStrStart, bitStrEnd);
      if (pubInt && pubInt.tag === 0x02) {
        keyBits = derIntegerBitLength(buf, pubInt.valueStart, pubInt.valueEnd);
      }
    }
    return { keyAlgorithm: 'DSA', keyBits, spkiOid };
  }

  // NIST PQC (ML-DSA, SLH-DSA, ML-KEM)
  const pqc = PQC_KEY_OIDS[spkiOid];
  if (pqc) {
    return {
      keyAlgorithm: pqc.name,
      keyBits: bitStrByteLen > 0 ? bitStrByteLen * 8 : pqc.defaultBits,
      spkiOid,
    };
  }

  return {
    keyAlgorithm: `OID(${spkiOid})`,
    keyBits: bitStrByteLen * 8,
    spkiOid,
  };
}

/**
 * Parses a DER-encoded SubjectPublicKeyInfo (SPKI) buffer (or raw PKCS#1 RSA public key)
 * and extracts its key algorithm, bit length, elliptic curve name (if applicable), and OID.
 */
export function parseSpkiDerDetails(der: Buffer): SpkiDetails {
  if (!Buffer.isBuffer(der) || der.length < 4) {
    return { keyAlgorithm: 'unknown', keyBits: 0 };
  }

  const root = readDerNode(der, 0, der.length);
  if (!root || root.tag !== 0x30) {
    return { keyAlgorithm: 'unknown', keyBits: 0 };
  }

  return parseSpkiNode(der, root);
}

/**
 * Parses a DER-encoded X.509 Certificate buffer and extracts its SPKI public key
 * details alongside the outer (or TBS) signature algorithm name and OID.
 */
export function parseCertDerDetails(der: Buffer): CertDerDetails {
  const fallback: CertDerDetails = {
    keyAlgorithm: 'unknown',
    keyBits: 0,
    signatureAlgorithm: 'unknown',
  };

  if (!Buffer.isBuffer(der) || der.length < 16) {
    return fallback;
  }

  const certSeq = readDerNode(der, 0, der.length);
  if (!certSeq || certSeq.tag !== 0x30) {
    return fallback;
  }

  const certChildren = readChildren(der, certSeq);
  if (certChildren.length < 2) {
    return fallback;
  }

  const tbsCert = certChildren[0]!;
  const outerSigAlg = certChildren[1]!;

  // Extract signature algorithm OID from Certificate.signatureAlgorithm
  let signatureOid: string | undefined;
  let signatureAlgorithm = 'unknown';

  if (outerSigAlg.tag === 0x30) {
    const sigChildren = readChildren(der, outerSigAlg);
    const sigOidNode = sigChildren[0];
    if (sigOidNode && sigOidNode.tag === 0x06) {
      signatureOid = decodeOid(der, sigOidNode.valueStart, sigOidNode.valueEnd);
      signatureAlgorithm = SIGNATURE_OIDS[signatureOid] ?? signatureOid;
    }
  }

  if (tbsCert.tag !== 0x30) {
    return { ...fallback, signatureAlgorithm, signatureOid };
  }

  // TBSCertificate ::= SEQUENCE {
  //   version [0] OPTIONAL,
  //   serialNumber INTEGER,
  //   signature AlgorithmIdentifier,
  //   issuer Name,
  //   validity Validity,
  //   subject Name,
  //   subjectPublicKeyInfo SubjectPublicKeyInfo, ...
  // }
  const tbsChildren = readChildren(der, tbsCert);
  let idx = 0;
  if (tbsChildren[0]?.tag === 0xa0) {
    idx = 1; // Explicit v2/v3 version present
  }

  // After optional version:
  // idx+0: serialNumber
  // idx+1: signature AlgorithmIdentifier
  // idx+2: issuer
  // idx+3: validity
  // idx+4: subject
  // idx+5: subjectPublicKeyInfo
  const tbsSigNode = tbsChildren[idx + 1];
  if (!signatureOid && tbsSigNode?.tag === 0x30) {
    const sigChildren = readChildren(der, tbsSigNode);
    const sigOidNode = sigChildren[0];
    if (sigOidNode && sigOidNode.tag === 0x06) {
      signatureOid = decodeOid(der, sigOidNode.valueStart, sigOidNode.valueEnd);
      signatureAlgorithm = SIGNATURE_OIDS[signatureOid] ?? signatureOid;
    }
  }

  const spkiNode = tbsChildren[idx + 5];
  if (!spkiNode || spkiNode.tag !== 0x30) {
    return { ...fallback, signatureAlgorithm, signatureOid };
  }

  const spki = parseSpkiNode(der, spkiNode);
  return {
    ...spki,
    signatureAlgorithm,
    signatureOid,
  };
}
