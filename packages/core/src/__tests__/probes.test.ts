import crypto from 'node:crypto';
import dns from 'node:dns';
import net from 'node:net';
import { describe, expect, it } from 'vitest';
import {
  CNSA2_DEADLINE_ISO,
  buildTlsRemediations,
  buildVendorInquiryDraft,
  detectCdnProvider,
  getCnsa2DaysRemaining,
  verdictRank,
  worstVerdict,
} from '../policy/nsa-pp26-4956.js';
import {
  GROUP_MLKEM1024,
  GROUP_MLKEM768,
  GROUP_SECP256R1_MLKEM768,
  GROUP_SECP384R1_MLKEM1024,
  GROUP_X25519,
  GROUP_X25519_KYBER768_DRAFT00,
  GROUP_X25519_MLKEM768,
  HRR_MAGIC_RANDOM,
  TLS_IW10_FIRST_BURST_BYTES,
  buildClientHello,
  buildKeySharePayload,
  computeTlsSizeBudget,
  generateValidMlkemEk,
  gradeSshAlgorithms,
  isPrivateOrReservedIp,
  normalizeDomainInput,
  parseCertDerDetails,
  parseServerHelloRecord,
  parseSpkiDerDetails,
  parseSshKexInitPayload,
  probeTlsEndpoint,
} from '../probes/index.js';

// ---------------------------------------------------------------------------
// Helpers for Constructing Synthetic DER, TLS ServerHello & SSH KEXINIT Bytes
// ---------------------------------------------------------------------------

function derLen(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  if (len < 0x100) return Buffer.from([0x81, len]);
  return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
}

function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map(Number);
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i]!;
    if (val === 0) {
      out.push(0);
      continue;
    }
    const bytes: number[] = [];
    while (val > 0) {
      bytes.unshift(val & 0x7f);
      val = Math.floor(val / 128);
    }
    for (let j = 0; j < bytes.length - 1; j++) {
      bytes[j]! |= 0x80;
    }
    out.push(...bytes);
  }
  return derTlv(0x06, Buffer.from(out));
}

function buildSyntheticX509Der(spkiDer: Buffer, sigOid: string): Buffer {
  const version = derTlv(0xa0, derTlv(0x02, Buffer.from([0x02]))); // v3
  const serial = derTlv(0x02, Buffer.from([0x01]));
  const sigAlg = derTlv(0x30, Buffer.concat([derOid(sigOid), derTlv(0x05, Buffer.alloc(0))]));
  const emptyName = derTlv(0x30, Buffer.alloc(0));
  const validity = derTlv(0x30, Buffer.alloc(0));
  const tbs = derTlv(
    0x30,
    Buffer.concat([version, serial, sigAlg, emptyName, validity, emptyName, spkiDer]),
  );
  const sigBitString = derTlv(0x03, Buffer.from([0x00, 0xaa, 0xbb]));
  return derTlv(0x30, Buffer.concat([tbs, sigAlg, sigBitString]));
}

function buildSyntheticServerHelloRecord(opts: {
  isHrr?: boolean;
  tls13?: boolean;
  cipherSuite: number;
  selectedGroup?: number;
}): Buffer {
  const random = opts.isHrr ? Buffer.from(HRR_MAGIC_RANDOM) : crypto.randomBytes(32);
  const sessionId = crypto.randomBytes(32);

  const extensions: Buffer[] = [];
  if (opts.tls13 !== false) {
    // supported_versions = 0x0304
    extensions.push(Buffer.from([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]));
    if (opts.selectedGroup !== undefined) {
      if (opts.isHrr) {
        // HRR key_share: 2-byte selected_group only
        const ks = Buffer.alloc(6);
        ks.writeUInt16BE(0x0033, 0);
        ks.writeUInt16BE(2, 2);
        ks.writeUInt16BE(opts.selectedGroup, 4);
        extensions.push(ks);
      } else {
        // ServerHello key_share: 2-byte group + 2-byte len + dummy key_exchange
        const dummyCt = Buffer.alloc(32, 0x42);
        const ks = Buffer.alloc(8 + dummyCt.length);
        ks.writeUInt16BE(0x0033, 0);
        ks.writeUInt16BE(4 + dummyCt.length, 2);
        ks.writeUInt16BE(opts.selectedGroup, 4);
        ks.writeUInt16BE(dummyCt.length, 6);
        dummyCt.copy(ks, 8);
        extensions.push(ks);
      }
    }
  }

  const extBuf = Buffer.concat(extensions);
  const extLen = Buffer.alloc(2);
  extLen.writeUInt16BE(extBuf.length, 0);

  const cipherBuf = Buffer.alloc(2);
  cipherBuf.writeUInt16BE(opts.cipherSuite, 0);

  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]), // legacy_version = TLS 1.2
    random,
    Buffer.from([sessionId.length]),
    sessionId,
    cipherBuf,
    Buffer.from([0x00]), // compression_method = null
    extLen,
    extBuf,
  ]);

  const hsHeader = Buffer.alloc(4);
  hsHeader[0] = 0x02; // ServerHello
  hsHeader[1] = (body.length >> 16) & 0xff;
  hsHeader[2] = (body.length >> 8) & 0xff;
  hsHeader[3] = body.length & 0xff;

  const hsMsg = Buffer.concat([hsHeader, body]);
  const recHeader = Buffer.alloc(5);
  recHeader[0] = 0x16;
  recHeader[1] = 0x03;
  recHeader[2] = 0x03;
  recHeader.writeUInt16BE(hsMsg.length, 3);
  return Buffer.concat([recHeader, hsMsg]);
}

function buildSyntheticSshKexInitPayload(kex: string[], hostKeys: string[]): Buffer {
  const encodeNameList = (items: string[]): Buffer => {
    const str = Buffer.from(items.join(','), 'ascii');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(str.length, 0);
    return Buffer.concat([len, str]);
  };

  return Buffer.concat([
    Buffer.from([20]), // SSH_MSG_KEXINIT
    crypto.randomBytes(16), // cookie
    encodeNameList(kex),
    encodeNameList(hostKeys),
    encodeNameList(['aes256-gcm@openssh.com']),
    encodeNameList(['aes256-gcm@openssh.com']),
    encodeNameList(['hmac-sha2-256']),
    encodeNameList(['hmac-sha2-256']),
    encodeNameList(['none']),
    encodeNameList(['none']),
    encodeNameList([]),
    encodeNameList([]),
    Buffer.from([0, 0, 0, 0, 0]), // first_kex_packet_follows + reserved
  ]);
}

// ---------------------------------------------------------------------------
// 1. SSRF Guard Tests
// ---------------------------------------------------------------------------

describe('SSRF guard — normalizeDomainInput & isPrivateOrReservedIp', () => {
  it('normalizes valid URLs, ports, paths, uppercase, and trailing dots', () => {
    expect(normalizeDomainInput('HTTPS://API.Stripe.COM:443/v1/charges?a=1#frag')).toBe(
      'api.stripe.com',
    );
    expect(normalizeDomainInput('  cloudflare.com.  ')).toBe('cloudflare.com');
    expect(normalizeDomainInput('tls://sub-1.example.co.uk:8443')).toBe('sub-1.example.co.uk');
  });

  it('rejects raw IPs, single-label names, and reserved internal suffixes', () => {
    const invalidInputs = [
      '',
      '   ',
      'localhost',
      'intranet',
      '127.0.0.1',
      'http://169.254.169.254/latest/meta-data/',
      '8.8.8.8',
      '::1',
      '[::1]:443',
      '2606:4700:4700::1111',
      'printer.local',
      'metadata.google.internal',
      'app.localhost',
      '1.0.0.127.in-addr.arpa',
      'user@example.com',
      'bad domain.com',
      '-badlabel.example.com',
    ];
    for (const input of invalidInputs) {
      expect(() => normalizeDomainInput(input), `expected "${input}" to throw`).toThrow();
    }
  });

  it('blocks private, loopback, CGNAT, link-local, metadata, multicast, and IPv4-mapped IPv6 ranges', () => {
    const blocked = [
      '0.0.0.0',
      '0.12.34.56',
      '10.0.0.1',
      '10.255.255.255',
      '100.64.0.1',
      '100.127.255.254',
      '127.0.0.1',
      '127.255.0.1',
      '169.254.169.254',
      '172.16.0.1',
      '172.31.255.254',
      '192.168.0.1',
      '224.0.0.1',
      '240.0.0.1',
      '255.255.255.255',
      '::',
      '::1',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'fe80::1%eth0',
      'ff02::1',
      '::ffff:127.0.0.1',
      '::ffff:10.0.0.1',
      '::ffff:169.254.169.254',
      '::ffff:192.168.1.1',
      '::ffff:7f00:1',
      '64:ff9b::10.0.0.1',
      'not-an-ip',
    ];
    for (const ip of blocked) {
      expect(isPrivateOrReservedIp(ip), `expected ${ip} to be blocked`).toBe(true);
    }
  });

  it('allows valid public IPv4 and IPv6 addresses', () => {
    const allowed = [
      '1.1.1.1',
      '8.8.8.8',
      '100.63.255.255',
      '100.128.0.1',
      '172.15.255.255',
      '172.32.0.1',
      '104.16.132.229',
      '2606:4700:4700::1111',
      '2001:4860:4860::8888',
      '::ffff:1.1.1.1',
    ];
    for (const ip of allowed) {
      expect(isPrivateOrReservedIp(ip), `expected ${ip} to be allowed`).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------
// 2. ASN.1 DER SPKI & X.509 Certificate Parser Tests
// ---------------------------------------------------------------------------

describe('ASN.1 DER parser — parseSpkiDerDetails & parseCertDerDetails', () => {
  it('parses real Node-generated RSA-2048, RSA-3072, P-256, P-384, and Ed25519 SPKI keys', () => {
    const rsa2048 = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsa2048Der = rsa2048.publicKey.export({ type: 'spki', format: 'der' });
    expect(parseSpkiDerDetails(rsa2048Der)).toMatchObject({
      keyAlgorithm: 'RSA',
      keyBits: 2048,
      spkiOid: '1.2.840.113549.1.1.1',
    });

    const rsa3072 = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
    const rsa3072Der = rsa3072.publicKey.export({ type: 'spki', format: 'der' });
    expect(parseSpkiDerDetails(rsa3072Der)).toMatchObject({
      keyAlgorithm: 'RSA',
      keyBits: 3072,
      spkiOid: '1.2.840.113549.1.1.1',
    });

    const p256 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const p256Der = p256.publicKey.export({ type: 'spki', format: 'der' });
    expect(parseSpkiDerDetails(p256Der)).toMatchObject({
      keyAlgorithm: 'EC',
      keyBits: 256,
      curve: 'P-256',
      spkiOid: '1.2.840.10045.2.1',
    });

    const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const p384Der = p384.publicKey.export({ type: 'spki', format: 'der' });
    expect(parseSpkiDerDetails(p384Der)).toMatchObject({
      keyAlgorithm: 'EC',
      keyBits: 384,
      curve: 'P-384',
      spkiOid: '1.2.840.10045.2.1',
    });

    const ed25519 = crypto.generateKeyPairSync('ed25519');
    const ed25519Der = ed25519.publicKey.export({ type: 'spki', format: 'der' });
    expect(parseSpkiDerDetails(ed25519Der)).toMatchObject({
      keyAlgorithm: 'Ed25519',
      keyBits: 256,
      curve: 'Ed25519',
      spkiOid: '1.3.101.112',
    });
  });

  it('parses X.509 certificate SPKI and signature OIDs including FIPS 204 ML-DSA', () => {
    const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const p384Spki = p384.publicKey.export({ type: 'spki', format: 'der' });
    const ecCert = buildSyntheticX509Der(p384Spki, '1.2.840.10045.4.3.3');

    expect(parseCertDerDetails(ecCert)).toMatchObject({
      keyAlgorithm: 'EC',
      keyBits: 384,
      curve: 'P-384',
      signatureAlgorithm: 'ecdsa-with-SHA384',
      signatureOid: '1.2.840.10045.4.3.3',
    });

    // Synthetic ML-DSA-87 certificate (OID 2.16.840.1.101.3.4.3.19)
    const mldsaSpki = derTlv(
      0x30,
      Buffer.concat([
        derTlv(0x30, derOid('2.16.840.1.101.3.4.3.19')),
        derTlv(0x03, Buffer.concat([Buffer.from([0x00]), Buffer.alloc(64, 0x11)])),
      ]),
    );
    const mldsaCert = buildSyntheticX509Der(mldsaSpki, '2.16.840.1.101.3.4.3.19');
    expect(parseCertDerDetails(mldsaCert)).toMatchObject({
      keyAlgorithm: 'ML-DSA-87',
      signatureAlgorithm: 'ML-DSA-87',
      signatureOid: '2.16.840.1.101.3.4.3.19',
      spkiOid: '2.16.840.1.101.3.4.3.19',
    });
  });
});

// ---------------------------------------------------------------------------
// 3. TLS 1.3 Wire Prober (FIPS 203 ByteEncode_12, RFC 10024, HRR & Middlebox)
// ---------------------------------------------------------------------------

describe('TLS 1.3 RFC 8446 + RFC 10024 wire builder & parser', () => {
  it('generates FIPS 203-valid ML-KEM-768 and ML-KEM-1024 encapsulation keys (all 12-bit coeffs < 3329)', () => {
    const checkCoefficients = (ek: Buffer, polyBytes: number) => {
      for (let i = 0; i < polyBytes; i += 3) {
        const b0 = ek[i]!;
        const b1 = ek[i + 1]!;
        const b2 = ek[i + 2]!;
        const c0 = b0 | ((b1 & 0x0f) << 8);
        const c1 = (b1 >> 4) | (b2 << 4);
        expect(c0).toBeLessThan(3329);
        expect(c1).toBeLessThan(3329);
      }
    };

    const ek768 = generateValidMlkemEk('ml-kem-768');
    expect(ek768.length).toBe(1184);
    checkCoefficients(ek768, 1152);

    const ek1024 = generateValidMlkemEk('ml-kem-1024');
    expect(ek1024.length).toBe(1568);
    checkCoefficients(ek1024, 1536);
  });

  it('produces exact RFC 10024 key_share byte lengths and hybrid concatenation order', () => {
    expect(buildKeySharePayload(GROUP_X25519_MLKEM768)?.length).toBe(1216); // 1184 + 32
    expect(buildKeySharePayload(GROUP_SECP256R1_MLKEM768)?.length).toBe(1249); // 65 + 1184
    expect(buildKeySharePayload(GROUP_SECP384R1_MLKEM1024)?.length).toBe(1665); // 97 + 1568
    expect(buildKeySharePayload(GROUP_MLKEM1024)?.length).toBe(1568);
    expect(buildKeySharePayload(GROUP_MLKEM768)?.length).toBe(1184);
    expect(buildKeySharePayload(GROUP_X25519_KYBER768_DRAFT00)?.length).toBe(1216);

    // SecP256r1MLKEM768 starts with uncompressed P-256 point prefix 0x04
    expect(buildKeySharePayload(GROUP_SECP256R1_MLKEM768)?.[0]).toBe(0x04);
    // SecP384r1MLKEM1024 starts with uncompressed P-384 point prefix 0x04
    expect(buildKeySharePayload(GROUP_SECP384R1_MLKEM1024)?.[0]).toBe(0x04);
  });

  it('builds valid TLS 1.3 ClientHello records and small empty-key_share HRR records (<300B)', () => {
    const fullHello = buildClientHello({
      host: 'example.com',
      supportedGroups: [GROUP_X25519_MLKEM768, GROUP_X25519],
      keyShareGroups: [GROUP_X25519_MLKEM768, GROUP_X25519],
      supportedVersions: [0x0304],
    });
    expect(fullHello[0]).toBe(0x16); // Handshake record
    expect(fullHello[5]).toBe(0x01); // ClientHello
    expect(fullHello.length).toBeGreaterThan(1300);

    const hrrHello = buildClientHello({
      host: 'example.com',
      supportedGroups: [GROUP_MLKEM1024, GROUP_X25519_MLKEM768, GROUP_X25519],
      keyShareGroups: [],
      supportedVersions: [0x0304],
    });
    expect(hrrHello.length).toBeLessThan(300);
  });

  it('parses TLS 1.3 ServerHello, HelloRetryRequest, TLS 1.2 ServerHello, Alerts, and partial buffers', () => {
    // 1. TLS 1.3 ServerHello with X25519MLKEM768
    const sh = buildSyntheticServerHelloRecord({
      tls13: true,
      cipherSuite: 0x1302,
      selectedGroup: GROUP_X25519_MLKEM768,
    });
    expect(parseServerHelloRecord(sh.subarray(0, 12)).kind).toBe('incomplete');
    const parsedSh = parseServerHelloRecord(sh);
    expect(parsedSh).toMatchObject({
      kind: 'server_hello',
      isHrr: false,
      negotiatedVersion: 'TLSv1.3',
      cipherSuiteName: 'TLS_AES_256_GCM_SHA384',
      selectedGroupId: GROUP_X25519_MLKEM768,
    });
    expect(parsedSh.selectedGroup?.name).toBe('X25519MLKEM768');

    // 2. TLS 1.3 HelloRetryRequest requesting SecP384r1MLKEM1024
    const hrr = buildSyntheticServerHelloRecord({
      isHrr: true,
      tls13: true,
      cipherSuite: 0x1302,
      selectedGroup: GROUP_SECP384R1_MLKEM1024,
    });
    const parsedHrr = parseServerHelloRecord(hrr);
    expect(parsedHrr).toMatchObject({
      kind: 'server_hello',
      isHrr: true,
      negotiatedVersion: 'TLSv1.3',
      selectedGroupId: GROUP_SECP384R1_MLKEM1024,
    });
    expect(parsedHrr.selectedGroup?.name).toBe('SecP384r1MLKEM1024');

    // 3. TLS 1.2 ServerHello
    const tls12 = buildSyntheticServerHelloRecord({
      tls13: false,
      cipherSuite: 0xc02f,
    });
    expect(parseServerHelloRecord(tls12)).toMatchObject({
      kind: 'server_hello',
      isHrr: false,
      negotiatedVersion: 'TLSv1.2',
      cipherSuiteName: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    });

    // 4. TLS Alert (handshake_failure = 40)
    const alert = Buffer.from([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40]);
    expect(parseServerHelloRecord(alert)).toMatchObject({
      kind: 'alert',
      alertLevel: 2,
      alertDescription: 40,
    });
  });

  it('detects middlebox drop when large PQC ClientHello resets while small classical ClientHello succeeds', async () => {
    const server = net.createServer((socket) => {
      let received = Buffer.alloc(0);
      socket.on('data', (chunk) => {
        received = Buffer.concat([received, chunk]);
        if (received.length < 5) return;
        const recLen = received.readUInt16BE(3);
        if (received.length < 5 + recLen) return;

        // Simulate middlebox dropping >500B PQC ClientHello OR rejecting PQC HRR
        if (received.length > 500) {
          socket.destroy();
          return;
        }
        // Small classical ClientHello -> reply TLS 1.3 X25519 ServerHello,
        // while empty key_share HRR probe -> reset to mimic strict DPI middlebox
        if (received.includes(Buffer.from([0x11, 0xec]))) {
          socket.destroy();
          return;
        }
        socket.end(
          buildSyntheticServerHelloRecord({
            tls13: true,
            cipherSuite: 0x1301,
            selectedGroup: GROUP_X25519,
          }),
        );
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    try {
      const result = await probeTlsEndpoint('127.0.0.1', {
        port,
        timeoutMs: 1500,
        skipSsrfCheck: true,
      });
      expect(result.wire?.middleboxDropDetected).toBe(true);
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.errorCode).toBe('middlebox_drop');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

// ---------------------------------------------------------------------------
// 4. SSH KEXINIT Parser Tests
// ---------------------------------------------------------------------------

describe('SSH wire prober — parseSshKexInitPayload & gradeSshAlgorithms', () => {
  it('detects OpenSSH 10.0+ mlkem768x25519-sha256 as RFC_10024_HYBRID', () => {
    const payload = buildSyntheticSshKexInitPayload(
      ['mlkem768x25519-sha256', 'sntrup761x25519-sha512@openssh.com', 'curve25519-sha256'],
      ['ssh-ed25519', 'rsa-sha2-512'],
    );
    const parsed = parseSshKexInitPayload(payload);
    expect(parsed?.kexAlgorithms).toContain('mlkem768x25519-sha256');
    const graded = gradeSshAlgorithms('bastion.example.com', parsed!.kexAlgorithms, parsed!.hostKeyAlgorithms);
    expect(graded.supportsMlkemKex).toBe(true);
    expect(graded.supportsSntrupKex).toBe(true);
    expect(graded.verdict).toBe('RFC_10024_HYBRID');
  });

  it('grades sntrup761-only as CNSA_1_INTERIM and classical-only + ssh-dss as PP_26_4956_EXPOSED', () => {
    const sntrupPayload = buildSyntheticSshKexInitPayload(
      ['sntrup761x25519-sha512@openssh.com', 'curve25519-sha256'],
      ['ssh-ed25519'],
    );
    const sntrup = parseSshKexInitPayload(sntrupPayload)!;
    const sntrupGrade = gradeSshAlgorithms('sntrup.example.com', sntrup.kexAlgorithms, sntrup.hostKeyAlgorithms);
    expect(sntrupGrade.verdict).toBe('CNSA_1_INTERIM');

    const legacyPayload = buildSyntheticSshKexInitPayload(
      ['curve25519-sha256', 'diffie-hellman-group14-sha1'],
      ['ssh-dss', 'ssh-ed25519'],
    );
    const legacy = parseSshKexInitPayload(legacyPayload)!;
    const legacyGrade = gradeSshAlgorithms('legacy.example.com', legacy.kexAlgorithms, legacy.hostKeyAlgorithms);
    expect(legacyGrade.verdict).toBe('PP_26_4956_EXPOSED');
    expect(legacyGrade.remediations.length).toBeGreaterThanOrEqual(2);
  });
});

// ---------------------------------------------------------------------------
// 5. NSA PP-26-4956 Policy Helpers
// ---------------------------------------------------------------------------

describe('NSA PP-26-4956 policy helpers', () => {
  it('computes CNSA 2.0 countdown, verdict ranks, worstVerdict, CDN detection, and vendor inquiry draft', () => {
    expect(CNSA2_DEADLINE_ISO).toBe('2027-01-01T00:00:00Z');
    expect(getCnsa2DaysRemaining(new Date('2026-12-03T12:00:00Z'))).toBe(29);
    expect(getCnsa2DaysRemaining(new Date('2027-02-01T00:00:00Z'))).toBe(0);

    expect(verdictRank('CNSA_2_READY')).toBe(0);
    expect(verdictRank('RFC_10024_HYBRID')).toBe(1);
    expect(verdictRank('CNSA_1_INTERIM')).toBe(2);
    expect(verdictRank('PP_26_4956_EXPOSED')).toBe(3);
    expect(verdictRank('INCONCLUSIVE')).toBe(4);

    expect(worstVerdict(['INCONCLUSIVE', 'RFC_10024_HYBRID', 'CNSA_2_READY'])).toBe('RFC_10024_HYBRID');
    expect(worstVerdict(['INCONCLUSIVE', 'PP_26_4956_EXPOSED', 'CNSA_1_INTERIM'])).toBe('PP_26_4956_EXPOSED');
    expect(worstVerdict(['INCONCLUSIVE'])).toBe('INCONCLUSIVE');
    expect(worstVerdict([])).toBe('INCONCLUSIVE');

    expect(detectCdnProvider('example.com', { server: 'cloudflare' })).toBe('Cloudflare');
    expect(detectCdnProvider('example.com', { via: '1.1 varnish' })).toBe('Fastly');
    expect(detectCdnProvider('example.com', { cname: 'd111111abcdef8.cloudfront.net' })).toBe('CloudFront');

    const remediations = buildTlsRemediations(
      'api.acme.example',
      undefined,
      {
        targetHost: 'api.acme.example',
        resolvedIp: '203.0.113.10',
        port: 443,
        offeredGroups: ['X25519MLKEM768', 'X25519'],
        negotiatedVersion: 'TLSv1.3',
        negotiatedGroup: {
          id: 0x001d,
          hex: '0x001d',
          name: 'X25519',
          category: 'ecc256_flagged',
          pqc: false,
        },
        negotiatedCipher: 'TLS_AES_256_GCM_SHA384',
        supportedPqcGroups: [],
        supportedClassicalGroups: [],
        tls12Supported: true,
        hrrTriggered: false,
        middleboxDropDetected: false,
        latencyMs: 55,
        opensslReproCmd: 'openssl s_client -connect api.acme.example:443 -tls1_3 -groups X25519MLKEM768',
      },
      undefined,
    );
    expect(remediations.some((r) => r.after?.includes('X25519MLKEM768'))).toBe(true);
    for (const rem of remediations) {
      expect(rem.watchOutFor, `missing watchOutFor on TLS remediation ${rem.id}`).toBeTruthy();
    }

    const draft = buildVendorInquiryDraft('AcmeSaaS', 'api.acmesaas.com', 'mycompany.com', {
      host: 'api.acmesaas.com',
      port: 443,
      role: 'vendor',
      verdict: 'PP_26_4956_EXPOSED',
      severity: 'high',
      summary: 'Classical X25519 only',
      remediations,
    });
    expect(draft).toContain('PP-26-4956');
    expect(draft).toContain('api.acmesaas.com');
    expect(draft).toContain('X25519MLKEM768');
  });

  it('computes TLS first-burst IW10 size budget excluding appended self-signed root CA and flags Y2038 certs', () => {
    const budget = computeTlsSizeBudget([
      {
        subject: 'CN=app.example.com',
        issuer: 'CN=Intermediate CA',
        validFrom: '2026-01-01T00:00:00Z',
        validTo: '2027-01-01T00:00:00Z',
        keyAlgorithm: 'EC',
        keyBits: 256,
        curve: 'P-256',
        signatureAlgorithm: 'ecdsa-with-SHA256',
        derBytes: 1200,
        expiresAfterY2038: false,
        verdict: 'CNSA_1_INTERIM',
        note: 'Leaf',
      },
      {
        subject: 'CN=Intermediate CA',
        issuer: 'CN=Local Root CA',
        validFrom: '2024-01-01T00:00:00Z',
        validTo: '2039-06-01T00:00:00Z',
        keyAlgorithm: 'RSA',
        keyBits: 2048,
        signatureAlgorithm: 'sha256WithRSAEncryption',
        derBytes: 1500,
        expiresAfterY2038: true,
        verdict: 'CNSA_1_INTERIM',
        note: 'Intermediate expiring after 2038',
      },
      {
        subject: 'CN=Local Root CA',
        issuer: 'CN=Local Root CA',
        validFrom: '2018-01-01T00:00:00Z',
        validTo: '2040-01-01T00:00:00Z',
        keyAlgorithm: 'RSA',
        keyBits: 4096,
        signatureAlgorithm: 'sha256WithRSAEncryption',
        isSelfSigned: true,
        derBytes: 2100,
        expiresAfterY2038: true,
        verdict: 'CNSA_1_INTERIM',
        note: 'Self-signed root appended by Node trust store',
      },
    ]);

    expect(budget.iw10BudgetBytes).toBe(TLS_IW10_FIRST_BURST_BYTES);
    expect(budget.wireCertCount).toBe(2);
    expect(budget.chainWireBytes).toBe(2700); // 1200 + 1500 (excludes 2100 B local root!)
    expect(budget.chainTotalBytes).toBe(4800);
    expect(budget.fitsIw10Now).toBe(true);
    expect(budget.fitsIw10WithMlkem).toBe(true);
    expect(budget.projectedMldsa65FirstFlightBytes).toBeGreaterThan(budget.withMlkemFirstFlightBytes);
    expect(budget.y2038CertCount).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// 6. Real Live Network Probe Test (cloudflare.com — gracefully skipped if offline)
// ---------------------------------------------------------------------------

describe('Live TLS 1.3 RFC 10024 wire probe (cloudflare.com)', () => {
  it('detects X25519MLKEM768 (0x11ec) with RFC_10024_HYBRID on cloudflare.com', async () => {
    let online = true;
    try {
      await dns.promises.lookup('cloudflare.com');
    } catch {
      online = false;
    }

    if (!online) {
      // Gracefully skip live network assertion in air-gapped environments
      return;
    }

    const result = await probeTlsEndpoint('cloudflare.com', { timeoutMs: 8000 });
    expect(result.error).toBeUndefined();
    expect(result.verdict).toBe('RFC_10024_HYBRID');
    expect(result.wire?.negotiatedVersion).toBe('TLSv1.3');
    expect(result.wire?.negotiatedGroup?.id).toBe(GROUP_X25519_MLKEM768);
    expect(result.wire?.negotiatedGroup?.name).toBe('X25519MLKEM768');
    expect(result.wire?.negotiatedGroup?.hex).toBe('0x11ec');
    expect(result.wire?.opensslReproCmd).toBe(
      'openssl s_client -connect cloudflare.com:443 -tls1_3 -groups X25519MLKEM768',
    );
    expect(result.cdnProvider).toBe('Cloudflare');
    expect(result.cert?.leaf.keyBits).toBeGreaterThanOrEqual(256);
    expect(result.cert?.chain.length).toBeGreaterThanOrEqual(1);
  }, 15000);
});
