import * as crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  SAAS_VENDOR_DB,
  matchSaasVendorsFromDns,
} from '../discovery/saas-db.js';
import {
  matchCdnFromCname,
  sanitizeSubdomainCandidate,
  scoreSubdomainPriority,
} from '../discovery/subdomains.js';
import {
  buildDnsQueryPacket,
  buildDnssecSizeCheck,
  classifyDnssecAlgorithm,
  extractDnskeyKeySize,
  inferDkimSelectorsFromSpf,
  parseDkimRecord,
  parseDnsWireResponse,
  parseMtaStsPolicy,
} from '../discovery/dns-email.js';
import {
  normalizeGithubUsername,
  parseGithubKeyLines,
} from '../discovery/github-user.js';
import { generateCbom } from '../export/cbom.js';
import { generateStatusBadgeSvg } from '../export/badge.js';
import {
  DEMO_FIXTURES,
  getDemoLeaderboard,
  getDemoReport,
} from '../demo/fixtures.js';
import {
  computeCdnIllusion,
  streamDomainScan,
} from '../orchestrator.js';
import type { QuickHostResult, ScanEvent } from '../types.js';

function encodeSshString(buf: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

function makeFakeRsaOpenSshKey(bits: number): string {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits });
  const jwk = publicKey.export({ format: 'jwk' });
  const eRaw = Buffer.from(jwk.e!, 'base64url');
  const nRaw = Buffer.from(jwk.n!, 'base64url');
  const eMpint = (eRaw[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0x00]), eRaw]) : eRaw;
  const nMpint = (nRaw[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0x00]), nRaw]) : nRaw;
  const blob = Buffer.concat([
    encodeSshString(Buffer.from('ssh-rsa')),
    encodeSshString(eMpint),
    encodeSshString(nMpint),
  ]);
  return `ssh-rsa ${blob.toString('base64')} test-rsa-${bits}@example.com`;
}

function makeFakeEd25519OpenSshKey(): string {
  const rawPub = crypto.randomBytes(32);
  const blob = Buffer.concat([
    encodeSshString(Buffer.from('ssh-ed25519')),
    encodeSshString(rawPub),
  ]);
  return `ssh-ed25519 ${blob.toString('base64')} dev@example.com`;
}

function makeFakePqcOpenSshKey(keyType: string): string {
  const blob = Buffer.concat([
    encodeSshString(Buffer.from(keyType)),
    encodeSshString(crypto.randomBytes(64)),
  ]);
  return `${keyType} ${blob.toString('base64')} pq-dev@example.com`;
}

describe('CycloneDX 1.6 CBOM generation', () => {
  it('produces valid CycloneDX 1.6 JSON covering TLS, certs, DNSSEC, DKIM, SaaS, and localAudit', () => {
    const report = getDemoReport('acme');
    const cbom = generateCbom(report);

    expect(cbom.$schema).toBe('http://cyclonedx.org/schema/bom-1.6.schema.json');
    expect(cbom.bomFormat).toBe('CycloneDX');
    expect(cbom.specVersion).toBe('1.6');
    expect(cbom.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/i);
    expect(cbom.version).toBe(1);
    expect(cbom.metadata.component?.name).toBe('acme.example');
    expect(cbom.metadata.tools?.components[0]?.name).toBe('quantafeed');

    // Every bom-ref must be unique
    const refs = cbom.components.map((c) => c['bom-ref']);
    expect(new Set(refs).size).toBe(refs.length);

    // Hybrid ML-KEM group reports NIST Quantum Security Level 3
    const hybridAlg = cbom.components.find(
      (c) =>
        c.cryptoProperties?.assetType === 'algorithm' &&
        c.cryptoProperties.algorithmProperties?.parameterSetIdentifier === 'X25519MLKEM768',
    );
    expect(hybridAlg).toBeDefined();
    expect(hybridAlg?.cryptoProperties?.algorithmProperties?.primitive).toBe('kem');
    expect(hybridAlg?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel).toBe(3);

    // Classical X25519/P-256 group reports NIST Quantum Security Level 0
    const classicalAlg = cbom.components.find(
      (c) =>
        c.cryptoProperties?.assetType === 'algorithm' &&
        c.cryptoProperties.algorithmProperties?.parameterSetIdentifier === 'X25519',
    );
    expect(classicalAlg).toBeDefined();
    expect(classicalAlg?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel).toBe(0);

    // Covers certificates, DNSSEC, DKIM, SaaS services, local SSH pubkey (never private_unread), and code findings
    expect(cbom.components.some((c) => c.cryptoProperties?.assetType === 'certificate')).toBe(true);
    expect(
      cbom.components.some((c) => c.cryptoProperties?.protocolProperties?.type === 'dnssec'),
    ).toBe(true);
    expect(cbom.components.some((c) => c['bom-ref'].startsWith('key:dkim:'))).toBe(true);
    expect(cbom.components.some((c) => c.type === 'service' && c.name === 'Stripe')).toBe(true);
    expect(cbom.components.some((c) => c['bom-ref'].startsWith('key:ssh:'))).toBe(true);
    expect(
      cbom.components.some(
        (c) => c.properties?.some((p) => p.name === 'quantafeed:source' && p.value === 'private_unread'),
      ),
    ).toBe(false);
    expect(cbom.components.some((c) => c['bom-ref'].startsWith('code:'))).toBe(true);
  });

  it('assigns NIST Quantum Security Level 5 for MLKEM1024 CNSA 2.0 reference report', () => {
    const cnsaReport = getDemoReport('gov-cnsa');
    const cbom = generateCbom(cnsaReport);

    const mlkem1024 = cbom.components.find(
      (c) =>
        c.cryptoProperties?.assetType === 'algorithm' &&
        c.cryptoProperties.algorithmProperties?.parameterSetIdentifier === 'ML-KEM-1024',
    );
    expect(mlkem1024).toBeDefined();
    expect(mlkem1024?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel).toBe(5);
    expect(mlkem1024?.cryptoProperties?.oid).toBe('2.16.840.1.101.3.4.4.3');
  });
});

describe('SVG status badge rendering & XSS escaping', () => {
  it('renders CDN Illusion status for acme demo report', () => {
    const acme = getDemoReport('acme');
    const svg = generateStatusBadgeSvg('acme.example', acme);

    expect(svg.startsWith('<svg ')).toBe(true);
    expect(svg.endsWith('</svg>')).toBe(true);
    expect(svg).toContain('quantafeed | acme.example');
    expect(svg).toContain('CDN Illusion: 7/12 Exposed');
    expect(svg).toContain('#DC2626');
  });

  it('renders RFC 10024 Hybrid and CNSA 2.0 Ready badges for clean reports', () => {
    const cfSvg = generateStatusBadgeSvg('cloudflare.com', getDemoReport('cloudflare'));
    expect(cfSvg).toContain('RFC 10024 Hybrid');
    expect(cfSvg).toContain('#0F766E');

    const cnsaSvg = generateStatusBadgeSvg('cnsa-ref.example', getDemoReport('gov-cnsa'));
    expect(cnsaSvg).toContain('CNSA 2.0 Ready');
    expect(cnsaSvg).toContain('#047857');
  });

  it('renders QuickHostResult badges and strictly escapes XSS payloads', () => {
    const quick: QuickHostResult = {
      host: 'legacy.example',
      verdict: 'PP_26_4956_EXPOSED',
      negotiatedGroup: 'X25519',
      negotiatedVersion: 'TLS 1.3',
      isHybridPqc: false,
      isCnsa2: false,
      latencyMs: 42,
      cached: false,
      checkedAt: new Date().toISOString(),
      summary: 'Classical X25519 only',
    };

    const hostileDomain = `evil"><script>alert('xss')</script>&`;
    const svg = generateStatusBadgeSvg(hostileDomain, quick);

    expect(svg).not.toContain('<script>');
    expect(svg).toContain('&lt;script&gt;');
    expect(svg).toContain('&quot;');
    expect(svg).toContain('&#39;');
    expect(svg).toContain('&amp;');
    expect(svg).toContain('Classical ECC');
  });
});

describe('Demo fixtures, CDN Illusion calculation & streaming demo mode', () => {
  it('provides 3 complete fixtures and deep clones on getDemoReport', () => {
    expect(Object.keys(DEMO_FIXTURES)).toEqual(['acme', 'cloudflare', 'gov-cnsa']);

    const r1 = getDemoReport('acme');
    const r2 = getDemoReport('acme.example');
    r1.domain = 'mutated.example';
    expect(r2.domain).toBe('acme.example');
    expect(r2.localAudit?.codeFindings.length).toBeGreaterThanOrEqual(4);
    expect(r2.saasVendors.length).toBe(6);
  });

  it('provides Top 12 Tech & AI CDN Illusion benchmark leaderboard', () => {
    const board = getDemoLeaderboard();
    expect(board).toHaveLength(12);
    const names = board.map((e) => e.name);
    for (const expected of [
      'Cloudflare',
      'Google',
      'Anthropic',
      'OpenAI',
      'Stripe',
      'GitHub',
      'Vercel',
      'Okta',
      'Linear',
      'Coinbase',
      'Fastly',
      'NIST',
    ]) {
      expect(names).toContain(expected);
    }
  });

  it('accurately detects CDN Illusion when Edge is PQC-ready and backend surfaces are exposed', () => {
    const acme = getDemoReport('acme');
    const computed = computeCdnIllusion(acme.apex, acme.subdomains, acme.saasVendors);

    expect(computed.hasIllusion).toBe(true);
    expect(computed.cdnDetected).toBe('Cloudflare');
    expect(computed.edgeVerdict).toBe('RFC_10024_HYBRID');
    expect(computed.surfaceVerdict).toBe('PP_26_4956_EXPOSED');
    expect(computed.exposedEndpoints).toBe(4);
    expect(computed.exposedVendors).toBe(3);
    expect(computed.headline).toContain('CDN Illusion Detected');

    const cf = getDemoReport('cloudflare');
    const cfComputed = computeCdnIllusion(cf.apex, cf.subdomains, cf.saasVendors);
    expect(cfComputed.hasIllusion).toBe(false);
    expect(cfComputed.headline).toContain('Consistent Post-Quantum Posture');

    // Third-party SaaS vendor on classical crypto must NOT misbrand PQC-ready own infrastructure
    const cnsa = getDemoReport('gov-cnsa');
    const exposedVendor = acme.saasVendors.find((v) => v.verdict === 'PP_26_4956_EXPOSED')!;
    const vendorOnlyComputed = computeCdnIllusion(cnsa.apex, cnsa.subdomains, [exposedVendor]);
    expect(vendorOnlyComputed.hasIllusion).toBe(false);
    expect(vendorOnlyComputed.surfaceVerdict).toBe('CNSA_2_READY');
    expect(vendorOnlyComputed.exposedVendors).toBe(1);
    expect(vendorOnlyComputed.headline).toContain('third-party SaaS vendor');
  });

  it('streams demo events in order and returns the full ExposureReport', async () => {
    const events: ScanEvent[] = [];
    const gen = streamDomainScan('acme.example', { demo: true });
    let finalReport;
    while (true) {
      const step = await gen.next();
      if (step.done) {
        finalReport = step.value;
        break;
      }
      events.push(step.value);
    }

    expect(events[0]?.type).toBe('started');
    expect(events.some((e) => e.type === 'apex')).toBe(true);
    expect(events.some((e) => e.type === 'email_dns')).toBe(true);
    expect(events.filter((e) => e.type === 'subdomain')).toHaveLength(5);
    expect(events.filter((e) => e.type === 'saas_vendor')).toHaveLength(6);
    expect(events[events.length - 1]?.type).toBe('complete');
    expect(finalReport?.domain).toBe('acme.example');
  });
});

describe('SaaS signature DB & DNS matching', () => {
  it('maintains >= 26 vendors with operational endpoints (never marketing www homepages)', () => {
    expect(SAAS_VENDOR_DB.length).toBeGreaterThanOrEqual(26);
    for (const vendor of SAAS_VENDOR_DB) {
      expect(vendor.operationalHost.startsWith('www.')).toBe(false);
      expect(vendor.operationalHost).toContain('.');
    }
  });

  it('matches TXT, SPF, MX, NS, and CNAME signals to exact SaaS vendors', () => {
    const matched = matchSaasVendorsFromDns({
      txt: [
        'v=spf1 include:_spf.google.com include:sendgrid.net include:spf.mtasv.net ~all',
        'stripe-verification=abc123456',
        'openai-domain-verification=dv-xyz',
        'anthropic-domain-verification=ant-999',
        'slack-domain-verification=slk-444',
        'atlassian-domain-verification=atl-111',
        'github-domain-verification=gh-222',
        'linear-domain-verification=lin-333',
        'notion-domain-verification=not-555',
        'datadog-domain-verification=dd-666',
        'docusign=doc-777',
      ],
      mx: ['aspmx.l.google.com', 'alt1.aspmx.l.google.com'],
      ns: ['amy.ns.cloudflare.com', 'bob.ns.cloudflare.com'],
      cnames: ['cname.vercel-dns.com', 'acme.okta.com'],
    });

    const ids = new Set(matched.map((m) => m.signature.id));
    expect(ids.has('google-workspace')).toBe(true);
    expect(ids.has('sendgrid')).toBe(true);
    expect(ids.has('postmark')).toBe(true);
    expect(ids.has('stripe')).toBe(true);
    expect(ids.has('openai')).toBe(true);
    expect(ids.has('anthropic')).toBe(true);
    expect(ids.has('slack')).toBe(true);
    expect(ids.has('atlassian')).toBe(true);
    expect(ids.has('github')).toBe(true);
    expect(ids.has('linear')).toBe(true);
    expect(ids.has('notion')).toBe(true);
    expect(ids.has('datadog')).toBe(true);
    expect(ids.has('docusign')).toBe(true);
    expect(ids.has('cloudflare')).toBe(true);
    expect(ids.has('vercel')).toBe(true);
    expect(ids.has('okta')).toBe(true);

    const stripe = matched.find((m) => m.signature.id === 'stripe');
    expect(stripe?.signature.operationalHost).toBe('api.stripe.com');
    expect(stripe?.detectedVia).toContain('TXT:stripe-verification');
  });
});

describe('Subdomain sanitization, ranking & CNAME CDN matching', () => {
  it('sanitizes wildcards and rejects invalid or foreign hosts', () => {
    expect(sanitizeSubdomainCandidate('*.API.Example.com.', 'example.com')).toBe('api.example.com');
    expect(sanitizeSubdomainCandidate('example.com', 'example.com')).toBeNull();
    expect(sanitizeSubdomainCandidate('evil-example.com', 'example.com')).toBeNull();
    expect(sanitizeSubdomainCandidate('_acme-challenge.example.com', 'example.com')).toBeNull();
  });

  it('ranks security-critical prefixes before generic hosts', () => {
    const hosts = ['blog.example.com', 'www.example.com', 'api.example.com', 'auth.example.com', 'vpn.example.com'];
    hosts.sort(
      (a, b) => scoreSubdomainPriority(a, 'example.com') - scoreSubdomainPriority(b, 'example.com'),
    );
    expect(hosts.slice(0, 3)).toEqual(['auth.example.com', 'api.example.com', 'vpn.example.com']);
  });

  it('matches major CDN providers from CNAME targets', () => {
    expect(matchCdnFromCname('example.com.cdn.cloudflare.net')).toBe('Cloudflare');
    expect(matchCdnFromCname('dualstack.prod.s.global.fastly.net')).toBe('Fastly');
    expect(matchCdnFromCname('d111111abcdef8.cloudfront.net')).toBe('AWS CloudFront');
    expect(matchCdnFromCname('cname.vercel-dns.com')).toBe('Vercel');
    expect(matchCdnFromCname('edge.azurefd.net')).toBe('Azure Front Door');
  });
});

describe('Email & DNSSEC pure parsers', () => {
  it('grades DNSSEC algorithm IDs accurately under NSA PP-26-4956', () => {
    expect(classifyDnssecAlgorithm(13).verdict).toBe('PP_26_4956_EXPOSED');
    expect(classifyDnssecAlgorithm(15).verdict).toBe('PP_26_4956_EXPOSED');
    expect(classifyDnssecAlgorithm(5).verdict).toBe('PP_26_4956_EXPOSED');
    expect(classifyDnssecAlgorithm(14).verdict).toBe('CNSA_1_INTERIM');
    expect(classifyDnssecAlgorithm(8).verdict).toBe('CNSA_1_INTERIM');
  });

  it('parses MTA-STS policies and infers SPF DKIM selectors', () => {
    const policy = parseMtaStsPolicy('version: STSv1\nmode: enforce\nmx: *.google.com\nmax_age: 604800\n');
    expect(policy).toEqual({
      mode: 'enforce',
      maxAge: 604800,
      mxPatterns: ['*.google.com'],
    });
    expect(inferDkimSelectorsFromSpf('v=spf1 include:mailgun.org include:amazonses.com ~all')).toEqual(
      expect.arrayContaining(['smtp', 'amazonses']),
    );
  });

  it('parses RSA-1024, RSA-2048, RSA-3072, and RFC 8463 Ed25519 DKIM keys accurately', () => {
    const rsa1024 = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({
      type: 'spki',
      format: 'der',
    });
    const dkim1024 = parseDkimRecord('s1', 's1._domainkey.example.com', `v=DKIM1; k=rsa; p=${rsa1024.toString('base64')}`);
    expect(dkim1024?.keyType).toBe('RSA');
    expect(dkim1024?.keyBits).toBe(1024);
    expect(dkim1024?.verdict).toBe('PP_26_4956_EXPOSED');
    expect(dkim1024?.note).toContain('CRITICAL');

    const rsa3072 = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 }).publicKey.export({
      type: 'spki',
      format: 'der',
    });
    const dkim3072 = parseDkimRecord('s2', 's2._domainkey.example.com', `v=DKIM1; k=rsa; p=${rsa3072.toString('base64')}`);
    expect(dkim3072?.keyType).toBe('RSA');
    expect(dkim3072?.keyBits).toBe(3072);
    expect(dkim3072?.verdict).toBe('CNSA_1_INTERIM');

    const rawEd25519 = crypto.randomBytes(32).toString('base64');
    const dkimEd = parseDkimRecord('ed', 'ed._domainkey.example.com', `v=DKIM1; k=ed25519; p=${rawEd25519}`);
    expect(dkimEd?.keyType).toBe('Ed25519');
    expect(dkimEd?.keyBits).toBe(256);
    expect(dkimEd?.verdict).toBe('PP_26_4956_EXPOSED');

    // Revoked DKIM key (empty p=) returns null
    expect(parseDkimRecord('revoked', 'revoked._domainkey.example.com', 'v=DKIM1; p=')).toBeNull();
  });
});

describe('GitHub user SSH keys parser & validator', () => {
  it('validates and normalizes GitHub usernames cleanly', () => {
    expect(normalizeGithubUsername('@torvalds')).toBe('torvalds');
    expect(normalizeGithubUsername('https://github.com/octocat.keys')).toBe('octocat');
    expect(() => normalizeGithubUsername('../etc/passwd')).toThrow();
    expect(() => normalizeGithubUsername('-badname')).toThrow();
  });

  it('parses and grades RSA-1024, RSA-2048, RSA-4096, Ed25519, and ML-DSA keys', () => {
    const body = [
      makeFakeRsaOpenSshKey(1024),
      makeFakeRsaOpenSshKey(2048),
      makeFakeRsaOpenSshKey(4096),
      makeFakeEd25519OpenSshKey(),
      makeFakePqcOpenSshKey('ssh-mldsa44-ed25519'),
      makeFakePqcOpenSshKey('ssh-mldsa87'),
    ].join('\n');

    const findings = parseGithubKeyLines(body, 'https://github.com/testuser.keys');
    expect(findings).toHaveLength(6);

    expect(findings[0]?.bits).toBe(1024);
    expect(findings[0]?.verdict).toBe('PP_26_4956_EXPOSED');

    expect(findings[1]?.bits).toBe(2048);
    expect(findings[1]?.verdict).toBe('PP_26_4956_EXPOSED');
    expect(findings[1]?.note).toContain('legacy stopgap');

    expect(findings[2]?.bits).toBe(4096);
    expect(findings[2]?.verdict).toBe('CNSA_1_INTERIM');

    expect(findings[3]?.keyType).toBe('ssh-ed25519');
    expect(findings[3]?.verdict).toBe('PP_26_4956_EXPOSED');
    expect(findings[3]?.note).toContain('mlkem768x25519-sha256');
    expect(findings[3]?.fingerprint).toMatch(/^SHA256:/);

    expect(findings[4]?.verdict).toBe('RFC_10024_HYBRID');
    expect(findings[5]?.verdict).toBe('CNSA_2_READY');
  });
});

describe('DNSSEC 1,232 B wire size check & DKIM split-TXT reassembly health', () => {
  it('builds EDNS0 DO=1 DNS wire queries, parses DNSKEY+RRSIG responses, and projects 1,232 B headroom', () => {
    const query = buildDnsQueryPacket('example.com', 48, { doBit: true, udpPayloadSize: 4096, id: 0x1234 });
    expect(query.readUInt16BE(0)).toBe(0x1234);
    expect(query.readUInt16BE(4)).toBe(1); // QDCOUNT
    expect(query.readUInt16BE(10)).toBe(1); // ARCOUNT (OPT)

    // Construct a minimal wire DNS response echoing the question + 1 DNSKEY (Alg 13) + 1 RRSIG
    const qname = Buffer.from([7, ...Buffer.from('example'), 3, ...Buffer.from('com'), 0]);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(0x1234, 0);
    header.writeUInt16BE(0x81a0, 2); // QR=1, RD=1, RA=1, AD=1
    header.writeUInt16BE(1, 4); // QDCOUNT = 1
    header.writeUInt16BE(2, 6); // ANCOUNT = 2 (DNSKEY + RRSIG)
    const question = Buffer.concat([qname, Buffer.from([0x00, 0x30, 0x00, 0x01])]); // DNSKEY IN

    const dnskeyRdata = Buffer.concat([
      Buffer.from([0x01, 0x01, 0x03, 13]), // flags=257, proto=3, alg=13 (ECDSAP256SHA256)
      Buffer.alloc(64, 0x42),
    ]);
    const dnskeyRr = Buffer.concat([
      Buffer.from([0xc0, 0x0c]), // compression pointer to qname
      Buffer.from([0x00, 48, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10]),
      Buffer.from([(dnskeyRdata.length >> 8) & 0xff, dnskeyRdata.length & 0xff]),
      dnskeyRdata,
    ]);

    const rrsigRdata = Buffer.alloc(96, 0x33);
    const rrsigRr = Buffer.concat([
      Buffer.from([0xc0, 0x0c]),
      Buffer.from([0x00, 46, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10]),
      Buffer.from([(rrsigRdata.length >> 8) & 0xff, rrsigRdata.length & 0xff]),
      rrsigRdata,
    ]);

    const resp = Buffer.concat([header, question, dnskeyRr, rrsigRr]);
    const parsed = parseDnsWireResponse(resp);
    expect(parsed).not.toBeNull();
    expect(parsed!.totalBytes).toBe(resp.length);
    expect(parsed!.authenticatedData).toBe(true);
    expect(parsed!.dnskeyCount).toBe(1);
    expect(parsed!.rrsigCount).toBe(1);

    // RSA-2048 DNSKEY RDATA size extraction: 1-byte exponent len (3) + 3-byte exponent + 256-byte modulus
    const rsa2048KeyB64 = Buffer.concat([
      Buffer.from([0x03, 0x01, 0x00, 0x01]),
      Buffer.alloc(256, 0xaa),
    ]).toString('base64');
    expect(extractDnskeyKeySize(8, rsa2048KeyB64)).toEqual({ keyBits: 2048, keyBytes: 260 });
    expect(extractDnskeyKeySize(13, Buffer.alloc(64, 0xbb).toString('base64'))).toEqual({
      keyBits: 256,
      keyBytes: 64,
    });

    const sizeCheck = buildDnssecSizeCheck({
      enabled: true,
      algorithms: [
        {
          id: 13,
          name: 'ECDSAP256SHA256',
          keyBits: 256,
          keyBytes: 64,
          verdict: 'PP_26_4956_EXPOSED',
          note: 'P-256 DNSKEY',
        },
      ],
      dnskeyResponseBytes: 1014,
      signedAnswerBytes: 280,
      source: 'authoritative_tcp',
      tcpFallbackStatus: 'open',
      tcpTestedServer: 'ns1.example.com',
    });
    expect(sizeCheck.udpLimitBytes).toBe(1232);
    expect(sizeCheck.headroomBytes).toBe(218);
    expect(sizeCheck.exceedsUdpLimit).toBe(false);
    const rsa4096Proj = sizeCheck.projections.find((p) => p.algorithm.includes('4096'));
    expect(rsa4096Proj?.exceedsUdpLimit).toBe(true);
    expect(rsa4096Proj?.estimatedBytes).toBeGreaterThan(1232);
  });

  it('validates split <=255-byte DKIM TXT chunks and catches truncated/malformed keys', () => {
    const rsa3072 = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 }).publicKey.export({
      type: 'spki',
      format: 'der',
    });
    const fullTxt = `v=DKIM1; k=rsa; p=${rsa3072.toString('base64')}`;
    const chunks: string[] = [];
    for (let i = 0; i < fullTxt.length; i += 255) {
      chunks.push(fullTxt.slice(i, i + 255));
    }
    expect(chunks.length).toBeGreaterThanOrEqual(3);

    const validDkim = parseDkimRecord('s3072', 's3072._domainkey.example.com', chunks);
    expect(validDkim).not.toBeNull();
    expect(validDkim!.keyBits).toBe(3072);
    expect(validDkim!.chunkCount).toBe(chunks.length);
    expect(validDkim!.maxChunkBytes).toBeLessThanOrEqual(255);
    expect(validDkim!.reassemblyValid).toBe(true);
    expect(validDkim!.healthWarning).toBeUndefined();

    // Truncated at 255 bytes (classic DNS paste bug!)
    const truncated = parseDkimRecord('broken', 'broken._domainkey.example.com', [fullTxt.slice(0, 255)]);
    expect(truncated).not.toBeNull();
    expect(truncated!.reassemblyValid).toBe(false);
    expect(truncated!.verdict).toBe('PP_26_4956_EXPOSED');
    expect(truncated!.healthWarning).toBeTruthy();

    // Verify demo acme.example fixture carries sizeCheck, sizeBudget, hardware, and watchOutFor on every priority fix
    const acme = getDemoReport('acme');
    expect(acme.emailDns.dnssec.sizeCheck?.udpLimitBytes).toBe(1232);
    expect(acme.apex.cert?.sizeBudget?.iw10BudgetBytes).toBe(14600);
    expect(acme.localAudit?.hardware?.length).toBeGreaterThanOrEqual(2);
    for (const rem of acme.priorityRemediations) {
      expect(rem.watchOutFor, `missing watchOutFor on ${rem.id}`).toBeTruthy();
    }
  });
});

