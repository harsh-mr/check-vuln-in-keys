import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  buildProofDiffMarkdown,
  computeProofDiff,
  decodeBaselineToken,
  encodeBaselineToken,
  evaluateTlsCutover,
  extractBaselineSnapshot,
  formatDkimDnsRecords,
  getDemoReport,
  getDemoTlsCutoverResult,
  parseDkimRecord,
  splitDkimTxtValue,
  validateDkimPublicKeyInput,
  verifyDkimSelectorCutover,
  verifyJwksRollover,
  type BaselineSnapshot,
  type TlsEndpointResult,
} from '../index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CORE_SRC = path.resolve(__dirname, '..');

describe('Zero-Trust Browser Purity for DKIM Splitter & Proof Diff', () => {
  it('contains ZERO Node built-in imports or Buffer references in dkim-migrator.ts and proof-diff.ts', async () => {
    for (const rel of ['discovery/dkim-migrator.ts', 'export/proof-diff.ts', 'browser.ts']) {
      const src = await fs.readFile(path.join(CORE_SRC, rel), 'utf8');
      expect(src, `${rel} must not import node: modules`).not.toMatch(/from\s+['"]node:/);
      expect(src, `${rel} must not use Node Buffer`).not.toMatch(/\bBuffer\b/);
    }
  });
});

describe('DKIM Public-Key Validator & 255-Byte Multi-Provider Splitter', () => {
  it('blocks private key PEMs immediately via Private Key Shield', () => {
    const priv =
      '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtest\n-----END PRIVATE KEY-----';
    const res = validateDkimPublicKeyInput(priv);
    expect(res.ok).toBe(false);
    expect(res.privateKeyBlocked).toBe(true);
    expect(res.error).toContain('Private Key Shield');
  });

  it('validates real RSA-3072 SPKI PEM, splits <=250 B chunks, formats 6 DNS providers, and round-trips through parseDkimRecord', () => {
    const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
    const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

    const validated = validateDkimPublicKeyInput(pem);
    expect(validated.ok).toBe(true);
    expect(validated.keyType).toBe('rsa');
    expect(validated.keyBits).toBe(3072);
    expect(validated.verdict).toBe('CNSA_1_INTERIM');
    expect(validated.keySha256).toMatch(/^[0-9a-f]{64}$/);

    const formatted = formatDkimDnsRecords({
      domain: 'acme.example',
      selector: 's202612',
      validation: validated,
    });
    expect(formatted).not.toBeNull();
    expect(formatted!.recordName).toBe('s202612._domainkey.acme.example');
    expect(formatted!.split.chunkCount).toBe(3);
    expect(formatted!.split.chunkByteLengths.every((b) => b <= 250)).toBe(true);
    expect(formatted!.formats.map((f) => f.id)).toEqual([
      'cloudflare',
      'route53',
      'bind',
      'gcloud',
      'terraform',
      'generic',
    ]);

    // Round-trip the generated chunks directly back through our live DNS reassembly parser
    const reassembled = parseDkimRecord('s202612', formatted!.recordName, formatted!.split.chunks);
    expect(reassembled).not.toBeNull();
    expect(reassembled!.keyType.toUpperCase()).toBe('RSA');
    expect(reassembled!.keyBits).toBe(3072);
    expect(reassembled!.reassemblyValid).toBe(true);
  });

  it('extracts raw 32-byte RFC 8463 key from Ed25519 SPKI PEM', () => {
    const { publicKey } = crypto.generateKeyPairSync('ed25519');
    const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const validated = validateDkimPublicKeyInput(pem);
    expect(validated.ok).toBe(true);
    expect(validated.keyType).toBe('ed25519');
    expect(validated.keyBits).toBe(256);
    expect(validated.dkimValue).toMatch(/^v=DKIM1; k=ed25519; p=/);
    const split = splitDkimTxtValue(validated.dkimValue!);
    expect(split.exceedsSingleTxtString).toBe(false);
    expect(split.chunkCount).toBe(1);
  });
});

describe('Before / After Proof Diff & Stateless Baseline Token', () => {
  it('encodes/decodes baseline tokens losslessly and computes Before -> After proof & Markdown receipt', () => {
    const beforeReport = getDemoReport('acme');
    const beforeSnap = extractBaselineSnapshot(beforeReport, 54, 'D');
    const token = encodeBaselineToken(beforeSnap);
    expect(token.startsWith('qf1.')).toBe(true);
    expect(decodeBaselineToken(token)).toEqual(beforeSnap);
    expect(decodeBaselineToken('invalid-token')).toBeNull();

    // Simulate upgrading api.acme.example, auth.acme.example, and adding verified RSA-3072 DKIM
    const afterSnap: BaselineSnapshot = {
      ...beforeSnap,
      scannedAt: '2026-12-06T12:00:00.000Z',
      score: 91,
      grade: 'A',
      overallVerdict: 'RFC_10024_HYBRID',
      cdnIllusion: false,
      subdomains: beforeSnap.subdomains.map((s) =>
        s.host === 'api.acme.example' || s.host === 'auth.acme.example'
          ? { ...s, verdict: 'RFC_10024_HYBRID', group: 'X25519MLKEM768' }
          : s,
      ),
      mtaStsMode: 'enforce',
      dkim: [
        ...beforeSnap.dkim,
        {
          selector: 's202612',
          keyType: 'rsa',
          keyBits: 3072,
          verdict: 'CNSA_1_INTERIM',
          reassemblyValid: true,
        },
      ],
    };

    const diff = computeProofDiff(beforeSnap, afterSnap);
    expect(diff.outcome).toBe('improved');
    expect(diff.scoreDelta).toBe(37);
    expect(diff.regressed).toHaveLength(0);
    expect(diff.improved.some((i) => i.target === 'api.acme.example')).toBe(true);
    expect(diff.improved.some((i) => i.target === 's202612._domainkey')).toBe(true);
    expect(diff.safetyChecks.every((s) => s.status !== 'fail')).toBe(true);
    expect(
      diff.safetyChecks
        .filter((s) => s.id !== 'quic-anti-amp')
        .every((s) => s.status === 'pass'),
    ).toBe(true);
    expect(diff.safetyChecks.some((s) => s.id === 'quic-anti-amp')).toBe(true);

    const md = buildProofDiffMarkdown(diff, 'https://www.quantafeed.com');
    expect(md).toContain('Post-Quantum Upgrade Verification Receipt');
    expect(md).toContain('+37 pts');
    expect(md).toContain('api.acme.example');
    expect(md).toContain('/badge/acme.example.svg');
  });
});

describe('Zero-Trust Pre-Cutover Live Verifiers', () => {
  it('TLS cutover verifier passes when ML-KEM + classical fallback + IW10 are healthy and blocks if classical fallback breaks', () => {
    const demo = getDemoTlsCutoverResult();
    expect(demo.status).toBe('safe_to_switch');
    expect(demo.mlkemActive).toBe(true);
    expect(demo.classicalFallbackOk).toBe(true);
    expect(demo.middleboxClean).toBe(true);
    expect(demo.markdownProof).toContain('SAFE TO SWITCH');

    // Break classical fallback (and TLS 1.2) -> must BLOCK cutover so older browsers don't break
    const brokenFallbackStaging: TlsEndpointResult = {
      ...demo.staging,
      wire: {
        ...demo.staging.wire!,
        supportedClassicalGroups: [],
        tls12Supported: false,
      },
    };
    const blocked = evaluateTlsCutover(brokenFallbackStaging, demo.prod);
    expect(blocked.status).toBe('blocked');
    expect(blocked.classicalFallbackOk).toBe(false);
    expect(blocked.checks.some((c) => c.id === 'classical-fallback' && c.status === 'fail')).toBe(true);
  });

  it('DKIM cutover verifier verifies live RSA-3072 split TXT + exact SHA-256 and blocks mismatches or NXDOMAIN', async () => {
    const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
    const der = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    const sha256 = crypto.createHash('sha256').update(der).digest('hex');
    const txtValue = `v=DKIM1; k=rsa; p=${der.toString('base64')}`;
    const chunks = splitDkimTxtValue(txtValue, 250).chunks;

    const passRes = await verifyDkimSelectorCutover('acme.example', 's202612', {
      expectedSha256: sha256,
      resolveTxtFn: async () => [chunks],
    });
    expect(passRes.status).toBe('safe_to_switch');
    expect(passRes.found).toBe(true);
    expect(passRes.matchesExpectedKey).toBe(true);
    expect(passRes.liveKeySha256).toBe(sha256);

    // Wrong expected fingerprint -> blocked
    const mismatchRes = await verifyDkimSelectorCutover('acme.example', 's202612', {
      expectedSha256: '0'.repeat(64),
      resolveTxtFn: async () => [chunks],
    });
    expect(mismatchRes.status).toBe('blocked');
    expect(mismatchRes.matchesExpectedKey).toBe(false);

    // NXDOMAIN -> blocked
    const missingRes = await verifyDkimSelectorCutover('acme.example', 'missing', {
      resolveTxtFn: async () => [],
    });
    expect(missingRes.status).toBe('blocked');
    expect(missingRes.found).toBe(false);
  });

  it('JWKS rollover verifier confirms dual-key overlap, catches single-key logout risk, and blocks private key leaks', async () => {
    const dualJwks = JSON.stringify({
      keys: [
        { kty: 'EC', crv: 'P-256', use: 'sig', alg: 'ES256', kid: 'k-old', x: 'AA', y: 'BB' },
        { kty: 'EC', crv: 'P-384', use: 'sig', alg: 'ES384', kid: 'k-new', x: 'CC', y: 'DD' },
      ],
    });
    const okRes = await verifyJwksRollover('https://auth.acme.example/.well-known/jwks.json', {
      oldKid: 'k-old',
      newKid: 'k-new',
      fetcher: async (url) => ({ status: 200, body: dualJwks, url }),
    });
    expect(okRes.status).toBe('safe_to_switch');
    expect(okRes.dualKeyPublished).toBe(true);
    expect(okRes.oldKidFound).toBe(true);
    expect(okRes.newKidFound).toBe(true);

    // Single key published -> blocked (would log out active users!)
    const singleJwks = JSON.stringify({
      keys: [{ kty: 'EC', crv: 'P-384', use: 'sig', alg: 'ES384', kid: 'k-new', x: 'CC', y: 'DD' }],
    });
    const singleRes = await verifyJwksRollover('https://auth.acme.example/.well-known/jwks.json', {
      fetcher: async (url) => ({ status: 200, body: singleJwks, url }),
    });
    expect(singleRes.status).toBe('blocked');
    expect(singleRes.dualKeyPublished).toBe(false);

    // Private key leak (`d`) -> blocked immediately!
    const leakedJwks = JSON.stringify({
      keys: [
        { kty: 'EC', crv: 'P-256', use: 'sig', alg: 'ES256', kid: 'k-old', x: 'AA', y: 'BB' },
        { kty: 'EC', crv: 'P-384', use: 'sig', alg: 'ES384', kid: 'k-new', x: 'CC', y: 'DD', d: 'SECRET' },
      ],
    });
    const leakRes = await verifyJwksRollover('https://auth.acme.example/.well-known/jwks.json', {
      fetcher: async (url) => ({ status: 200, body: leakedJwks, url }),
    });
    expect(leakRes.status).toBe('blocked');
    expect(leakRes.hasPrivateKeyLeak).toBe(true);
  });
});
