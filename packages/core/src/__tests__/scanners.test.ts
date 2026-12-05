import { describe, it, expect, afterEach } from 'vitest';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';

import {
  inspectPastedCrypto,
  parseSshPublicKeyLine,
  detectOmniInputIntent,
  estimateJwtTokenHeadroom,
} from '../scanners/paste-inspector.js';
import {
  scanLocalTools,
  parseSemver,
  gteSemver,
  parseTpm2AlgorithmsOutput,
  parseYubikeyInfoOutput,
  parsePkcs11Output,
} from '../scanners/local-tools.js';
import { scanLocalSsh } from '../scanners/ssh-local.js';
import { scanFileEntries } from '../scanners/repo-rules.js';
import { scanLocalRepo, scanLocalAndRepo } from '../scanners/repo-scanner.js';
import {
  parseGithubRepoSpec,
  extractTarTextEntries,
} from '../scanners/github-repo.js';

// ---------------------------------------------------------------------------
// Test Fixture Builders (Real Wire Blobs, JWTs, TARs)
// ---------------------------------------------------------------------------

function sshString(data: Buffer | string): Buffer {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

function sshMpIntFromUnsigned(raw: Buffer): Buffer {
  let i = 0;
  while (i < raw.length && raw[i] === 0) i++;
  const trimmed = raw.subarray(i);
  if (trimmed.length === 0) return sshString(Buffer.alloc(0));
  if ((trimmed[0]! & 0x80) !== 0) {
    return sshString(Buffer.concat([Buffer.from([0x00]), trimmed]));
  }
  return sshString(trimmed);
}

function makeRsaSshPubLine(bits: number, comment = `rsa-${bits}@test`): { line: string; blob: Buffer } {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits });
  const jwk = publicKey.export({ format: 'jwk' });
  const eBuf = Buffer.from(jwk.e!, 'base64url');
  const nBuf = Buffer.from(jwk.n!, 'base64url');
  const blob = Buffer.concat([
    sshString('ssh-rsa'),
    sshMpIntFromUnsigned(eBuf),
    sshMpIntFromUnsigned(nBuf),
  ]);
  return {
    line: `ssh-rsa ${blob.toString('base64')} ${comment}`,
    blob,
  };
}

function makeEd25519SshPubLine(comment = 'ed25519@test'): { line: string; blob: Buffer } {
  const { publicKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' });
  const rawPub = Buffer.from(jwk.x!, 'base64url');
  const blob = Buffer.concat([sshString('ssh-ed25519'), sshString(rawPub)]);
  return {
    line: `ssh-ed25519 ${blob.toString('base64')} ${comment}`,
    blob,
  };
}

function makeEcdsaSshPubLine(curve: 'nistp256' | 'nistp384'): string {
  const namedCurve = curve === 'nistp256' ? 'prime256v1' : 'secp384r1';
  const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x!, 'base64url');
  const y = Buffer.from(jwk.y!, 'base64url');
  const uncompressed = Buffer.concat([Buffer.from([0x04]), x, y]);
  const keyType = `ecdsa-sha2-${curve}`;
  const blob = Buffer.concat([
    sshString(keyType),
    sshString(curve),
    sshString(uncompressed),
  ]);
  return `${keyType} ${blob.toString('base64')} ${curve}@test`;
}

function makeSyntheticSshPubLine(keyType: string, payloadBytes = 32): string {
  const blob = Buffer.concat([
    sshString(keyType),
    sshString(Buffer.alloc(payloadBytes, 0x42)),
  ]);
  return `${keyType} ${blob.toString('base64')} pq@test`;
}

function makeJwt(header: Record<string, unknown>, payload: Record<string, unknown> = { sub: '123', iss: 'auth.acme.example', exp: 1800000000 }): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.fake_signature_segment`;
}

function buildUstarTar(files: Array<{ name: string; content: string }>): Buffer {
  const chunks: Buffer[] = [];
  for (const f of files) {
    const body = Buffer.from(f.content, 'utf8');
    const header = Buffer.alloc(512, 0);
    header.write(f.name, 0, Math.min(100, f.name.length), 'utf8');
    header.write('0000644\0', 100, 8, 'ascii');
    header.write('0000000\0', 108, 8, 'ascii');
    header.write('0000000\0', 116, 8, 'ascii');
    header.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
    header.write('00000000000\0', 136, 12, 'ascii');
    header.write('        ', 148, 8, 'ascii');
    header[156] = 48; // '0' regular file
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');

    let checksum = 0;
    for (let i = 0; i < 512; i++) checksum += header[i]!;
    header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');

    chunks.push(header);
    chunks.push(body);
    const pad = (512 - (body.length % 512)) % 512;
    if (pad > 0) chunks.push(Buffer.alloc(pad, 0));
  }
  chunks.push(Buffer.alloc(1024, 0)); // two zero end-of-archive blocks
  return Buffer.concat(chunks);
}

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    // Restore permissions on any chmod 0o000 fixture files before removal
    try {
      const entries = await fs.readdir(dir);
      for (const name of entries) {
        await fs.chmod(path.join(dir, name), 0o600).catch(() => {});
      }
    } catch {
      // ignore
    }
    await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

// ---------------------------------------------------------------------------
// 1. Browser Safety Static Verification
// ---------------------------------------------------------------------------

describe('browser entrypoint purity', () => {
  it('contains ZERO Node.js built-in imports or Buffer references in browser.ts and paste-inspector.ts', async () => {
    const browserSrc = await fs.readFile(
      path.resolve(import.meta.dirname, '../browser.ts'),
      'utf8',
    );
    const inspectorSrc = await fs.readFile(
      path.resolve(import.meta.dirname, '../scanners/paste-inspector.ts'),
      'utf8',
    );

    const forbidden = [
      /from\s+['"]node:/,
      /from\s+['"](?:fs|crypto|buffer|path|os|child_process|zlib|net|tls|dns)['"]/,
      /\bBuffer\./,
    ];

    for (const pattern of forbidden) {
      expect(browserSrc).not.toMatch(pattern);
      expect(inspectorSrc).not.toMatch(pattern);
    }
  });
});

// ---------------------------------------------------------------------------
// 2. Paste Inspector Tests (Private Keys, JWT, WireGuard, SSH, X.509/SPKI PEM)
// ---------------------------------------------------------------------------

describe('inspectPastedCrypto & parseSshPublicKeyLine', () => {
  it('immediately blocks and scrubs all PEM/OpenSSH private key formats', () => {
    const samples = [
      '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----',
      '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----',
      '-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI\n-----END EC PRIVATE KEY-----',
      '-----BEGIN PRIVATE KEY-----\nMIGHAgEA\n-----END PRIVATE KEY-----',
    ];

    for (const sample of samples) {
      const res = inspectPastedCrypto(sample);
      expect(res.detectedType).toBe('private_key_blocked');
      expect(res.blockedSensitive).toBe(true);
      expect(res.verdict).toBe('INCONCLUSIVE');
      expect(res.severity).toBe('critical');
      expect(res.details).toEqual({});
      expect(res.remediations).toEqual([]);
      expect(detectOmniInputIntent(sample)).toBe('private_key');
    }
  });

  it('inspects JWTs across ES256, EdDSA, ES384, RS256, HS256, ML-DSA-87, and none', () => {
    const es256 = inspectPastedCrypto(makeJwt({ alg: 'ES256', typ: 'JWT', kid: 'k-1' }));
    expect(es256.detectedType).toBe('jwt');
    expect(es256.verdict).toBe('PP_26_4956_EXPOSED');
    expect(es256.clock).toBe('immediate_ecc256');
    expect(es256.details.alg).toBe('ES256');
    expect(es256.details.kid).toBe('k-1');
    expect(es256.details.iss).toBe('auth.acme.example');

    const eddsa = inspectPastedCrypto(makeJwt({ alg: 'EdDSA', typ: 'JWT' }));
    expect(eddsa.verdict).toBe('PP_26_4956_EXPOSED');

    const es384 = inspectPastedCrypto(makeJwt({ alg: 'ES384', typ: 'JWT' }));
    expect(es384.verdict).toBe('CNSA_1_INTERIM');

    const rs256 = inspectPastedCrypto(makeJwt({ alg: 'RS256', typ: 'JWT' }));
    expect(rs256.verdict).toBe('CNSA_1_INTERIM');
    expect(rs256.summary).toMatch(/3072/);

    const hs256 = inspectPastedCrypto(makeJwt({ alg: 'HS256', typ: 'JWT' }));
    expect(hs256.verdict).toBe('PP_26_4956_EXPOSED');
    expect(hs256.summary.toLowerCase()).toContain('symmetric');

    const mldsa = inspectPastedCrypto(makeJwt({ alg: 'ML-DSA-87', typ: 'JWT' }));
    expect(mldsa.verdict).toBe('CNSA_2_READY');

    const noneJwt = inspectPastedCrypto(makeJwt({ alg: 'none', typ: 'JWT' }));
    expect(noneJwt.verdict).toBe('PP_26_4956_EXPOSED');
    expect(noneJwt.severity).toBe('critical');
  });

  it('inspects WireGuard configs for missing vs present PresharedKey and scrubs PrivateKey warnings', () => {
    const secretVal = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    const wgExposed = `
[Interface]
PrivateKey = ${secretVal}
Address = 10.0.0.1/24

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 10.0.0.2/32
`;
    const resExposed = inspectPastedCrypto(wgExposed);
    expect(resExposed.detectedType).toBe('wireguard_conf');
    expect(resExposed.verdict).toBe('PP_26_4956_EXPOSED');
    expect(resExposed.clock).toBe('immediate_ecc256');
    expect(resExposed.details.peersMissingPresharedKey).toBe('1');
    expect(resExposed.details.privateKeyWarning).toBeTruthy();
    expect(resExposed.remediations[0]?.command).toBe('wg genpsk');
    // Private key value must NEVER be echoed in any field
    expect(JSON.stringify(resExposed)).not.toContain(secretVal);

    const wgHardened = `
[Interface]
PrivateKey = <REDACTED>
Address = 10.0.0.1/24

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
AllowedIPs = 10.0.0.2/32
`;
    const resHardened = inspectPastedCrypto(wgHardened);
    expect(resHardened.detectedType).toBe('wireguard_conf');
    expect(resHardened.verdict).toBe('RFC_10024_HYBRID');
    expect(resHardened.severity).toBe('pass');
    expect(resHardened.details.peersWithPresharedKey).toBe('1');
    expect(resHardened.details.privateKeyWarning).toBeUndefined();
  });

  it('parses OpenSSH public keys with exact RSA modulus bits, SHA256 fingerprint, ECDSA, Ed25519, DSA, and ML-DSA', () => {
    const ed = makeEd25519SshPubLine('dev@laptop');
    const expectedFp = `SHA256:${crypto.createHash('sha256').update(ed.blob).digest('base64').replace(/=+$/, '')}`;

    const edFinding = parseSshPublicKeyLine(`from="10.0.0.1" ${ed.line}`, 'local_pub', 'authorized_keys');
    expect(edFinding).not.toBeNull();
    expect(edFinding!.keyType).toBe('ssh-ed25519');
    expect(edFinding!.bits).toBe(256);
    expect(edFinding!.fingerprint).toBe(expectedFp);
    expect(edFinding!.verdict).toBe('PP_26_4956_EXPOSED');
    expect(edFinding!.note).toContain('mlkem768x25519-sha256');
    expect(edFinding!.note).toContain('ssh-mldsa44-ed25519');

    const rsa2048 = makeRsaSshPubLine(2048);
    const rsa2048Finding = parseSshPublicKeyLine(rsa2048.line, 'paste');
    expect(rsa2048Finding!.bits).toBe(2048);
    expect(rsa2048Finding!.verdict).toBe('PP_26_4956_EXPOSED');
    expect(rsa2048Finding!.note.toLowerCase()).toContain('legacy');

    const rsa4096 = makeRsaSshPubLine(4096);
    const rsa4096Finding = parseSshPublicKeyLine(rsa4096.line, 'paste');
    expect(rsa4096Finding!.bits).toBe(4096);
    expect(rsa4096Finding!.verdict).toBe('CNSA_1_INTERIM');

    const p256Finding = parseSshPublicKeyLine(makeEcdsaSshPubLine('nistp256'), 'paste');
    expect(p256Finding!.verdict).toBe('PP_26_4956_EXPOSED');
    expect(p256Finding!.bits).toBe(256);

    const p384Finding = parseSshPublicKeyLine(makeEcdsaSshPubLine('nistp384'), 'paste');
    expect(p384Finding!.verdict).toBe('CNSA_1_INTERIM');
    expect(p384Finding!.bits).toBe(384);

    const mldsa44 = parseSshPublicKeyLine(makeSyntheticSshPubLine('ssh-mldsa44-ed25519', 64), 'paste');
    expect(mldsa44!.verdict).toBe('RFC_10024_HYBRID');

    const mldsa87 = parseSshPublicKeyLine(makeSyntheticSshPubLine('ssh-mldsa87', 64), 'paste');
    expect(mldsa87!.verdict).toBe('CNSA_2_READY');

    const dss = parseSshPublicKeyLine(makeSyntheticSshPubLine('ssh-dss', 128), 'paste');
    expect(dss!.verdict).toBe('PP_26_4956_EXPOSED');
    expect(dss!.remediation?.severity).toBe('critical');
  });

  it('decodes X.509 certificate PEMs and SPKI public key PEMs via pure-TS ASN.1 DER parser', async () => {
    // 1. SPKI Public Key PEMs (P-256, P-384, RSA-2048, RSA-4096, Ed25519)
    const p256Pem = crypto
      .generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
      .publicKey.export({ type: 'spki', format: 'pem' })
      .toString();
    const resP256 = inspectPastedCrypto(p256Pem);
    expect(resP256.detectedType).toBe('public_key_pem');
    expect(resP256.verdict).toBe('PP_26_4956_EXPOSED');
    expect(resP256.details.keyAlgorithm).toBe('EC');
    expect(resP256.details.curve).toContain('P-256');
    expect(resP256.details.keyBits).toBe('256');

    const p384Pem = crypto
      .generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
      .publicKey.export({ type: 'spki', format: 'pem' })
      .toString();
    const resP384 = inspectPastedCrypto(p384Pem);
    expect(resP384.verdict).toBe('CNSA_1_INTERIM');
    expect(resP384.details.curve).toContain('P-384');

    const rsa4096Pem = crypto
      .generateKeyPairSync('rsa', { modulusLength: 4096 })
      .publicKey.export({ type: 'spki', format: 'pem' })
      .toString();
    const resRsa4096 = inspectPastedCrypto(rsa4096Pem);
    expect(resRsa4096.verdict).toBe('CNSA_1_INTERIM');
    expect(resRsa4096.details.keyAlgorithm).toBe('RSA');
    expect(resRsa4096.details.keyBits).toBe('4096');

    const ed25519Pem = crypto
      .generateKeyPairSync('ed25519')
      .publicKey.export({ type: 'spki', format: 'pem' })
      .toString();
    const resEd = inspectPastedCrypto(ed25519Pem);
    expect(resEd.verdict).toBe('PP_26_4956_EXPOSED');
    expect(resEd.details.keyAlgorithm).toBe('Ed25519');

    // 2. Real X.509 Certificate PEM generated via openssl CLI
    const tmpDir = await makeTempDir('quantafeed-cert-');
    const certPath = path.join(tmpDir, 'cert.pem');
    const keyPath = path.join(tmpDir, 'key.pem');
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-nodes',
        '-subj',
        '/CN=api.acme.example/O=Acme Corp',
      ],
      { stdio: 'ignore' },
    );
    const certPem = await fs.readFile(certPath, 'utf8');
    const certRes = inspectPastedCrypto(certPem);
    expect(certRes.detectedType).toBe('x509_cert');
    expect(certRes.verdict).toBe('PP_26_4956_EXPOSED');
    expect(certRes.details.keyAlgorithm).toBe('EC');
    expect(certRes.details.curve).toContain('P-256');
    expect(certRes.details.signatureAlgorithm).toBe('ecdsa-with-SHA256');
    expect(certRes.details.subject).toContain('CN=api.acme.example');
  });

  it('accurately detects Omni-Input intents', () => {
    expect(detectOmniInputIntent('')).toBe('empty');
    expect(detectOmniInputIntent('stripe.com')).toBe('domain');
    expect(detectOmniInputIntent('https://example.com/login')).toBe('domain');
    expect(detectOmniInputIntent('github.com')).toBe('domain');
    expect(detectOmniInputIntent('@torvalds')).toBe('github_user');
    expect(detectOmniInputIntent('https://github.com/torvalds')).toBe('github_user');
    expect(detectOmniInputIntent('https://github.com/torvalds.keys')).toBe('github_user');
    expect(detectOmniInputIntent('cloudflare/circl')).toBe('github_repo');
    expect(detectOmniInputIntent('https://github.com/harsh-mr/check-vuln-in-keys')).toBe('github_repo');
    expect(detectOmniInputIntent(makeJwt({ alg: 'ES256' }))).toBe('paste_crypto');
    expect(detectOmniInputIntent(makeEd25519SshPubLine().line)).toBe('paste_crypto');
  });
});

// ---------------------------------------------------------------------------
// 3. Local Repository Scanner Tests
// ---------------------------------------------------------------------------

describe('scanLocalRepo & scanLocalAndRepo', () => {
  it('detects Nginx, Terraform, K8s, WireGuard, JWT, Pairing/TLS deps, Dockerfile, SSH pubkey, and committed private keys without echoing secret bytes', async () => {
    const repoDir = await makeTempDir('quantafeed-repo-');

    await fs.mkdir(path.join(repoDir, 'nginx'), { recursive: true });
    await fs.mkdir(path.join(repoDir, 'infra'), { recursive: true });
    await fs.mkdir(path.join(repoDir, 'k8s'), { recursive: true });
    await fs.mkdir(path.join(repoDir, 'vpn'), { recursive: true });
    await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
    await fs.mkdir(path.join(repoDir, 'deploy'), { recursive: true });
    await fs.mkdir(path.join(repoDir, 'node_modules/ignored'), { recursive: true });

    await fs.writeFile(
      path.join(repoDir, 'nginx/default.conf'),
      `server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n`,
    );

    await fs.writeFile(
      path.join(repoDir, 'infra/main.tf'),
      `resource "aws_lb_listener" "https" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n\nresource "tls_private_key" "app" {\n  algorithm   = "ECDSA"\n  ecdsa_curve = "P256"\n}\n\nresource "aws_kms_key" "sign" {\n  customer_master_key_spec = "ECC_NIST_P256"\n}\n`,
    );

    await fs.writeFile(
      path.join(repoDir, 'k8s/cert.yaml'),
      `apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: ECDSA\n    size: 256\n`,
    );

    await fs.writeFile(
      path.join(repoDir, 'vpn/wg0.conf'),
      `[Interface]\nAddress = 10.0.0.1/24\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nAllowedIPs = 10.0.0.2/32\n`,
    );

    await fs.writeFile(
      path.join(repoDir, 'src/auth.ts'),
      `export function sign(payload: unknown, key: string) {\n  return jwt.sign(payload, key, { algorithm: 'ES256' });\n}\n`,
    );

    await fs.writeFile(
      path.join(repoDir, 'package.json'),
      JSON.stringify({ dependencies: { blst: '^0.3.13', elliptic: '^6.5.7' } }, null, 2),
    );

    await fs.writeFile(
      path.join(repoDir, 'Cargo.toml'),
      `[dependencies]\nrustls = "0.23.19"\n`,
    );

    await fs.writeFile(
      path.join(repoDir, 'Dockerfile'),
      `FROM golang:1.22-alpine\nRUN echo hello\n`,
    );

    await fs.writeFile(
      path.join(repoDir, 'deploy/id_ed25519.pub'),
      `${makeEd25519SshPubLine('deploy@prod').line}\n`,
    );

    const leakedSecret = 'SUPER_SECRET_KEY_BODY_NEVER_ECHO_99999';
    await fs.writeFile(
      path.join(repoDir, 'deploy/leaked.key'),
      `-----BEGIN RSA PRIVATE KEY-----\n${leakedSecret}\n-----END RSA PRIVATE KEY-----\n`,
    );

    // Must be skipped
    await fs.writeFile(
      path.join(repoDir, 'node_modules/ignored/nginx.conf'),
      `ssl_protocols TLSv1;\n`,
    );

    const { findings, filesScanned } = await scanLocalRepo(repoDir);
    expect(filesScanned).toBe(10);

    const categories = new Set(findings.map((f) => f.category));
    expect(categories.has('nginx')).toBe(true);
    expect(categories.has('terraform')).toBe(true);
    expect(categories.has('kubernetes')).toBe(true);
    expect(categories.has('wireguard')).toBe(true);
    expect(categories.has('jwt')).toBe(true);
    expect(categories.has('pairing_crypto')).toBe(true);
    expect(categories.has('tls_lib')).toBe(true);
    expect(categories.has('docker')).toBe(true);
    expect(categories.has('pem_key')).toBe(true);

    // Verify specific findings
    expect(findings.some((f) => f.id === 'nginx-legacy-tls')).toBe(true);
    expect(findings.some((f) => f.id === 'nginx-ecdh-no-pq')).toBe(true);
    expect(findings.some((f) => f.id === 'tf-aws-lb-legacy-policy')).toBe(true);
    expect(findings.some((f) => f.id === 'tf-tls-private-key-p256')).toBe(true);
    expect(findings.some((f) => f.id === 'tf-aws-kms-weak-spec')).toBe(true);
    expect(findings.some((f) => f.id === 'k8s-cert-manager-ecdsa256')).toBe(true);
    expect(findings.some((f) => f.id === 'wg-missing-preshared-key')).toBe(true);
    expect(findings.some((f) => f.id === 'jwt-ecc256-es256')).toBe(true);
    expect(findings.some((f) => f.id === 'dep-pairing-crypto')).toBe(true);
    expect(findings.some((f) => f.id === 'dep-rustls-outdated')).toBe(true);
    expect(findings.some((f) => f.id === 'docker-outdated-tls-base')).toBe(true);
    expect(findings.some((f) => f.id === 'repo-ssh-pubkey-ssh-ed25519')).toBe(true);
    expect(findings.some((f) => f.id === 'repo-private-key-committed')).toBe(true);

    // node_modules must never be scanned
    expect(findings.some((f) => f.file.includes('node_modules'))).toBe(false);

    // Committed private key body must NEVER be echoed in findings
    expect(JSON.stringify(findings)).not.toContain(leakedSecret);

    // Combined scanLocalAndRepo check
    const audit = await scanLocalAndRepo(repoDir, { skipTools: true, skipSsh: true });
    expect(audit.source).toBe('cli_local');
    expect(audit.filesScanned).toBe(10);
    expect(audit.verdict).toBe('PP_26_4956_EXPOSED');
  });

  it('covers Caddy, HAProxy, Envoy, Go/Node/Python TLS, sshd_config, and critical RSA-1024 SSH keys', () => {
    const rsa1024 = makeRsaSshPubLine(1024, 'legacy-1024@old');
    const rsa1024Finding = parseSshPublicKeyLine(rsa1024.line, 'paste');
    expect(rsa1024Finding!.bits).toBe(1024);
    expect(rsa1024Finding!.verdict).toBe('PP_26_4956_EXPOSED');
    expect(rsa1024Finding!.remediation?.severity).toBe('critical');

    const { findings } = scanFileEntries([
      { path: 'Caddyfile', content: 'tls {\n  protocols tls1.2\n  curves p256\n}\n' },
      { path: 'haproxy.cfg', content: 'global\n  ssl-default-bind-options ssl-min-ver TLSv1.2\n  curves P-256:X25519\n' },
      { path: 'envoy.yaml', content: 'common_tls_context:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_2\n    ecdh_curves: ["P-256", "X25519"]\n' },
      { path: 'server.go', content: 'cfg := &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}}\n' },
      { path: 'server.ts', content: "const opts = { minVersion: 'TLSv1.2', ecdhCurve: 'P-256' };\n" },
      { path: 'client.py', content: 'ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n' },
      { path: 'sshd_config', content: 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n' },
    ]);

    const cats = new Set(findings.map((f) => f.category));
    expect(cats.has('caddy')).toBe(true);
    expect(cats.has('haproxy')).toBe(true);
    expect(cats.has('envoy')).toBe(true);
    expect(cats.has('tls_lib')).toBe(true);
    expect(cats.has('ssh_config')).toBe(true);
    expect(findings.some((f) => f.id === 'go-tls-legacy-min-version')).toBe(true);
    expect(findings.some((f) => f.id === 'go-tls-curve-pin')).toBe(true);
    expect(findings.some((f) => f.id === 'node-tls-legacy-min-version')).toBe(true);
    expect(findings.some((f) => f.id === 'node-tls-ecdh-pin')).toBe(true);
    expect(findings.some((f) => f.id === 'python-tls-legacy')).toBe(true);
    expect(findings.some((f) => f.id === 'ssh-config-legacy-kex')).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 4. Privacy-Safe Local ~/.ssh Scanner Tests
// ---------------------------------------------------------------------------

describe('scanLocalSsh hard privacy invariant', () => {
  it('NEVER reads private key files, reports orphan private keys as private_unread, and redacts HostName in config', async () => {
    const sshDir = await makeTempDir('quantafeed-ssh-');

    // Paired key: id_ed25519 (private, chmod 000!) + id_ed25519.pub
    await fs.writeFile(path.join(sshDir, 'id_ed25519'), 'PRIVATE_MATERIAL_MUST_NEVER_BE_READ');
    await fs.chmod(path.join(sshDir, 'id_ed25519'), 0o000);
    await fs.writeFile(
      path.join(sshDir, 'id_ed25519.pub'),
      `${makeEd25519SshPubLine('alice@workstation').line}\n`,
    );

    // Orphan private key without .pub counterpart (also chmod 000!)
    await fs.writeFile(path.join(sshDir, 'id_rsa_orphan'), 'ORPHAN_PRIVATE_MATERIAL');
    await fs.chmod(path.join(sshDir, 'id_rsa_orphan'), 0o000);

    // ~/.ssh/config with secret HostName + classical KexAlgorithms pin
    await fs.writeFile(
      path.join(sshDir, 'config'),
      `Host secret-bastion\n  HostName 10.99.88.77\n  KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n`,
    );

    const findings = await scanLocalSsh(sshDir);

    // 1. Public key parsed from id_ed25519.pub
    const pubFinding = findings.find((f) => f.source === 'local_pub');
    expect(pubFinding).toBeDefined();
    expect(pubFinding!.file).toBe('id_ed25519.pub');
    expect(pubFinding!.keyType).toBe('ssh-ed25519');
    expect(pubFinding!.verdict).toBe('PP_26_4956_EXPOSED');

    // 2. Orphan private key recorded as private_unread WITHOUT reading
    const unread = findings.find((f) => f.source === 'private_unread');
    expect(unread).toBeDefined();
    expect(unread!.file).toBe('id_rsa_orphan');
    expect(unread!.note).toBe(
      'Private key file NEVER read by quantafeed — inspect locally with: ssh-keygen -lf ~/.ssh/id_rsa_orphan',
    );

    // 3. Config KexAlgorithms legacy pin flagged & HostName strictly redacted
    const cfgFinding = findings.find((f) => f.source === 'local_config');
    expect(cfgFinding).toBeDefined();
    expect(cfgFinding!.verdict).toBe('PP_26_4956_EXPOSED');

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain('10.99.88.77');
    expect(serialized).not.toContain('secret-bastion');
    expect(serialized).not.toContain('PRIVATE_MATERIAL');
    expect(serialized).not.toContain('ORPHAN_PRIVATE_MATERIAL');
  });
});

// ---------------------------------------------------------------------------
// 5. GitHub Repo Spec & POSIX/ustar TAR Parser Tests
// ---------------------------------------------------------------------------

describe('github-repo spec validation & TAR extraction', () => {
  it('validates and normalizes owner/repo specs while rejecting traversal', () => {
    expect(parseGithubRepoSpec('cloudflare/circl').normalized).toBe('cloudflare/circl');
    expect(
      parseGithubRepoSpec('https://github.com/harsh-mr/check-vuln-in-keys.git').normalized,
    ).toBe('harsh-mr/check-vuln-in-keys');
    expect(() => parseGithubRepoSpec('not-a-repo')).toThrow();
    expect(() => parseGithubRepoSpec('../etc/passwd')).toThrow();
  });

  it('extracts files from POSIX ustar tar archive and runs shared repo rules', () => {
    const tar = buildUstarTar([
      {
        name: 'demo-repo-abc123/nginx/site.conf',
        content: 'ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\n',
      },
      {
        name: 'demo-repo-abc123/vpn/wg0.conf',
        content: '[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nAllowedIPs = 10.0.0.2/32\n',
      },
      {
        name: 'demo-repo-abc123/node_modules/pkg/nginx.conf',
        content: 'ssl_protocols TLSv1;\n',
      },
    ]);

    const entries = extractTarTextEntries(tar);
    expect(entries.map((e) => e.path)).toEqual(['nginx/site.conf', 'vpn/wg0.conf']);

    const { findings, filesScanned } = scanFileEntries(entries);
    expect(filesScanned).toBe(2);
    expect(findings.some((f) => f.id === 'nginx-legacy-tls')).toBe(true);
    expect(findings.some((f) => f.id === 'wg-missing-preshared-key')).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 6. Local Toolchain Scanner Smoke Test
// ---------------------------------------------------------------------------

describe('scanLocalTools smoke test', () => {
  it('parses semver accurately and inspects installed tools on the current VM', async () => {
    expect(parseSemver('3.5.9')).toEqual({ major: 3, minor: 5, patch: 9 });
    expect(gteSemver('3.5.9', '3.5.0')).toBe(true);
    expect(gteSemver('3.0.13', '3.5.0')).toBe(false);
    expect(gteSemver('10.0p2', '10.0.0')).toBe(true);

    const tools = await scanLocalTools();
    expect(tools.length).toBe(11);

    const byName = new Map(tools.map((t) => [t.tool, t]));
    const nodeTool = byName.get('node');
    expect(nodeTool).toBeDefined();
    expect(nodeTool!.installed).toBe(true);
    expect(nodeTool!.version).toBeTruthy();
    expect(nodeTool!.tlsBackend).toContain('OpenSSL');
    // Current VM runs Node 22 with OpenSSL 3.5+
    expect(['RFC_10024_HYBRID', 'CNSA_1_INTERIM', 'PP_26_4956_EXPOSED']).toContain(
      nodeTool!.verdict,
    );

    const opensslTool = byName.get('openssl');
    expect(opensslTool).toBeDefined();
    expect(opensslTool!.installed).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 7. "Will the fix break something?" — Token Headroom, Hardware & Repo Checks
// ---------------------------------------------------------------------------

describe('Token size headroom, hardware parsers, and non-blocking repo compatibility checks', () => {
  it('computes exact ML-DSA JWT token headroom against 4 KB cookie and 8 KB header limits', () => {
    const token = makeJwt({ alg: 'ES256', typ: 'JWT' }, { sub: 'user-123', roles: ['admin', 'ops'] });
    const inspected = inspectPastedCrypto(token);
    expect(inspected.detectedType).toBe('jwt');
    expect(inspected.tokenHeadroom).toBeDefined();
    expect(inspected.tokenHeadroom!.cookieLimitBytes).toBe(4096);
    expect(inspected.tokenHeadroom!.headerLimitBytes).toBe(8192);
    expect(inspected.remediations.every((r) => Boolean(r.watchOutFor))).toBe(true);

    const mldsa65 = inspected.tokenHeadroom!.projections.find((p) => p.algorithm === 'ML-DSA-65');
    const mldsa87 = inspected.tokenHeadroom!.projections.find((p) => p.algorithm === 'ML-DSA-87');
    expect(mldsa65?.exceedsCookieLimit).toBe(true);
    expect(mldsa87?.exceedsCookieLimit).toBe(true);
    expect(mldsa87?.exceedsHeaderLimit).toBe(false);

    // Large OIDC payload (~2.4 KB claims) pushes ML-DSA-87 past the 8,192 B HTTP header limit too
    const heavyHeadroom = estimateJwtTokenHeadroom(80, 2400, 86, 'ES256');
    const heavy87 = heavyHeadroom.projections.find((p) => p.algorithm === 'ML-DSA-87');
    expect(heavy87?.exceedsHeaderLimit).toBe(true);
  });

  it('parses TPM 2.0, YubiKey/PIV (<5.7 vs >=5.7), and PKCS#11 output while strictly stripping serial numbers', () => {
    const tpm = parseTpm2AlgorithmsOutput(
      'TPM2_ALG_RSA:\n  value: 0x1\nTPM2_ALG_ECC:\n  value: 0x23\nTPM2_ALG_SHA256:\n  value: 0xb\nTPM2_ALG_SHA384:\n  value: 0xc',
      'TPM2_ECC_NIST_P256\nTPM2_ECC_NIST_P384',
    );
    expect(tpm.supportsP384).toBe(true);
    expect(tpm.supportsPqc).toBe(false);
    expect(tpm.algorithms).toEqual(expect.arrayContaining(['RSA', 'ECC', 'NIST P-384']));

    const ykOld = parseYubikeyInfoOutput(
      'Device type: YubiKey 5C NFC\nSerial number: 19876543\nFirmware version: 5.4.3\n',
      'Slot 9a:\n  Algorithm: ECCP256\n',
    );
    expect(ykOld.detected).toBe(true);
    expect(ykOld.status).toBe('limited');
    expect(ykOld.supportsRsa3072).toBe(false);
    expect(ykOld.supportsPqc).toBe(false);
    expect(JSON.stringify(ykOld)).not.toContain('19876543');

    const ykNew = parseYubikeyInfoOutput(
      'Device type: YubiKey 5C NFC\nSerial number: 28765432\nFirmware version: 5.7.1\n',
    );
    expect(ykNew.supportsRsa3072).toBe(true);
    expect(ykNew.supportsPqc).toBe(false);
    expect(JSON.stringify(ykNew)).not.toContain('28765432');

    const p11 = parsePkcs11Output(
      'Slot 0:\n  token label        : CorpHSM\n  token model        : SoftHSM v2\n  serial num         : DEADBEEF9876\n',
      'Supported mechanisms:\n  RSA-PKCS, keySize={1024,4096}, sign\n  ECDSA, keySize={256,384}, sign\n  CKM_ML_DSA, sign\n',
    );
    expect(p11.detected).toBe(true);
    expect(p11.status).toBe('ready');
    expect(p11.supportsPqc).toBe(true);
    expect(p11.supportsRsa3072).toBe(true);
    expect(JSON.stringify(p11)).not.toContain('DEADBEEF9876');
  });

  it('flags embedded TLS buffers, Nginx small headers, DB columns, and 32-bit time_t with zero false positives and non-blocking CI verdict', async () => {
    const { findings } = scanFileEntries([
      {
        path: 'firmware/mbedtls_config.h',
        content: '#define MBEDTLS_SSL_IN_CONTENT_LEN 4096\n#define FP_MAX_BITS 4096\n',
      },
      {
        path: 'firmware/prj.conf',
        content: 'CONFIG_MBEDTLS_SSL_MAX_CONTENT_LEN=4096\n',
      },
      {
        path: 'deploy/nginx/headers.conf',
        content: 'server {\n  large_client_header_buffers 4 4k;\n}\n',
      },
      {
        path: 'db/migrations/001_init.sql',
        content: [
          'CREATE TABLE tokens (',
          '  id_token VARCHAR(1024) NOT NULL,',
          '  signature VARCHAR(255) NOT NULL,',
          '  public_key VARCHAR(1024),',
          '  cert_expires_at INT NOT NULL,',
          '  -- False-positive traps that MUST NOT trigger:',
          '  api_key VARCHAR(64),',
          '  primary_key VARCHAR(36),',
          '  token_hash VARCHAR(64),',
          '  email_signature VARCHAR(255),',
          '  not_after TIMESTAMP NOT NULL',
          ');',
        ].join('\n'),
      },
      {
        path: 'db/mysql_certs.sql',
        content: 'CREATE TABLE certs (not_after TIMESTAMP NOT NULL) ENGINE=InnoDB;\n',
      },
      {
        path: 'src/cert_time.c',
        content: 'int32_t now = (int32_t)time(NULL);\n',
      },
      {
        path: 'Makefile',
        content: 'CFLAGS += -m32 -O2\n',
      },
      {
        path: 'safe/Makefile',
        content: 'CFLAGS += -m32 -D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64\n',
      },
    ]);

    // Positive detections
    expect(findings.some((f) => f.id === 'compat-mbedtls-small-buffer' && f.file === 'firmware/mbedtls_config.h')).toBe(true);
    expect(findings.some((f) => f.id === 'compat-wolfssl-fp-max-bits')).toBe(true);
    expect(findings.some((f) => f.id === 'compat-mbedtls-small-buffer' && f.file === 'firmware/prj.conf')).toBe(true);
    expect(findings.some((f) => f.id === 'compat-nginx-small-header-buffer')).toBe(true);
    expect(findings.some((f) => f.id === 'compat-db-column-size' && f.algorithm.startsWith('id_token'))).toBe(true);
    expect(findings.some((f) => f.id === 'compat-db-column-size' && f.algorithm.startsWith('signature'))).toBe(true);
    expect(findings.some((f) => f.id === 'compat-db-column-size' && f.algorithm.startsWith('public_key'))).toBe(true);
    expect(findings.some((f) => f.id === 'compat-time-t-y2038' && f.file === 'db/migrations/001_init.sql')).toBe(true);
    expect(findings.some((f) => f.id === 'compat-time-t-y2038' && f.file === 'db/mysql_certs.sql')).toBe(true);
    expect(findings.some((f) => f.id === 'compat-time-t-y2038' && f.file === 'src/cert_time.c')).toBe(true);
    expect(findings.some((f) => f.id === 'compat-time-t-y2038' && f.file === 'Makefile')).toBe(true);

    // False-positive guards
    expect(findings.some((f) => f.algorithm.startsWith('api_key'))).toBe(false);
    expect(findings.some((f) => f.algorithm.startsWith('primary_key'))).toBe(false);
    expect(findings.some((f) => f.algorithm.startsWith('token_hash'))).toBe(false);
    expect(findings.some((f) => f.algorithm.startsWith('email_signature'))).toBe(false);
    expect(findings.some((f) => f.file === 'db/migrations/001_init.sql' && f.algorithm.includes('not_after'))).toBe(false);
    expect(findings.some((f) => f.file === 'safe/Makefile')).toBe(false);

    // Every compatibility finding must be category='compatibility', verdict='INCONCLUSIVE', and have watchOutFor
    for (const f of findings) {
      expect(f.category).toBe('compatibility');
      expect(f.verdict).toBe('INCONCLUSIVE');
      expect(f.remediation.watchOutFor, `missing watchOutFor on ${f.id}`).toBeTruthy();
    }

    // CI-Gate Safety: A repo containing ONLY compatibility findings must NOT fail --ci --fail-on exposed
    const compatOnlyDir = await makeTempDir('quantafeed-compat-only-');
    await fs.writeFile(
      path.join(compatOnlyDir, 'mbedtls_config.h'),
      '#define MBEDTLS_SSL_IN_CONTENT_LEN 4096\n',
    );
    await fs.writeFile(
      path.join(compatOnlyDir, 'schema.sql'),
      'CREATE TABLE auth (id_token VARCHAR(512));\n',
    );
    const audit = await scanLocalAndRepo(compatOnlyDir, { skipTools: true, skipSsh: true });
    expect(audit.codeFindings.length).toBe(2);
    expect(audit.verdict).toBe('INCONCLUSIVE');
  });
});

