import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { computeOverallVerdict } from '../orchestrator.js';
import { inspectPastedCrypto } from '../scanners/paste-inspector.js';
import { redactPrivateKeyBlocks, shouldScanPath } from '../scanners/repo-rules.js';
import { scanLocalRepo } from '../scanners/repo-scanner.js';
import { stripControlChars } from '../text-sanitize.js';
import type { PqcVerdict, TlsEndpointResult } from '../types.js';

const tempDirs: string[] = [];
async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(async () => {
  for (const dir of tempDirs.splice(0)) {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

// Deliberately fake key body: a recognisable marker we can search for in outputs.
const FAKE_KEY_BODY = 'QUFBQUZBS0VLRVlCT0RZU0hPVUxETkVWRVJMRUFLX0RPTk9UVVNF';
const FAKE_PEM = [
  '-----BEGIN PRIVATE KEY-----',
  FAKE_KEY_BODY,
  FAKE_KEY_BODY,
  '-----END PRIVATE KEY-----',
].join('\n');

describe('private key material is never retained', () => {
  it('blanks PEM bodies but keeps BEGIN/END lines and line numbers', () => {
    const input = `line1\n${FAKE_PEM}\nline6`;
    const out = redactPrivateKeyBlocks(input);
    expect(out).not.toContain(FAKE_KEY_BODY);
    expect(out.split('\n')).toHaveLength(input.split('\n').length);
    expect(out).toContain('-----BEGIN PRIVATE KEY-----');
    expect(out.split('\n')[5]).toBe('line6');
  });

  it('blanks JSON-escaped keys such as GCP service-account files', () => {
    const json = JSON.stringify({ type: 'service_account', private_key: `${FAKE_PEM}\n` });
    const out = redactPrivateKeyBlocks(json);
    expect(out).not.toContain(FAKE_KEY_BODY);
    expect(out).toContain('"type":"service_account"');
  });

  it('never walks credential stores like .ssh / .aws as repository content', () => {
    expect(shouldScanPath('.ssh/id_ed25519')).toBe(false);
    expect(shouldScanPath('.aws/credentials')).toBe(false);
    expect(shouldScanPath('.gnupg/private-keys-v1.d/x.key')).toBe(false);
    expect(shouldScanPath('deploy/nginx.conf')).toBe(true);
  });

  it('local repo scan: skips ~/.ssh, flags id_* keys by name, and leaks no key bytes', async () => {
    const root = await makeTempDir('quantafeed-hardening-');
    await fs.mkdir(path.join(root, '.ssh'));
    await fs.writeFile(path.join(root, '.ssh', 'id_ed25519'), `${FAKE_PEM}\n`);
    await fs.mkdir(path.join(root, 'deploy'));
    // A committed key that does NOT start with a PEM header: we must not open it.
    await fs.writeFile(path.join(root, 'deploy', 'id_rsa'), `junk ${FAKE_KEY_BODY}\n`);
    // A key embedded after the first 512 bytes of a JSON file.
    await fs.writeFile(
      path.join(root, 'sa.json'),
      JSON.stringify({ padding: 'x'.repeat(700), private_key: `${FAKE_PEM}\n` }),
    );

    const result = await scanLocalRepo(root);
    const serialized = JSON.stringify(result);

    expect(serialized).not.toContain(FAKE_KEY_BODY);
    expect(result.findings.some((f) => f.file.startsWith('.ssh/'))).toBe(false);
    const committed = result.findings.find(
      (f) => f.id === 'repo-private-key-committed' && f.file === 'deploy/id_rsa',
    );
    expect(committed).toBeDefined();
  });
});

describe('overall verdict fails closed', () => {
  const ep = (verdict: PqcVerdict) => ({ verdict }) as TlsEndpointResult;

  it('an unmeasured apex is never upgraded to a pass by a hybrid subdomain', () => {
    expect(computeOverallVerdict(ep('INCONCLUSIVE'), [ep('RFC_10024_HYBRID')])).toBe(
      'INCONCLUSIVE',
    );
  });

  it('still reports exposure found elsewhere when the apex is unmeasured', () => {
    expect(computeOverallVerdict(ep('INCONCLUSIVE'), [ep('PP_26_4956_EXPOSED')])).toBe(
      'PP_26_4956_EXPOSED',
    );
  });

  it('keeps the worst-verdict behaviour when the apex was measured', () => {
    expect(computeOverallVerdict(ep('RFC_10024_HYBRID'), [ep('CNSA_1_INTERIM')])).toBe(
      'CNSA_1_INTERIM',
    );
  });
});

describe('terminal escape sanitising', () => {
  it('strips ANSI/OSC control sequences from untrusted text', () => {
    const hostile = 'SSH-2.0-x\u001b]0;pwned\u0007\u001b[2J\u009b31m';
    const clean = stripControlChars(hostile);
    expect(clean).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/);
    expect(clean.startsWith('SSH-2.0-x')).toBe(true);
  });
});

describe('X.509 EC keys with explicit curve parameters', () => {
  it('grades an explicit-parameter P-256 certificate by key size', async () => {
    const dir = await makeTempDir('quantafeed-ecexplicit-');
    const params = path.join(dir, 'params.pem');
    const cert = path.join(dir, 'cert.pem');
    execFileSync(
      'openssl',
      ['ecparam', '-name', 'prime256v1', '-param_enc', 'explicit', '-out', params],
      { stdio: 'ignore' },
    );
    execFileSync(
      'openssl',
      [
        'req', '-x509', '-newkey', `ec:${params}`, '-keyout', path.join(dir, 'key.pem'),
        '-out', cert, '-days', '1', '-nodes', '-subj', '/CN=explicit.example',
      ],
      { stdio: 'ignore' },
    );
    const res = inspectPastedCrypto(await fs.readFile(cert, 'utf8'));
    expect(res.detectedType).toBe('x509_cert');
    expect(res.verdict).toBe('PP_26_4956_EXPOSED');
    expect(res.details.curve).toContain('P-256');
  });
});

describe('capped repository scans report partial truncation honestly', () => {
  it('marks scanLocalRepo as truncated when extra scannable files exceed maxFiles', async () => {
    const dir = await makeTempDir('quantafeed-cap-');
    await fs.writeFile(path.join(dir, 'a.conf'), 'ssl_protocols TLSv1.3;\n');
    await fs.writeFile(path.join(dir, 'b.conf'), 'ssl_protocols TLSv1.3;\n');
    await fs.writeFile(path.join(dir, 'c.conf'), 'ssl_protocols TLSv1.3;\n');

    const capped = await scanLocalRepo(dir, 2);
    expect(capped.filesScanned).toBe(2);
    expect(capped.truncated).toBe(true);

    const full = await scanLocalRepo(dir, 10);
    expect(full.filesScanned).toBe(3);
    expect(full.truncated).toBe(false);
  });
});

