/**
 * Local Cryptographic Toolchain Version & PQC Capability Scanner.
 *
 * Uses `child_process.execFile` exclusively (never shell interpolation)
 * with strict per-binary 2s timeouts.
 */

import { execFile } from 'node:child_process';
import type { LocalToolFinding, PqcVerdict } from '../types.js';

export interface Semver {
  major: number;
  minor: number;
  patch: number;
}

export function parseSemver(input: string): Semver | null {
  const m = /(\d+)\.(\d+)(?:\.(\d+))?/.exec(input);
  if (!m) return null;
  return {
    major: Number.parseInt(m[1]!, 10),
    minor: Number.parseInt(m[2]!, 10),
    patch: m[3] ? Number.parseInt(m[3], 10) : 0,
  };
}

export function compareSemver(a: Semver, b: Semver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}

export function gteSemver(version: string | undefined, target: string): boolean {
  if (!version) return false;
  const a = parseSemver(version);
  const b = parseSemver(target);
  if (!a || !b) return false;
  return compareSemver(a, b) >= 0;
}

interface ExecResult {
  found: boolean;
  stdout: string;
  stderr: string;
  combined: string;
}

function runBinary(bin: string, args: string[], timeoutMs = 2000): Promise<ExecResult> {
  return new Promise((resolve) => {
    execFile(
      bin,
      args,
      {
        timeout: timeoutMs,
        maxBuffer: 256 * 1024,
        windowsHide: true,
        env: { ...process.env, LC_ALL: 'C' },
      },
      (error, stdout, stderr) => {
        const out = String(stdout ?? '');
        const err = String(stderr ?? '');
        const code = (error as NodeJS.ErrnoException | null)?.code;
        if (code === 'ENOENT') {
          resolve({ found: false, stdout: '', stderr: '', combined: '' });
          return;
        }
        // Some tools (like `ssh -V`, `nginx -V`) exit 0 or non-zero while writing to stderr
        const combined = `${out}\n${err}`.trim();
        resolve({
          found: combined.length > 0 || !error,
          stdout: out,
          stderr: err,
          combined,
        });
      },
    );
  });
}

function upgradeHint(macCmd: string, linuxCmd: string): string {
  return process.platform === 'darwin' ? macCmd : linuxCmd;
}

function parseOpenSslFromText(text: string): { backend: string; version?: string; isPqcCapable: boolean } | null {
  if (/BoringSSL/i.test(text)) {
    return { backend: 'BoringSSL', isPqcCapable: true };
  }
  if (/AWS-LC/i.test(text)) {
    return { backend: 'AWS-LC', isPqcCapable: true };
  }
  const ossl = /OpenSSL[\s/]+(\d+\.\d+\.\d+[a-z0-9.-]*)/i.exec(text);
  if (ossl) {
    const v = ossl[1]!;
    return {
      backend: `OpenSSL ${v}`,
      version: v,
      isPqcCapable: gteSemver(v, '3.5.0'),
    };
  }
  const libre = /LibreSSL[\s/]+(\d+\.\d+(?:\.\d+)?)/i.exec(text);
  if (libre) {
    return { backend: `LibreSSL ${libre[1]!}`, version: libre[1]!, isPqcCapable: false };
  }
  const gnu = /GnuTLS[\s/]+(\d+\.\d+\.\d+)/i.exec(text);
  if (gnu) {
    return {
      backend: `GnuTLS ${gnu[1]!}`,
      version: gnu[1]!,
      isPqcCapable: gteSemver(gnu[1]!, '3.8.9'),
    };
  }
  const wolf = /wolfSSL[\s/]+(\d+\.\d+\.\d+)/i.exec(text);
  if (wolf) {
    return {
      backend: `wolfSSL ${wolf[1]!}`,
      version: wolf[1]!,
      isPqcCapable: gteSemver(wolf[1]!, '5.7.6'),
    };
  }
  return null;
}

async function checkOpenssl(): Promise<LocalToolFinding> {
  const minPqcVersion = '3.5.0';
  const res = await runBinary('openssl', ['version']);
  if (!res.found) {
    return {
      tool: 'openssl',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'Not installed on PATH.',
    };
  }

  const parsed = parseOpenSslFromText(res.combined);
  const version =
    parsed?.version ??
    (parseSemver(res.combined) ? res.combined.split(/\s+/)[1] : undefined);

  if (parsed?.isPqcCapable) {
    return {
      tool: 'openssl',
      installed: true,
      version: parsed.version ?? res.combined.split('\n')[0],
      tlsBackend: parsed.backend,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `${parsed.backend} includes native FIPS 203 ML-KEM (X25519MLKEM768) and FIPS 204 ML-DSA support.`,
    };
  }

  const isCnsa1 = parsed?.backend.startsWith('OpenSSL') && gteSemver(parsed.version, '3.0.0');
  const verdict: PqcVerdict = isCnsa1 ? 'CNSA_1_INTERIM' : 'PP_26_4956_EXPOSED';
  return {
    tool: 'openssl',
    installed: true,
    version: parsed?.version ?? version,
    tlsBackend: parsed?.backend ?? res.combined.split('\n')[0],
    minPqcVersion,
    verdict,
    note: parsed?.backend.startsWith('LibreSSL')
      ? `${parsed.backend} lacks native FIPS 203 ML-KEM / ML-DSA. Install OpenSSL >= 3.5.0.`
      : `${parsed?.backend ?? 'OpenSSL'} predates OpenSSL 3.5.0 native ML-KEM/ML-DSA support (no built-in X25519MLKEM768 without oqsprovider).`,
    upgradeCommand: upgradeHint(
      'brew upgrade openssl@3',
      'sudo apt-get update && sudo apt-get install -y openssl # requires OpenSSL >= 3.5.0',
    ),
  };
}

async function checkSsh(): Promise<LocalToolFinding> {
  const minPqcVersion = '10.0 (KEX) / 10.6 (ML-DSA keys)';
  const res = await runBinary('ssh', ['-V']);
  if (!res.found) {
    return {
      tool: 'ssh',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'OpenSSH client not installed on PATH.',
    };
  }

  const m = /OpenSSH_(\d+\.\d+(?:p\d+)?)/i.exec(res.combined);
  const version = m?.[1];
  const backendInfo = parseOpenSslFromText(res.combined);

  // Inspect actual supported KEX and key algorithms if supported
  const [kexRes, keyRes] = await Promise.all([
    runBinary('ssh', ['-Q', 'kex']),
    runBinary('ssh', ['-Q', 'key']),
  ]);

  const kexList = kexRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const keyList = keyRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

  const hasMlkemKex = kexList.some((k) => k.includes('mlkem768x25519-sha256'));
  const hasSntrupKex = kexList.some((k) => k.includes('sntrup761x25519'));
  const hasMldsaKey = keyList.some((k) => k.includes('mldsa'));

  if (hasMldsaKey || gteSemver(version, '10.6.0')) {
    return {
      tool: 'ssh',
      installed: true,
      version,
      tlsBackend: backendInfo?.backend,
      minPqcVersion,
      verdict: 'CNSA_2_READY',
      note: `OpenSSH ${version ?? ''} supports both mlkem768x25519-sha256 hybrid KEX and ML-DSA post-quantum host/user keys.`,
    };
  }

  if (hasMlkemKex || gteSemver(version, '10.0.0')) {
    return {
      tool: 'ssh',
      installed: true,
      version,
      tlsBackend: backendInfo?.backend,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `OpenSSH ${version ?? ''} enables FIPS 203 mlkem768x25519-sha256 hybrid KEX by default (protects against HNDL). Upgrade to OpenSSH 10.6+ for ssh-mldsa44-ed25519 keys.`,
      upgradeCommand: upgradeHint(
        'brew upgrade openssh',
        'sudo apt-get update && sudo apt-get install -y openssh-client',
      ),
    };
  }

  if (hasSntrupKex || gteSemver(version, '9.0.0')) {
    return {
      tool: 'ssh',
      installed: true,
      version,
      tlsBackend: backendInfo?.backend,
      minPqcVersion,
      verdict: 'CNSA_1_INTERIM',
      note: `OpenSSH ${version ?? ''} has legacy sntrup761x25519 KEX but lacks NIST FIPS 203 mlkem768x25519-sha256 (added in OpenSSH 9.9 / default in 10.0).`,
      upgradeCommand: upgradeHint(
        'brew upgrade openssh',
        'sudo apt-get update && sudo apt-get install -y openssh-client # target OpenSSH >= 10.0',
      ),
    };
  }

  return {
    tool: 'ssh',
    installed: true,
    version,
    tlsBackend: backendInfo?.backend,
    minPqcVersion,
    verdict: 'PP_26_4956_EXPOSED',
    note: `OpenSSH ${version ?? 'legacy'} has no post-quantum key exchange (vulnerable to HNDL session recording). Upgrade to OpenSSH >= 10.0 immediately.`,
    upgradeCommand: upgradeHint(
      'brew upgrade openssh',
      'sudo apt-get update && sudo apt-get install -y openssh-client',
    ),
  };
}

async function checkCurl(): Promise<LocalToolFinding> {
  const minPqcVersion = '8.13.0 + OpenSSL 3.5.0';
  const res = await runBinary('curl', ['-V']);
  if (!res.found) {
    return {
      tool: 'curl',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'Not installed on PATH.',
    };
  }

  const firstLine = res.combined.split(/\r?\n/)[0] ?? '';
  const m = /curl\s+(\d+\.\d+\.\d+)/i.exec(firstLine);
  const version = m?.[1];
  const backend = parseOpenSslFromText(firstLine);
  const curlOk = gteSemver(version, '8.13.0');
  const backendOk = Boolean(backend?.isPqcCapable);

  if (curlOk && backendOk) {
    return {
      tool: 'curl',
      installed: true,
      version,
      tlsBackend: backend?.backend,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `curl ${version} linked with ${backend?.backend} supports RFC 10024 X25519MLKEM768 hybrid TLS 1.3.`,
    };
  }

  if (backendOk) {
    return {
      tool: 'curl',
      installed: true,
      version,
      tlsBackend: backend?.backend,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `curl ${version ?? ''} is linked against PQC-capable ${backend?.backend} (upgrade curl to >= 8.13.0 for full --curves ML-KEM CLI ergonomics).`,
      upgradeCommand: upgradeHint('brew upgrade curl', 'sudo apt-get install -y curl'),
    };
  }

  const isInterim = gteSemver(version, '8.0.0') && backend?.backend.startsWith('OpenSSL 3.');
  return {
    tool: 'curl',
    installed: true,
    version,
    tlsBackend: backend?.backend ?? 'unknown',
    minPqcVersion,
    verdict: isInterim ? 'CNSA_1_INTERIM' : 'PP_26_4956_EXPOSED',
    note: `curl ${version ?? ''} uses ${backend?.backend ?? 'an older TLS backend'} without native OpenSSL 3.5 / BoringSSL ML-KEM hybrid KEX.`,
    upgradeCommand: upgradeHint(
      'brew upgrade curl openssl@3',
      'sudo apt-get update && sudo apt-get install -y curl # requires OpenSSL >= 3.5 backend',
    ),
  };
}

async function checkNode(): Promise<LocalToolFinding> {
  const minPqcVersion = 'OpenSSL >= 3.5.0 (Node 22.15+ / 24+)';
  const res = await runBinary('node', [
    '-p',
    'JSON.stringify({node:process.versions.node,openssl:process.versions.openssl})',
  ]);

  let nodeVersion: string | undefined;
  let opensslVersion: string | undefined;

  if (res.found) {
    try {
      const parsed = JSON.parse(res.stdout.trim()) as { node?: string; openssl?: string };
      nodeVersion = parsed.node;
      opensslVersion = parsed.openssl;
    } catch {
      // Fallback to current runtime process
    }
  }

  if (!nodeVersion && typeof process !== 'undefined' && process.versions?.node) {
    nodeVersion = process.versions.node;
    opensslVersion = process.versions.openssl;
  }

  if (!nodeVersion) {
    return {
      tool: 'node',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'Node.js not installed on PATH.',
    };
  }

  const osslClean = opensslVersion?.split('+')[0];
  const hasPqc = gteSemver(osslClean, '3.5.0');

  if (hasPqc) {
    return {
      tool: 'node',
      installed: true,
      version: nodeVersion,
      tlsBackend: `OpenSSL ${opensslVersion}`,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `Node.js ${nodeVersion} bundles OpenSSL ${opensslVersion} with native ML-KEM (X25519MLKEM768) and ML-DSA support.`,
    };
  }

  const isInterim = gteSemver(osslClean, '3.0.0');
  return {
    tool: 'node',
    installed: true,
    version: nodeVersion,
    tlsBackend: opensslVersion ? `OpenSSL ${opensslVersion}` : undefined,
    minPqcVersion,
    verdict: isInterim ? 'CNSA_1_INTERIM' : 'PP_26_4956_EXPOSED',
    note: `Node.js ${nodeVersion} bundles OpenSSL ${opensslVersion ?? 'unknown'} (< 3.5.0), lacking built-in ML-KEM TLS 1.3 hybrid KEX.`,
    upgradeCommand: upgradeHint(
      'brew upgrade node # or nvm install 22',
      'nvm install 22 # target OpenSSL >= 3.5.0',
    ),
  };
}

async function checkGo(): Promise<LocalToolFinding> {
  const minPqcVersion = '1.24.0';
  const res = await runBinary('go', ['version']);
  if (!res.found) {
    return {
      tool: 'go',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'Go toolchain not installed on PATH.',
    };
  }

  const m = /go(\d+\.\d+(?:\.\d+)?)/.exec(res.combined);
  const version = m?.[1];

  if (gteSemver(version, '1.24.0')) {
    return {
      tool: 'go',
      installed: true,
      version,
      tlsBackend: `Go crypto/tls ${version}`,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `Go ${version} enables RFC 10024 X25519MLKEM768 hybrid key exchange by default in crypto/tls.`,
    };
  }

  return {
    tool: 'go',
    installed: true,
    version,
    tlsBackend: version ? `Go crypto/tls ${version}` : undefined,
    minPqcVersion,
    verdict: gteSemver(version, '1.22.0') ? 'CNSA_1_INTERIM' : 'PP_26_4956_EXPOSED',
    note: `Go ${version ?? ''} predates Go 1.24 native X25519MLKEM768 in crypto/tls. Upgrade to Go >= 1.24.0 and rebuild binaries.`,
    upgradeCommand: upgradeHint(
      'brew upgrade go',
      'curl -LO https://go.dev/dl/go1.24.0.linux-amd64.tar.gz # or distro Go >= 1.24',
    ),
  };
}

async function checkPython(): Promise<LocalToolFinding> {
  const minPqcVersion = 'ssl OpenSSL >= 3.5.0';
  const res = await runBinary('python3', [
    '-c',
    "import sys, ssl; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}|{ssl.OPENSSL_VERSION}')",
  ]);
  if (!res.found) {
    return {
      tool: 'python3',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'python3 not installed on PATH.',
    };
  }

  const [pyVer, sslStr] = res.stdout.trim().split('|');
  const backend = parseOpenSslFromText(sslStr ?? res.combined);

  if (backend?.isPqcCapable) {
    return {
      tool: 'python3',
      installed: true,
      version: pyVer,
      tlsBackend: backend.backend,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `Python ${pyVer} ssl module links against ${backend.backend} with native ML-KEM TLS 1.3 support.`,
    };
  }

  const isInterim = backend?.backend.startsWith('OpenSSL 3.');
  return {
    tool: 'python3',
    installed: true,
    version: pyVer,
    tlsBackend: backend?.backend ?? sslStr,
    minPqcVersion,
    verdict: isInterim ? 'CNSA_1_INTERIM' : 'PP_26_4956_EXPOSED',
    note: `Python ${pyVer ?? ''} ssl module links against ${backend?.backend ?? sslStr ?? 'older TLS library'} (< OpenSSL 3.5.0); outbound TLS lacks ML-KEM hybrid KEX.`,
    upgradeCommand: upgradeHint(
      'brew upgrade python@3.13 openssl@3',
      'sudo apt-get update && sudo apt-get install -y python3 openssl # rebuild/upgrade with OpenSSL >= 3.5',
    ),
  };
}

async function checkNginx(): Promise<LocalToolFinding> {
  const minPqcVersion = '1.27.3 + OpenSSL 3.5.0';
  const res = await runBinary('nginx', ['-V']);
  if (!res.found) {
    return {
      tool: 'nginx',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'Not installed on PATH.',
    };
  }

  const verMatch = /nginx\/(\d+\.\d+\.\d+)/i.exec(res.combined);
  const version = verMatch?.[1];
  const backend = parseOpenSslFromText(res.combined);

  if (gteSemver(version, '1.27.3') && backend?.isPqcCapable) {
    return {
      tool: 'nginx',
      installed: true,
      version,
      tlsBackend: backend.backend,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `nginx ${version} with ${backend.backend} supports ssl_ecdh_curve X25519MLKEM768.`,
    };
  }

  return {
    tool: 'nginx',
    installed: true,
    version,
    tlsBackend: backend?.backend,
    minPqcVersion,
    verdict: 'PP_26_4956_EXPOSED',
    note: `nginx ${version ?? ''} (${backend?.backend ?? 'OpenSSL < 3.5'}) cannot negotiate X25519MLKEM768 without nginx >= 1.27.3 linked to OpenSSL >= 3.5.0 or BoringSSL.`,
    upgradeCommand: upgradeHint(
      'brew upgrade nginx openssl@3',
      'Upgrade to nginx >= 1.27.3 built against OpenSSL >= 3.5.0',
    ),
  };
}

async function checkCaddy(): Promise<LocalToolFinding> {
  const minPqcVersion = '2.10.0';
  const res = await runBinary('caddy', ['version']);
  if (!res.found) {
    return {
      tool: 'caddy',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'Not installed on PATH.',
    };
  }

  const m = /v?(\d+\.\d+\.\d+)/.exec(res.combined);
  const version = m?.[1];

  if (gteSemver(version, '2.10.0')) {
    return {
      tool: 'caddy',
      installed: true,
      version,
      tlsBackend: 'Go crypto/tls (ML-KEM)',
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `Caddy ${version} enables X25519MLKEM768 hybrid TLS 1.3 by default.`,
    };
  }

  return {
    tool: 'caddy',
    installed: true,
    version,
    minPqcVersion,
    verdict: 'PP_26_4956_EXPOSED',
    note: `Caddy ${version ?? ''} predates 2.10.0 (Go 1.24+ X25519MLKEM768 default). Upgrade to Caddy >= 2.10.0.`,
    upgradeCommand: upgradeHint('brew upgrade caddy', 'sudo apt-get update && sudo apt-get install -y caddy'),
  };
}

async function checkEnvoy(): Promise<LocalToolFinding> {
  const minPqcVersion = '1.33.0';
  const res = await runBinary('envoy', ['--version']);
  if (!res.found) {
    return {
      tool: 'envoy',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'Not installed on PATH.',
    };
  }

  const m = /(\d+\.\d+\.\d+)/.exec(res.combined);
  const version = m?.[1];

  if (gteSemver(version, '1.33.0')) {
    return {
      tool: 'envoy',
      installed: true,
      version,
      tlsBackend: 'BoringSSL (ML-KEM)',
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `Envoy ${version} ships BoringSSL with X25519MLKEM768 hybrid TLS 1.3 support.`,
    };
  }

  return {
    tool: 'envoy',
    installed: true,
    version,
    minPqcVersion,
    verdict: 'PP_26_4956_EXPOSED',
    note: `Envoy ${version ?? ''} predates 1.33.0 RFC 10024 X25519MLKEM768 support. Upgrade to Envoy >= 1.33.0.`,
    upgradeCommand: 'Upgrade Envoy container/package to envoyproxy/envoy:v1.33-latest or newer',
  };
}

async function checkHaproxy(): Promise<LocalToolFinding> {
  const minPqcVersion = '3.2.0';
  const res = await runBinary('haproxy', ['-v']);
  if (!res.found) {
    return {
      tool: 'haproxy',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'Not installed on PATH.',
    };
  }

  const m = /version\s+(\d+\.\d+\.\d+)/i.exec(res.combined);
  const version = m?.[1];
  const backend = parseOpenSslFromText(res.combined);

  if (gteSemver(version, '3.2.0') && (!backend || backend.isPqcCapable)) {
    return {
      tool: 'haproxy',
      installed: true,
      version,
      tlsBackend: backend?.backend,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `HAProxy ${version} supports ML-KEM hybrid groups when linked with OpenSSL >= 3.5.0.`,
    };
  }

  return {
    tool: 'haproxy',
    installed: true,
    version,
    tlsBackend: backend?.backend,
    minPqcVersion,
    verdict: 'PP_26_4956_EXPOSED',
    note: `HAProxy ${version ?? ''} (${backend?.backend ?? 'older TLS backend'}) predates 3.2.0 + OpenSSL 3.5 ML-KEM support.`,
    upgradeCommand: upgradeHint(
      'brew upgrade haproxy openssl@3',
      'Upgrade to HAProxy >= 3.2.0 linked against OpenSSL >= 3.5.0',
    ),
  };
}

async function checkGpg(): Promise<LocalToolFinding> {
  const minPqcVersion = '2.5.1';
  const res = await runBinary('gpg', ['--version']);
  if (!res.found) {
    return {
      tool: 'gpg',
      installed: false,
      minPqcVersion,
      verdict: 'INCONCLUSIVE',
      note: 'GnuPG not installed on PATH.',
    };
  }

  const m = /gpg\s+\(GnuPG\)\s+(\d+\.\d+\.\d+)/i.exec(res.combined);
  const version = m?.[1];

  if (gteSemver(version, '2.5.1')) {
    return {
      tool: 'gpg',
      installed: true,
      version,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `GnuPG ${version} supports post-quantum Kyber/ML-KEM hybrid encryption keys (draft-ietf-openpgp-pqc).`,
    };
  }

  return {
    tool: 'gpg',
    installed: true,
    version,
    minPqcVersion,
    verdict: gteSemver(version, '2.4.0') ? 'CNSA_1_INTERIM' : 'PP_26_4956_EXPOSED',
    note: `GnuPG ${version ?? ''} predates 2.5.1 post-quantum hybrid OpenPGP support.`,
    upgradeCommand: upgradeHint(
      'brew upgrade gnupg',
      'Upgrade GnuPG to >= 2.5.1 for PQC hybrid encryption support',
    ),
  };
}

export async function scanLocalTools(): Promise<LocalToolFinding[]> {
  return Promise.all([
    checkOpenssl(),
    checkSsh(),
    checkCurl(),
    checkNode(),
    checkGo(),
    checkPython(),
    checkNginx(),
    checkCaddy(),
    checkEnvoy(),
    checkHaproxy(),
    checkGpg(),
  ]);
}
