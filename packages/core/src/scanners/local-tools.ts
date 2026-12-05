/**
 * Local Cryptographic Toolchain Version & PQC Capability Scanner.
 *
 * Uses `child_process.execFile` exclusively (never shell interpolation)
 * with strict per-binary 2s timeouts.
 */

import { execFile } from 'node:child_process';
import * as fs from 'node:fs/promises';
import type { HardwareCapabilityFinding, LocalToolFinding, PqcVerdict } from '../types.js';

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
    const [sigList, kemList] = await Promise.all([
      runBinary('openssl', ['list', '-signature-algorithms'], 1500),
      runBinary('openssl', ['list', '-kem-algorithms'], 1500),
    ]);
    const hasMlDsa = /ML-DSA/i.test(sigList.combined);
    const hasMlKem = /ML-KEM/i.test(kemList.combined);
    const capsNote =
      sigList.found && kemList.found
        ? hasMlDsa && hasMlKem
          ? 'Verified active ML-DSA (FIPS 204) and ML-KEM (FIPS 203) providers.'
          : hasMlKem
            ? 'ML-KEM is active, but ML-DSA did not appear in `openssl list -signature-algorithms` (check FIPS/provider config).'
            : 'OpenSSL 3.5+ detected, but ML-KEM/ML-DSA did not appear in active providers.'
        : 'Includes native FIPS 203 ML-KEM (X25519MLKEM768) and FIPS 204 ML-DSA support.';

    return {
      tool: 'openssl',
      installed: true,
      version: parsed.version ?? res.combined.split('\n')[0],
      tlsBackend: parsed.backend,
      minPqcVersion,
      verdict: 'RFC_10024_HYBRID',
      note: `${parsed.backend}: ${capsNote}`,
    };
  }

  const isCnsa1 = parsed?.backend.startsWith('OpenSSL') && gteSemver(parsed.version, '3.0.0');
  let hasOqsProvider = false;
  if (isCnsa1) {
    const prov = await runBinary('openssl', ['list', '-providers'], 1500);
    hasOqsProvider = /oqsprovider/i.test(prov.combined);
  }
  const verdict: PqcVerdict = hasOqsProvider
    ? 'RFC_10024_HYBRID'
    : isCnsa1
      ? 'CNSA_1_INTERIM'
      : 'PP_26_4956_EXPOSED';
  return {
    tool: 'openssl',
    installed: true,
    version: parsed?.version ?? version,
    tlsBackend: parsed?.backend ?? res.combined.split('\n')[0],
    minPqcVersion,
    verdict,
    note: hasOqsProvider
      ? `${parsed?.backend} has oqsprovider loaded for experimental PQC; upgrade to OpenSSL >= 3.5.0 for native ML-DSA and ML-KEM.`
      : parsed?.backend.startsWith('LibreSSL')
        ? `${parsed.backend} lacks native FIPS 203 ML-KEM / FIPS 204 ML-DSA. OpenSSL >= 3.5.0 is needed for ML-DSA.`
        : `${parsed?.backend ?? 'OpenSSL'} predates OpenSSL 3.5.0 (needed for native ML-DSA and ML-KEM without oqsprovider).`,
    upgradeCommand: upgradeHint(
      'brew upgrade openssl@3',
      'sudo apt-get update && sudo apt-get install -y openssl # requires OpenSSL >= 3.5.0 for ML-DSA/ML-KEM',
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

// ---------------------------------------------------------------------------
// Non-Blocking Hardware & Platform Capability Probes (TPM, YubiKey/PIV, PKCS#11, time_t)
// ---------------------------------------------------------------------------

/**
 * Pure parser for `tpm2_getcap algorithms` (and optional `tpm2_getcap ecc-curves`) output.
 */
export function parseTpm2AlgorithmsOutput(
  algOutput: string,
  eccOutput = '',
): {
  algorithms: string[];
  supportsP384: boolean;
  supportsRsa3072: boolean;
  supportsPqc: boolean;
} {
  const algs = new Set<string>();
  const combined = `${algOutput}\n${eccOutput}`;

  if (/(?:\b|_)rsa\b/i.test(algOutput)) algs.add('RSA');
  if (/(?:\b|_)(?:ecc|ecdsa|ecdh)\b/i.test(algOutput)) algs.add('ECC');
  if (/(?:\b|_)sha256\b/i.test(algOutput)) algs.add('SHA-256');
  if (/(?:\b|_)sha384\b/i.test(algOutput)) algs.add('SHA-384');
  if (/(?:\b|_)sha512\b/i.test(algOutput)) algs.add('SHA-512');
  if (/(?:\b|_)aes\b/i.test(algOutput)) algs.add('AES');
  if (/(?:\b|_)(?:ml[_-]?dsa|dilithium)\b/i.test(combined)) algs.add('ML-DSA');
  if (/(?:\b|_)(?:ml[_-]?kem|kyber)\b/i.test(combined)) algs.add('ML-KEM');

  const supportsP384 = /NIST_P384|TPM2_ECC_NIST_P384|\bP-?384\b|secp384r1/i.test(combined);
  if (supportsP384) algs.add('NIST P-384');
  if (/NIST_P256|TPM2_ECC_NIST_P256|\bP-?256\b/i.test(combined)) algs.add('NIST P-256');

  const supportsRsa3072 = /\b(?:3072|4096)\b/.test(combined);
  const supportsPqc = algs.has('ML-DSA') || algs.has('ML-KEM');

  return {
    algorithms: [...algs],
    supportsP384,
    supportsRsa3072,
    supportsPqc,
  };
}

/**
 * Pure parser for `ykman info` and optional `ykman piv info` output.
 * Intentionally strips and NEVER returns device serial numbers.
 */
export function parseYubikeyInfoOutput(
  infoOutput: string,
  pivOutput = '',
): HardwareCapabilityFinding {
  const modelMatch = /Device type:\s*([^\r\n]+)/i.exec(infoOutput);
  const fwMatch = /Firmware version:\s*(\d+\.\d+(?:\.\d+)?)/i.exec(infoOutput);
  const model = modelMatch?.[1]?.trim();
  const firmware = fwMatch?.[1]?.trim();

  if (!model && !firmware) {
    return {
      component: 'yubikey_piv',
      label: 'YubiKey / PIV',
      detected: false,
      status: 'unavailable',
      supportedAlgorithms: [],
      supportsPqc: false,
      summary: 'No YubiKey connected (or `ykman` detected no active USB/NFC token).',
    };
  }

  // YubiKey firmware >= 5.7.0 added RSA-3072, RSA-4096, Ed25519, and X25519 in PIV.
  // Firmware < 5.7 caps PIV hardware keys at RSA-2048 and ECC P-256/P-384.
  const hasFw57 = gteSemver(firmware, '5.7.0');
  const pivAlgorithms = hasFw57
    ? ['RSA-2048', 'RSA-3072', 'RSA-4096', 'ECC P-256', 'ECC P-384', 'Ed25519', 'X25519']
    : ['RSA-2048', 'ECC P-256', 'ECC P-384'];

  const activeSlots = [...pivOutput.matchAll(/Slot\s+([0-9a-f]{2})\b[^\n]*\n[\s\S]{0,240}?Algorithm:\s*([^\r\n]+)/gi)].map(
    (m) => `slot ${m[1]}: ${m[2]!.trim()}`,
  );
  const slotSuffix = activeSlots.length > 0 ? ` Active PIV slots: ${activeSlots.slice(0, 4).join(', ')}.` : '';

  return {
    component: 'yubikey_piv',
    label: 'YubiKey / PIV',
    detected: true,
    status: 'limited',
    model: model ?? 'YubiKey',
    firmware,
    supportedAlgorithms: pivAlgorithms,
    supportsP384: true,
    supportsRsa3072: hasFw57,
    supportsPqc: false,
    summary: hasFw57
      ? `${model ?? 'YubiKey'} (fw ${firmware}) supports PIV RSA-3072/4096 and ECC P-384, but lacks hardware ML-DSA/ML-KEM.${slotSuffix}`
      : `${model ?? 'YubiKey'} (fw ${firmware ?? 'unknown'}) caps PIV RSA keys at 2048-bit (no RSA-3072/4096, no ML-DSA); ECC P-384 is available as CNSA 1.0 interim.${slotSuffix}`,
    watchOutFor: hasFw57
      ? 'YubiKey PIV does not support ML-DSA in silicon yet (and FIDO2 sk-ssh keys remain P-256/Ed25519). Do not mandate ML-DSA hardware keys before PQ security-key hardware is deployed.'
      : 'Firmware < 5.7 rejects RSA-3072 and RSA-4096 PIV imports—use ECC P-384 for CNSA 1.0 interim or upgrade to YubiKey 5.7+ hardware.',
  };
}

/**
 * Pure parser for `pkcs11-tool --list-slots` and `--list-mechanisms` output.
 * Intentionally omits serial numbers to preserve hardware privacy.
 */
export function parsePkcs11Output(
  slotsOutput: string,
  mechOutput = '',
): HardwareCapabilityFinding {
  const tokenLabelMatch = /token label\s*:\s*([^\r\n]+)/i.exec(slotsOutput);
  const tokenModelMatch = /token model\s*:\s*([^\r\n]+)/i.exec(slotsOutput);
  const hasToken = Boolean(tokenLabelMatch || /token flags\s*:/i.test(slotsOutput));

  if (!hasToken) {
    return {
      component: 'pkcs11',
      label: 'PKCS#11 / HSM',
      detected: false,
      status: 'unavailable',
      supportedAlgorithms: [],
      supportsPqc: false,
      summary: 'No active PKCS#11 token or HSM slot detected.',
    };
  }

  const algorithms = new Set<string>();
  let maxRsaBits = 0;

  const rsaMatches = mechOutput.matchAll(/RSA[^\n]*keySize=\{(\d+),(\d+)\}/gi);
  for (const m of rsaMatches) {
    const hi = Number.parseInt(m[2]!, 10);
    if (Number.isFinite(hi) && hi > maxRsaBits) maxRsaBits = hi;
  }
  if (maxRsaBits > 0) {
    algorithms.add(`RSA (up to ${maxRsaBits}-bit)`);
  } else if (/\bRSA[-_]/i.test(mechOutput)) {
    algorithms.add('RSA');
  }

  let maxEcBits = 0;
  const ecMatches = mechOutput.matchAll(/EC(?:DSA|DH)[^\n]*keySize=\{(\d+),(\d+)\}/gi);
  for (const m of ecMatches) {
    const hi = Number.parseInt(m[2]!, 10);
    if (Number.isFinite(hi) && hi > maxEcBits) maxEcBits = hi;
  }
  if (maxEcBits > 0) {
    algorithms.add(`EC (up to ${maxEcBits}-bit)`);
  } else if (/\bECDSA\b|\bECDH\b/i.test(mechOutput)) {
    algorithms.add('ECDSA');
  }

  const hasMlDsa = /ML[_-]?DSA|CKM_ML_DSA/i.test(mechOutput);
  const hasMlKem = /ML[_-]?KEM|CKM_ML_KEM/i.test(mechOutput);
  if (hasMlDsa) algorithms.add('ML-DSA');
  if (hasMlKem) algorithms.add('ML-KEM');

  const supportsPqc = hasMlDsa || hasMlKem;
  const supportsRsa3072 = maxRsaBits >= 3072;
  const supportsP384 = maxEcBits >= 384;
  const model = tokenModelMatch?.[1]?.trim() || tokenLabelMatch?.[1]?.trim() || 'PKCS#11 Token';

  return {
    component: 'pkcs11',
    label: 'PKCS#11 / HSM',
    detected: true,
    status: supportsPqc ? 'ready' : 'limited',
    model,
    supportedAlgorithms: [...algorithms],
    supportsP384,
    supportsRsa3072,
    supportsPqc,
    summary: supportsPqc
      ? `${model} advertises PKCS#11 v3.2 post-quantum mechanisms (${[hasMlDsa ? 'ML-DSA' : '', hasMlKem ? 'ML-KEM' : ''].filter(Boolean).join(', ')}).`
      : `${model} advertises classical mechanisms only (${[...algorithms].join(', ') || 'none parsed'}) — no PKCS#11 v3.2 ML-DSA/ML-KEM support.`,
    watchOutFor: supportsPqc
      ? undefined
      : maxRsaBits > 0 && maxRsaBits < 3072
        ? `Token caps RSA at ${maxRsaBits}-bit and has no ML-DSA mechanisms—plan an HSM firmware/hardware upgrade before enforcing RSA-3072+ or ML-DSA.`
        : 'Token lacks PKCS#11 v3.2 ML-DSA/ML-KEM mechanisms—verify vendor firmware roadmap before migrating HSM-backed CA/signing keys to PQC.',
  };
}

async function pathExists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function checkTpm(): Promise<HardwareCapabilityFinding> {
  if (process.platform === 'darwin') {
    return {
      component: 'tpm',
      label: 'TPM / Secure Enclave',
      detected: true,
      status: 'limited',
      model: 'Apple Secure Enclave (macOS)',
      supportedAlgorithms: ['ECC P-256 (Secure Enclave)'],
      supportsP384: false,
      supportsRsa3072: false,
      supportsPqc: false,
      summary:
        'No discrete TPM on macOS; Apple Secure Enclave hardware keys are restricted to NIST P-256 (no P-384, RSA, or ML-DSA in Secure Enclave silicon).',
      watchOutFor:
        'Keys pinned to macOS Secure Enclave cannot be upgraded to P-384 or ML-DSA in hardware—keep software/HSM keys for CNSA 1.0/2.0 or track Apple PQC enclave support.',
    };
  }

  let tpmVersion: string | undefined;
  let hasTpmDevice = false;
  if (process.platform === 'linux') {
    hasTpmDevice =
      (await pathExists('/dev/tpmrm0')) ||
      (await pathExists('/dev/tpm0')) ||
      (await pathExists('/sys/class/tpm/tpm0'));
    try {
      tpmVersion = (await fs.readFile('/sys/class/tpm/tpm0/tpm_version_major', 'utf8')).trim();
    } catch {
      // sysfs version unreadable
    }
  }

  const algRes = await runBinary('tpm2_getcap', ['algorithms'], 2000);
  if (algRes.found && /permission denied|failed to open|tcti|eacces/i.test(algRes.combined)) {
    return {
      component: 'tpm',
      label: 'TPM 2.0',
      detected: true,
      status: 'permission_denied',
      model: tpmVersion ? `TPM ${tpmVersion}.0` : 'TPM 2.0',
      supportedAlgorithms: [],
      supportsPqc: false,
      summary:
        'TPM device detected, but non-root access to /dev/tpmrm0 was denied. Run in the `tss` group or with `sudo tpm2_getcap algorithms` to list supported algorithms.',
      watchOutFor:
        'Most deployed TPM 2.0 chips max out at RSA-2048 and ECC P-256/P-384 and do not support ML-DSA/ML-KEM in silicon.',
    };
  }

  if (algRes.found && /(?:\b|_)(?:rsa|ecc|sha256)\b/i.test(algRes.combined)) {
    const eccRes = await runBinary('tpm2_getcap', ['ecc-curves'], 1500);
    const parsed = parseTpm2AlgorithmsOutput(algRes.combined, eccRes.combined);
    return {
      component: 'tpm',
      label: 'TPM 2.0',
      detected: true,
      status: parsed.supportsPqc ? 'ready' : 'limited',
      model: tpmVersion ? `TPM ${tpmVersion}.0` : 'TPM 2.0',
      supportedAlgorithms: parsed.algorithms,
      supportsP384: parsed.supportsP384,
      supportsRsa3072: parsed.supportsRsa3072,
      supportsPqc: parsed.supportsPqc,
      summary: parsed.supportsPqc
        ? `TPM supports post-quantum algorithms (${parsed.algorithms.join(', ')}).`
        : `TPM supports ${parsed.algorithms.join(', ') || 'classical algorithms'} — no hardware ML-DSA/ML-KEM${parsed.supportsP384 ? ' (NIST P-384 available for interim)' : ' (check P-384/RSA-3072 limits before upgrading)'}.`,
      watchOutFor: parsed.supportsPqc
        ? undefined
        : 'Hardware-bound TPM keys cannot upgrade to ML-DSA/ML-KEM on classical TPM 2.0 silicon—and many TPMs reject RSA-3072/4096 keys.',
    };
  }

  if (hasTpmDevice) {
    const isTpm1 = tpmVersion === '1';
    return {
      component: 'tpm',
      label: isTpm1 ? 'TPM 1.2' : 'TPM 2.0',
      detected: true,
      status: 'limited',
      model: tpmVersion ? `TPM ${tpmVersion}.${isTpm1 ? '2' : '0'}` : 'TPM device',
      supportedAlgorithms: isTpm1 ? ['RSA-2048', 'SHA-1'] : [],
      supportsP384: false,
      supportsRsa3072: false,
      supportsPqc: false,
      summary: isTpm1
        ? 'Legacy TPM 1.2 detected (RSA-2048 / SHA-1 only — no ECC, no SHA-256/384, no PQC).'
        : 'TPM 2.0 device present (/dev/tpmrm0), but `tpm2_getcap` (tpm2-tools) is not installed to enumerate algorithms.',
      watchOutFor: isTpm1
        ? 'TPM 1.2 cannot store ECC P-384, RSA-3072+, or ML-DSA keys—hardware replacement is required.'
        : 'Install `tpm2-tools` (`tpm2_getcap algorithms && tpm2_getcap ecc-curves`) to confirm whether this TPM supports P-384 or RSA-3072+ before migrating TPM-backed keys.',
    };
  }

  return {
    component: 'tpm',
    label: 'TPM',
    detected: false,
    status: 'unavailable',
    supportedAlgorithms: [],
    supportsPqc: false,
    summary: 'No local TPM device detected (common in containers and cloud VMs without vTPM).',
  };
}

async function checkYubikeyPiv(): Promise<HardwareCapabilityFinding> {
  const infoRes = await runBinary('ykman', ['info'], 2000);
  if (!infoRes.found || /no yubikey|failed to connect|not found/i.test(infoRes.combined)) {
    return {
      component: 'yubikey_piv',
      label: 'YubiKey / PIV',
      detected: false,
      status: 'unavailable',
      supportedAlgorithms: [],
      supportsPqc: false,
      summary: infoRes.found
        ? 'ykman installed, but no YubiKey is currently connected.'
        : 'ykman not installed (or no YubiKey detected).',
    };
  }

  const pivRes = await runBinary('ykman', ['piv', 'info'], 2000);
  return parseYubikeyInfoOutput(infoRes.combined, pivRes.found ? pivRes.combined : '');
}

async function checkPkcs11(): Promise<HardwareCapabilityFinding> {
  const moduleArgs: string[] = [];
  const envModule = process.env.PKCS11_MODULE_PATH?.trim();
  if (envModule) {
    try {
      const st = await fs.stat(envModule);
      if (st.isFile()) {
        moduleArgs.push('--module', envModule);
      }
    } catch {
      // ignore invalid PKCS11_MODULE_PATH
    }
  }

  const slotsRes = await runBinary('pkcs11-tool', [...moduleArgs, '--list-slots'], 2000);
  if (!slotsRes.found || /no slots|no tokens|failed to load/i.test(slotsRes.combined)) {
    return {
      component: 'pkcs11',
      label: 'PKCS#11 / HSM',
      detected: false,
      status: 'unavailable',
      supportedAlgorithms: [],
      supportsPqc: false,
      summary: slotsRes.found
        ? 'pkcs11-tool installed, but no PKCS#11 token/HSM slot is active.'
        : 'pkcs11-tool (OpenSC) not installed on PATH.',
    };
  }

  const mechRes = await runBinary('pkcs11-tool', [...moduleArgs, '--list-mechanisms'], 2000);
  return parsePkcs11Output(slotsRes.combined, mechRes.found ? mechRes.combined : '');
}

function checkPlatformTimeT(): HardwareCapabilityFinding {
  const arch = process.arch;
  const is32Bit = arch === 'ia32' || arch === 'arm' || arch === 'mips' || arch === 'mipsel';
  if (is32Bit) {
    return {
      component: 'platform_time_t',
      label: 'Platform time_t (Y2038)',
      detected: true,
      status: 'limited',
      model: `${process.platform}/${arch} (32-bit)`,
      supportedAlgorithms: [],
      supportsPqc: true,
      summary: `Running on 32-bit ${arch} — verify libc/OpenSSL uses 64-bit time_t (_TIME_BITS=64) so long-lived 15–20 year PQC/CA certificates expiring after Jan 19, 2038 do not overflow.`,
      watchOutFor:
        'On 32-bit Linux/embedded targets without 64-bit time_t, any X.509 certificate with notAfter > 2038-01-19 wraps to 1901 and fails TLS validation.',
    };
  }
  return {
    component: 'platform_time_t',
    label: 'Platform time_t (Y2038)',
    detected: true,
    status: 'ready',
    model: `${process.platform}/${arch} (64-bit)`,
    supportedAlgorithms: ['64-bit time_t'],
    supportsPqc: true,
    summary: `64-bit ${arch} runtime uses 64-bit time_t (safe for long-lived CA/PQC certificates past Jan 19, 2038).`,
  };
}

/**
 * Runs non-blocking, read-only local hardware & platform capability probes
 * (TPM 2.0, YubiKey/PIV, PKCS#11/HSM, and 32-bit time_t).
 * Never prompts for PINs, never mutates state, and never stores serial numbers.
 */
export async function scanLocalHardware(): Promise<HardwareCapabilityFinding[]> {
  const [tpm, yubikey, pkcs11] = await Promise.all([
    checkTpm(),
    checkYubikeyPiv(),
    checkPkcs11(),
  ]);
  return [tpm, yubikey, pkcs11, checkPlatformTimeT()];
}
