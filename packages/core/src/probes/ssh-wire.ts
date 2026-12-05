import net from 'node:net';
import type { PqcVerdict, RemediationDiff, SshProbeResult } from '../types.js';
import { validatePublicHostname } from './ssrf-guard.js';
import { stripControlChars } from '../text-sanitize.js';

export interface ParsedSshKexInit {
  kexAlgorithms: string[];
  hostKeyAlgorithms: string[];
  encryptionC2S: string[];
  encryptionS2C: string[];
  macC2S: string[];
  macS2C: string[];
}

/**
 * Parses an RFC 4253 `SSH_MSG_KEXINIT` (message type 20) binary payload
 * (after stripping the 4-byte packet_length and 1-byte padding_length framing).
 */
export function parseSshKexInitPayload(payload: Buffer): ParsedSshKexInit | null {
  // Minimum: 1 byte msg type (20) + 16 bytes cookie + 10 * 4-byte name-list lengths
  if (!Buffer.isBuffer(payload) || payload.length < 1 + 16 + 40) {
    return null;
  }
  if (payload[0] !== 20) {
    return null;
  }

  let offset = 17; // skip type (1) + cookie (16)
  const lists: string[][] = [];

  for (let i = 0; i < 6; i++) {
    if (offset + 4 > payload.length) return null;
    const len = payload.readUInt32BE(offset);
    offset += 4;
    if (offset + len > payload.length) return null;
    const raw = payload.subarray(offset, offset + len).toString('ascii');
    offset += len;
    lists.push(raw ? raw.split(',').filter(Boolean) : []);
  }

  return {
    kexAlgorithms: lists[0] ?? [],
    hostKeyAlgorithms: lists[1] ?? [],
    encryptionC2S: lists[2] ?? [],
    encryptionS2C: lists[3] ?? [],
    macC2S: lists[4] ?? [],
    macS2C: lists[5] ?? [],
  };
}

/**
 * Evaluates parsed SSH KEX & host-key algorithm lists against NSA PP-26-4956 and
 * OpenSSH 10.0+ (`mlkem768x25519-sha256`) / 10.6+ (`ssh-mldsa44-ed25519`) posture.
 */
export function gradeSshAlgorithms(
  host: string,
  kexAlgorithms: string[],
  hostKeyAlgorithms: string[],
): {
  preferredKex?: string;
  supportsMlkemKex: boolean;
  supportsSntrupKex: boolean;
  supportsMldsaHostKey: boolean;
  verdict: PqcVerdict;
  summary: string;
  remediations: RemediationDiff[];
} {
  const preferredKex = kexAlgorithms[0];
  const supportsMlkem1024 = kexAlgorithms.some((k) => /mlkem1024/i.test(k));
  const supportsMlkemKex = kexAlgorithms.some((k) =>
    /mlkem768x25519-sha256|mlkem1024/i.test(k),
  );
  const supportsSntrupKex = kexAlgorithms.some((k) =>
    /sntrup761x25519-sha512/i.test(k),
  );
  const supportsMldsaHostKey = hostKeyAlgorithms.some((k) =>
    /mldsa|ml-dsa/i.test(k),
  );

  const hasWeakHostKey = hostKeyAlgorithms.some(
    (k) => k === 'ssh-dss' || k === 'ssh-rsa',
  );
  const hasWeakKex = kexAlgorithms.some((k) =>
    /diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|group-exchange-sha1/i.test(k),
  );
  const hasInterimKexOnly =
    !supportsMlkemKex &&
    !supportsSntrupKex &&
    Boolean(
      preferredKex &&
        /nistp384|nistp521|group16-sha512|group18-sha512/i.test(preferredKex),
    );

  let verdict: PqcVerdict;
  let summary: string;
  const remediations: RemediationDiff[] = [];

  if (supportsMlkem1024 && supportsMldsaHostKey) {
    verdict = 'CNSA_2_READY';
    summary = `SSH advertises CNSA 2.0-class ML-KEM-1024 KEX and ML-DSA host key authentication.`;
  } else if (supportsMlkemKex) {
    verdict = 'RFC_10024_HYBRID';
    summary = `SSH advertises hybrid post-quantum KEX (${kexAlgorithms.find((k) => /mlkem/i.test(k))})${supportsMldsaHostKey ? ' with ML-DSA host keys' : '; classical host keys remain staged for OpenSSH 10.6+ ssh-mldsa44-ed25519'}.`;
  } else if (supportsSntrupKex) {
    verdict = 'CNSA_1_INTERIM';
    summary = `SSH advertises pre-NIST hybrid KEX (sntrup761x25519-sha512) but lacks standardized FIPS 203 mlkem768x25519-sha256 (OpenSSH 10.0+).`;
  } else if (hasInterimKexOnly) {
    verdict = 'CNSA_1_INTERIM';
    summary = `SSH prefers classical CNSA 1.0 interim KEX (${preferredKex}) without post-quantum ML-KEM protection.`;
  } else {
    verdict = 'PP_26_4956_EXPOSED';
    summary = `SSH relies exclusively on classical KEX (preferred: ${preferredKex ?? 'unknown'}) without ML-KEM hybrid key exchange (vulnerable to HNDL and flagged by NSA PP-26-4956).`;
  }

  if (!supportsMlkemKex) {
    remediations.push({
      id: `ssh-kex-mlkem-${host}`,
      title: `Enable mlkem768x25519-sha256 hybrid PQC KEX on ${host}`,
      stack: 'OpenSSH 10.0+ (sshd_config)',
      severity: supportsSntrupKex ? 'medium' : 'high',
      verdict,
      clock: supportsSntrupKex ? 'cnsa2_2027' : 'immediate_ecc256',
      summary:
        'Upgrade OpenSSH to >= 10.0 and prioritize mlkem768x25519-sha256 in sshd_config to protect SSH sessions against Harvest-Now-Decrypt-Later.',
      nsaClause:
        'NSA PP-26-4956 Action 2 & Action 4 — Deploy FIPS 203 ML-KEM key exchange and retire classical 256-bit-only KEX',
      before: `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256`,
      after: `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,ecdh-sha2-nistp384`,
      command: `ssh -o KexAlgorithms=mlkem768x25519-sha256 -vvv ${host}`,
      watchOutFor:
        'Keep a classical fallback (ecdh-sha2-nistp384 or curve25519-sha256) at the end of KexAlgorithms until all CI runners, Ansible hosts, and SFTP clients run OpenSSH >= 9.9—otherwise older clients will fail to connect.',
    });
  }

  if (hasWeakHostKey || hasWeakKex) {
    remediations.push({
      id: `ssh-weak-legacy-${host}`,
      title: `Disable deprecated SSH algorithms (${[
        hasWeakHostKey ? 'ssh-dss / sha1 ssh-rsa' : '',
        hasWeakKex ? 'DH group1/group14-sha1' : '',
      ]
        .filter(Boolean)
        .join(', ')})`,
      stack: 'OpenSSH (sshd_config)',
      severity: 'high',
      verdict: 'PP_26_4956_EXPOSED',
      clock: 'immediate_ecc256',
      summary:
        'Remove legacy DSA, SHA-1 RSA, and small Diffie-Hellman groups (< 3072 bits) from sshd_config.',
      nsaClause: 'NSA PP-26-4956 Action 2 — Remove DSA, SHA-1, and DH groups < 3072 bits',
      before: `HostKeyAlgorithms ssh-dss,ssh-rsa,ssh-ed25519`,
      after: `HostKeyAlgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512`,
      watchOutFor:
        'Removing SHA-1 ssh-rsa breaks very old SFTP/Paramiko/JSch clients—check sshd auth logs for ssh-rsa/ssh-dss connections before cutting over, and verify ssh-mldsa44-ed25519 is supported by your OpenSSH version (10.6+).',
    });
  }

  return {
    preferredKex,
    supportsMlkemKex,
    supportsSntrupKex,
    supportsMldsaHostKey,
    verdict,
    summary,
    remediations,
  };
}

/**
 * Probes an SSH server over raw TCP (RFC 4253): exchanges identification banners and
 * parses `SSH_MSG_KEXINIT` (type 20) to inventory KEX and host-key algorithms.
 */
export async function probeSshHost(
  host: string,
  port = 22,
  timeoutMs = 4000,
): Promise<SshProbeResult> {
  let targetHost = host.trim();
  let pinnedIp = targetHost;

  try {
    const validated = await validatePublicHostname(host);
    targetHost = validated.hostname;
    pinnedIp = validated.ip;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      host: targetHost,
      port,
      kexAlgorithms: [],
      hostKeyAlgorithms: [],
      supportsMlkemKex: false,
      supportsSntrupKex: false,
      supportsMldsaHostKey: false,
      verdict: 'INCONCLUSIVE',
      summary: `SSH probe blocked or DNS failed for ${host}: ${msg}`,
      error: msg,
      remediations: [],
    };
  }

  return new Promise((resolve) => {
    let settled = false;
    let buffer = Buffer.alloc(0);
    let banner: string | undefined;
    let bannerDone = false;

    const finish = (result: SshProbeResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve(result);
    };

    const fail = (errMsg: string) => {
      finish({
        host: targetHost,
        port,
        banner,
        kexAlgorithms: [],
        hostKeyAlgorithms: [],
        supportsMlkemKex: false,
        supportsSntrupKex: false,
        supportsMldsaHostKey: false,
        verdict: 'INCONCLUSIVE',
        summary: `SSH probe to ${targetHost}:${port} did not complete: ${errMsg}`,
        error: errMsg,
        remediations: [],
      });
    };

    const socket = net.connect({ host: pinnedIp, port });
    socket.setNoDelay(true);

    const timer = setTimeout(() => {
      fail(`Timed out after ${timeoutMs}ms`);
    }, timeoutMs);

    socket.once('connect', () => {
      socket.write('SSH-2.0-quantafeed_0.1\r\n');
    });

    socket.once('error', (err: Error) => {
      fail(err.message);
    });

    socket.once('end', () => {
      fail('SSH server closed connection before sending SSH_MSG_KEXINIT');
    });

    socket.on('data', (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > 65536) {
        fail('SSH server response exceeded 64 KB before KEXINIT');
        return;
      }

      // Phase 1: Consume ASCII lines until the RFC 4253 `SSH-` identification line
      while (!bannerDone) {
        const nlIdx = buffer.indexOf(0x0a);
        if (nlIdx === -1) return;
        const line = buffer.subarray(0, nlIdx).toString('utf8').replace(/\r$/, '');
        buffer = buffer.subarray(nlIdx + 1);
        if (line.startsWith('SSH-')) {
          // Untrusted server text: never let it carry terminal escape sequences.
          banner = stripControlChars(line).slice(0, 255);
          bannerDone = true;
        }
      }

      // Phase 2: Parse RFC 4253 binary SSH packets until SSH_MSG_KEXINIT (type 20)
      while (buffer.length >= 5) {
        const packetLen = buffer.readUInt32BE(0);
        if (packetLen < 2 || packetLen > 35000) {
          fail(`Invalid SSH binary packet length (${packetLen})`);
          return;
        }
        if (buffer.length < 4 + packetLen) {
          return; // Wait for remaining bytes of this packet
        }

        const paddingLen = buffer[4]!;
        const payloadLen = packetLen - paddingLen - 1;
        if (payloadLen <= 0 || 5 + payloadLen > buffer.length) {
          fail('Malformed SSH packet padding');
          return;
        }

        const payload = buffer.subarray(5, 5 + payloadLen);
        buffer = buffer.subarray(4 + packetLen);

        if (payload[0] === 20) {
          const rawParsed = parseSshKexInitPayload(payload);
          if (!rawParsed) {
            fail('Failed to parse SSH_MSG_KEXINIT name-lists');
            return;
          }
          const parsed = {
            ...rawParsed,
            kexAlgorithms: rawParsed.kexAlgorithms.map(stripControlChars),
            hostKeyAlgorithms: rawParsed.hostKeyAlgorithms.map(stripControlChars),
          };
          const graded = gradeSshAlgorithms(
            targetHost,
            parsed.kexAlgorithms,
            parsed.hostKeyAlgorithms,
          );
          finish({
            host: targetHost,
            port,
            banner,
            kexAlgorithms: parsed.kexAlgorithms,
            hostKeyAlgorithms: parsed.hostKeyAlgorithms,
            preferredKex: graded.preferredKex,
            supportsMlkemKex: graded.supportsMlkemKex,
            supportsSntrupKex: graded.supportsSntrupKex,
            supportsMldsaHostKey: graded.supportsMldsaHostKey,
            verdict: graded.verdict,
            summary: graded.summary,
            remediations: graded.remediations,
          });
          return;
        }
      }
    });
  });
}
