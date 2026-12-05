/**
 * Privacy-Safe Local `~/.ssh` Public Key & Config Auditor.
 *
 * HARD PRIVACY INVARIANT:
 * This module NEVER reads any private key file. Only an explicit allowlist
 * (`*.pub`, `authorized_keys`, `authorized_keys2`, and `config`) may ever be
 * passed to `fs.promises.readFile`.
 */

import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import type { SshKeyFinding } from '../types.js';
import { parseSshPublicKeyLine } from './paste-inspector.js';

const READ_ALLOWLIST_EXACT = new Set(['authorized_keys', 'authorized_keys2', 'config']);

const NON_KEY_SSH_FILES = new Set([
  'config',
  'known_hosts',
  'known_hosts.old',
  'authorized_keys',
  'authorized_keys2',
  'environment',
  'rc',
  '.ds_store',
]);

function isAllowedToRead(filename: string): boolean {
  if (READ_ALLOWLIST_EXACT.has(filename)) return true;
  if (filename.endsWith('.pub')) return true;
  return false;
}

function looksLikePrivateKeyFilename(filename: string): boolean {
  const lower = filename.toLowerCase();
  if (NON_KEY_SSH_FILES.has(lower) || lower.endsWith('.pub') || lower.endsWith('.bak') || lower.endsWith('.log')) {
    return false;
  }
  return (
    lower.startsWith('id_') ||
    lower.endsWith('.pem') ||
    lower.endsWith('.key') ||
    /_(?:rsa|ed25519|ecdsa|dsa|sk)$/i.test(lower)
  );
}

function formatRedactedHostLabel(rawHostPattern: string, blockIdx: number): string {
  const trimmed = rawHostPattern.trim();
  if (trimmed === '*') return 'config (Host *)';
  // Redact explicit hostnames / IPs to preserve infrastructure privacy
  return `config (Host block #${blockIdx}, HostName redacted)`;
}

function parseSshConfigContent(content: string): SshKeyFinding[] {
  const findings: SshKeyFinding[] = [];
  let currentHost = '*';
  let blockIdx = 0;

  for (const rawLine of content.split(/\r?\n/)) {
    const clean = rawLine.replace(/#.*$/, '').trim();
    if (!clean) continue;

    // Never record or echo HostName values
    if (/^HostName\b/i.test(clean)) continue;

    const hostMatch = /^Host\s+(.+)$/i.exec(clean);
    if (hostMatch) {
      blockIdx++;
      currentHost = hostMatch[1]!.trim();
      continue;
    }

    const kexMatch = /^KexAlgorithms\s+(.+)$/i.exec(clean);
    if (kexMatch) {
      const value = kexMatch[1]!.trim();
      const label = formatRedactedHostLabel(currentHost, blockIdx);
      const isAdditive = value.startsWith('+');
      const hasMlkem = /mlkem768x25519-sha256/i.test(value);
      const hasSntrup = /sntrup761x25519/i.test(value);

      if (hasMlkem) {
        findings.push({
          file: label,
          source: 'local_config',
          keyType: 'KexAlgorithms (mlkem768x25519-sha256)',
          verdict: 'RFC_10024_HYBRID',
          note: 'SSH config explicitly includes OpenSSH 10.0+ FIPS 203 mlkem768x25519-sha256 hybrid KEX.',
        });
      } else if (!isAdditive && hasSntrup) {
        findings.push({
          file: label,
          source: 'local_config',
          keyType: 'KexAlgorithms (sntrup761x25519 only)',
          verdict: 'CNSA_1_INTERIM',
          note: 'SSH config pins legacy sntrup761x25519 KEX without NIST FIPS 203 mlkem768x25519-sha256.',
          remediation: {
            id: 'ssh-config-add-mlkem',
            title: 'Add mlkem768x25519-sha256 to ~/.ssh/config KexAlgorithms',
            stack: 'OpenSSH Config',
            severity: 'medium',
            verdict: 'CNSA_1_INTERIM',
            clock: 'hndl_kex',
            summary:
              'Prepend mlkem768x25519-sha256 to KexAlgorithms so OpenSSH 10.0+ negotiates NIST FIPS 203 hybrid key exchange.',
            nsaClause: 'NSA PP-26-4956 Action 2 (Enable Post-Quantum Hybrid KEX)',
            before: `KexAlgorithms ${value}`,
            after: `KexAlgorithms mlkem768x25519-sha256,${value}`,
            watchOutFor:
              'Keep the existing fallback KEX algorithms after mlkem768x25519-sha256 so connections to older servers (OpenSSH < 9.9) continue to work seamlessly.',
          },
        });
      } else if (!isAdditive) {
        findings.push({
          file: label,
          source: 'local_config',
          keyType: `KexAlgorithms (legacy pin: ${value.slice(0, 64)})`,
          verdict: 'PP_26_4956_EXPOSED',
          note: 'Hard-pinned classical KexAlgorithms in ~/.ssh/config overrides OpenSSH 10.0+ defaults and blocks mlkem768x25519-sha256 post-quantum KEX.',
          remediation: {
            id: 'ssh-config-unpin-legacy-kex',
            title: 'Remove classical-only KexAlgorithms pin in ~/.ssh/config',
            stack: 'OpenSSH Config',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'hndl_kex',
            summary:
              'Explicitly pinning classical KEX prevents OpenSSH 10.0+ from negotiating mlkem768x25519-sha256. Prepend mlkem768x25519-sha256 or remove the override.',
            nsaClause: 'NSA PP-26-4956 Action 2 (Prevent PQ KEX Suppression)',
            before: `KexAlgorithms ${value}`,
            after: `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,${value}`,
            watchOutFor:
              'If this Host block targets a legacy appliance that rejects long KEXINIT packets, scope the pin strictly to that Host rather than Host *.',
          },
        });
      }
      continue;
    }

    const keyAlgMatch = /^(HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes)\s+(.+)$/i.exec(
      clean,
    );
    if (keyAlgMatch) {
      const directive = keyAlgMatch[1]!;
      const value = keyAlgMatch[2]!.trim();
      const label = formatRedactedHostLabel(currentHost, blockIdx);
      const hasMldsa = /ssh-mldsa/i.test(value);
      const hasDeprecated = /\b(ssh-dss|ssh-rsa)\b/i.test(value);

      if (hasMldsa && !hasDeprecated) {
        findings.push({
          file: label,
          source: 'local_config',
          keyType: `${directive} (ML-DSA enabled)`,
          verdict: 'RFC_10024_HYBRID',
          note: `${directive} explicitly permits OpenSSH 10.6+ ML-DSA post-quantum signatures.`,
        });
      } else if (hasDeprecated) {
        findings.push({
          file: label,
          source: 'local_config',
          keyType: `${directive} (deprecated algorithms pinned)`,
          verdict: 'PP_26_4956_EXPOSED',
          note: `${directive} explicitly enables deprecated SHA-1 ssh-rsa or broken ssh-dss algorithms.`,
          remediation: {
            id: `ssh-config-remove-deprecated-${directive.toLowerCase()}`,
            title: `Remove deprecated ssh-dss / SHA-1 ssh-rsa from ${directive}`,
            stack: 'OpenSSH Config',
            severity: 'high',
            verdict: 'PP_26_4956_EXPOSED',
            clock: 'immediate_ecc256',
            summary:
              'Remove ssh-dss and legacy SHA-1 ssh-rsa from ~/.ssh/config; prefer ML-DSA (OpenSSH 10.6+) or rsa-sha2-512 / ecdsa-sha2-nistp384 interim.',
            nsaClause: 'NSA PP-26-4956 Action 3 (Eliminate Legacy SHA-1/DSA)',
            before: `${directive} ${value}`,
            after: `${directive} ssh-mldsa44-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512`,
            watchOutFor:
              'Removing ssh-rsa can lock out legacy network switches or ancient servers that lack rsa-sha2-256/512; keep legacy algorithms scoped only to specific legacy Host entries.',
          },
        });
      }
    }
  }

  return findings;
}

export async function scanLocalSsh(sshDir?: string): Promise<SshKeyFinding[]> {
  const dir = sshDir ?? path.join(os.homedir(), '.ssh');
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return [];
  }

  const fileNames = new Set(
    entries.filter((e) => e.isFile()).map((e) => e.name),
  );
  const findings: SshKeyFinding[] = [];

  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const name = entry.name;

    // 1. Explicit read allowlist ONLY
    if (isAllowedToRead(name)) {
      const fullPath = path.join(dir, name);
      let content: string;
      try {
        content = await fs.readFile(fullPath, 'utf8');
      } catch {
        continue;
      }

      if (name === 'config') {
        findings.push(...parseSshConfigContent(content));
      } else {
        for (const line of content.split(/\r?\n/)) {
          const parsed = parseSshPublicKeyLine(line, 'local_pub', name);
          if (parsed) findings.push(parsed);
        }
      }
      continue;
    }

    // 2. Private key files: NEVER read — record unread inventory only if no .pub counterpart exists
    if (looksLikePrivateKeyFilename(name) && !fileNames.has(`${name}.pub`)) {
      findings.push({
        file: name,
        source: 'private_unread',
        keyType: 'private-key (unread)',
        verdict: 'INCONCLUSIVE',
        note: `Private key file NEVER read by quantafeed — inspect locally with: ssh-keygen -lf ~/.ssh/${name}`,
      });
    }
  }

  return findings;
}
