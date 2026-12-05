/**
 * Local Repository & Combined Local Machine + Repo Scanner (`npx quantafeed-pqc-scan`).
 *
 * Uses the exact same `repo-rules.ts` ruleset as `github-repo.ts`.
 * Enforces fast sub-second scans (500-file cap, 256KB file cap, skips vendor/binary dirs)
 * and NEVER retains or echoes private key file contents.
 */

import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import type {
  CodeFinding,
  HardwareCapabilityFinding,
  LocalAndRepoAudit,
  LocalToolFinding,
  PqcVerdict,
  SshKeyFinding,
} from '../types.js';
import { scanLocalHardware, scanLocalTools } from './local-tools.js';
import { scanLocalSsh } from './ssh-local.js';
import {
  isConventionalSshPrivateKeyName,
  redactPrivateKeyBlocks,
  scanFileContent,
  shouldScanPath,
  shouldSkipDirectoryName,
  type FileEntry,
  type FileProvider,
} from './repo-rules.js';

const DEFAULT_MAX_FILES = 500;
const MAX_FILE_BYTES = 256 * 1024;
const HEADER_SNIFF_BYTES = 512;
const PRIVATE_KEY_HEADER_RE =
  /^\s*-----BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY(?:\s+BLOCK)?-----/im;

function hasNullByte(buf: Uint8Array, len: number): boolean {
  const limit = Math.min(buf.length, len);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

async function safeReadTextEntry(
  fullPath: string,
  relPath: string,
): Promise<FileEntry | null> {
  let handle: fs.FileHandle | undefined;
  try {
    handle = await fs.open(fullPath, 'r');
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size === 0 || stat.size > MAX_FILE_BYTES) {
      return null;
    }

    const sniffLen = Math.min(stat.size, HEADER_SNIFF_BYTES);
    const headerBuf = Buffer.allocUnsafe(sniffLen);
    const { bytesRead } = await handle.read(headerBuf, 0, sniffLen, 0);
    if (bytesRead === 0) return null;

    if (hasNullByte(headerBuf, bytesRead)) {
      return null;
    }

    const headText = headerBuf.subarray(0, bytesRead).toString('utf8');

    // HARD PRIVACY GUARD: If file begins with a PRIVATE KEY header, NEVER read
    // the private key body — emit only a synthetic header line for detection.
    if (PRIVATE_KEY_HEADER_RE.test(headText)) {
      return {
        path: relPath,
        content: '-----BEGIN PRIVATE KEY-----\n',
      };
    }

    if (stat.size <= bytesRead) {
      return { path: relPath, content: redactPrivateKeyBlocks(headText) };
    }

    const remainingLen = stat.size - bytesRead;
    const restBuf = Buffer.allocUnsafe(remainingLen);
    const { bytesRead: restRead } = await handle.read(
      restBuf,
      0,
      remainingLen,
      bytesRead,
    );
    const fullText = headText + restBuf.subarray(0, restRead).toString('utf8');
    // Key blocks embedded later in a file (service-account JSON, k8s Secrets, .env)
    // are blanked before any rule or snippet can see them.
    return { path: relPath, content: redactPrivateKeyBlocks(fullText) };
  } catch {
    return null;
  } finally {
    await handle?.close().catch(() => {});
  }
}

export function createLocalFileProvider(
  rootDir: string,
  maxFiles = DEFAULT_MAX_FILES,
): { listFiles(): AsyncIterable<FileEntry> } {
  return {
    async *listFiles(): AsyncIterable<FileEntry> {
      const resolvedRoot = path.resolve(rootDir);
      const queue: string[] = [resolvedRoot];
      let yielded = 0;

      while (queue.length > 0 && yielded < maxFiles) {
        const currentDir = queue.shift()!;
        let entries;
        try {
          entries = await fs.readdir(currentDir, { withFileTypes: true });
        } catch {
          continue;
        }

        // Deterministic ordering: scan files in current dir before descending
        entries.sort((a, b) => a.name.localeCompare(b.name));

        const subdirs: string[] = [];
        for (const entry of entries) {
          if (yielded >= maxFiles) break;
          if (entry.isSymbolicLink()) continue;

          const fullPath = path.join(currentDir, entry.name);
          const relPath = path
            .relative(resolvedRoot, fullPath)
            .replace(/\\/g, '/');

          if (entry.isDirectory()) {
            if (!shouldSkipDirectoryName(entry.name)) {
              subdirs.push(fullPath);
            }
            continue;
          }

          if (!entry.isFile()) continue;
          if (!shouldScanPath(relPath)) continue;

          // `id_ed25519`, `id_rsa`, …: report the committed key by name, never open it.
          if (isConventionalSshPrivateKeyName(entry.name)) {
            yielded++;
            yield { path: relPath, content: '-----BEGIN PRIVATE KEY-----\n' };
            continue;
          }

          const fileEntry = await safeReadTextEntry(fullPath, relPath);
          if (!fileEntry) continue;

          yielded++;
          yield fileEntry;
        }

        for (const sub of subdirs) {
          queue.push(sub);
        }
      }
    },
  };
}

export async function scanLocalRepo(
  rootDir: string,
  maxFiles = DEFAULT_MAX_FILES,
): Promise<{ findings: CodeFinding[]; filesScanned: number; truncated: boolean }> {
  // Probe up to maxFiles + 1 so we know truthfully whether extra scannable files were skipped.
  const provider = createLocalFileProvider(rootDir, maxFiles + 1);
  const findings: CodeFinding[] = [];
  let filesScanned = 0;
  let truncated = false;

  for await (const entry of provider.listFiles()) {
    if (filesScanned >= maxFiles) {
      truncated = true;
      break;
    }
    filesScanned++;
    findings.push(...scanFileContent(entry));
  }

  return { findings, filesScanned, truncated };
}

function verdictRank(verdict: PqcVerdict): number {
  switch (verdict) {
    case 'CNSA_2_READY':
      return 0;
    case 'RFC_10024_HYBRID':
      return 1;
    case 'CNSA_1_INTERIM':
      return 2;
    case 'PP_26_4956_EXPOSED':
      return 3;
    case 'INCONCLUSIVE':
      return 4;
  }
}

export function aggregateLocalVerdict(verdicts: PqcVerdict[]): PqcVerdict {
  const definitive = verdicts.filter((v) => v !== 'INCONCLUSIVE');
  if (definitive.length === 0) return 'INCONCLUSIVE';
  return definitive.reduce((worst, cur) =>
    verdictRank(cur) > verdictRank(worst) ? cur : worst,
  );
}

export async function scanLocalAndRepo(
  targetDir?: string,
  options?: {
    skipTools?: boolean;
    skipSsh?: boolean;
    skipRepo?: boolean;
    sshDir?: string;
    maxFiles?: number;
  },
): Promise<LocalAndRepoAudit> {
  const resolvedDir = path.resolve(targetDir ?? process.cwd());
  const effectiveMaxFiles = options?.maxFiles ?? DEFAULT_MAX_FILES;

  const [tools, hardware, sshKeys, repoResult] = await Promise.all([
    options?.skipTools ? Promise.resolve<LocalToolFinding[]>([]) : scanLocalTools(),
    options?.skipTools
      ? Promise.resolve<HardwareCapabilityFinding[]>([])
      : scanLocalHardware(),
    options?.skipSsh
      ? Promise.resolve<SshKeyFinding[]>([])
      : scanLocalSsh(options?.sshDir),
    options?.skipRepo
      ? Promise.resolve<{ findings: CodeFinding[]; filesScanned: number; truncated: boolean }>({
          findings: [],
          filesScanned: 0,
          truncated: false,
        })
      : scanLocalRepo(resolvedDir, effectiveMaxFiles),
  ]);

  const allVerdicts: PqcVerdict[] = [
    ...tools.filter((t) => t.installed).map((t) => t.verdict),
    ...sshKeys.map((k) => k.verdict),
    ...repoResult.findings
      .filter((f) => f.category !== 'compatibility')
      .map((f) => f.verdict),
  ];

  const verdict = aggregateLocalVerdict(allVerdicts);

  return {
    scannedAt: new Date().toISOString(),
    targetLabel: path.basename(resolvedDir) || resolvedDir,
    source: 'cli_local',
    privacyGuarantee:
      '100% offline local scan. Private keys in ~/.ssh are NEVER read; repository private key bytes are NEVER echoed or transmitted.',
    tools,
    ...(hardware.length > 0 ? { hardware } : {}),
    sshKeys,
    codeFindings: repoResult.findings,
    filesScanned: repoResult.filesScanned,
    verdict,
    ...(repoResult.truncated
      ? {
          partial: true,
          truncatedReason: `Reached the ${effectiveMaxFiles}-file scan cap; some repository files were not scanned.`,
        }
      : {}),
  };
}
