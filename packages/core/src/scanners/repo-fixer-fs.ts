/**
 * Node.js Filesystem Planner & Path-Guarded Patch Applier for `quantafeed fix`.
 *
 * Strictly Zero-Trust & Offline:
 * - Reuses `createLocalFileProvider` (never reads private key file bodies, skips `.ssh`/`.git`).
 * - Verifies every write path stays strictly inside `path.resolve(rootDir)` and refuses
 *   to touch private key files or files modified since planning.
 */

import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import type {
  RepoFixApplyResult,
  RepoFixPlan,
} from '../types.js';
import { scanLocalTools } from './local-tools.js';
import { hasPrivateKeyBlock } from './paste-inspector.js';
import {
  planRepoFixes,
  type PlanRepoFixesOptions,
} from './repo-fixer.js';
import { scanFileEntries, type FileEntry } from './repo-rules.js';
import { createLocalFileProvider } from './repo-scanner.js';

export interface LocalRepoFixOptions extends Omit<PlanRepoFixesOptions, 'localTools'> {
  maxFiles?: number;
  skipTools?: boolean;
}

/**
 * Walks a local repository directory, scans all crypto/IaC/compatibility rules,
 * inspects Dockerfiles and local toolchain readiness, and returns a dry-run `RepoFixPlan`.
 */
export async function planLocalRepoFixes(
  rootDir: string,
  options: LocalRepoFixOptions = {},
): Promise<RepoFixPlan> {
  const absRoot = path.resolve(rootDir);
  const provider = createLocalFileProvider(absRoot, options.maxFiles ?? 500);
  const entries: FileEntry[] = [];
  for await (const entry of provider.listFiles()) {
    entries.push(entry);
  }

  const [{ findings }, localTools] = await Promise.all([
    Promise.resolve(scanFileEntries(entries)),
    options.skipTools ? Promise.resolve([]) : scanLocalTools().catch(() => []),
  ]);

  return planRepoFixes(entries, findings, {
    targetLabel: options.targetLabel ?? path.basename(absRoot),
    includeCoordinated: options.includeCoordinated,
    forceUnsafe: options.forceUnsafe,
    localTools,
  });
}

/**
 * Applies all `status === 'ready'` edits in a `RepoFixPlan` to disk inside `rootDir`.
 * Refuses path traversal, refuses files containing private keys, and preserves exact line endings.
 */
export async function applyRepoFixPlan(
  rootDir: string,
  plan: RepoFixPlan,
): Promise<RepoFixApplyResult> {
  const absRoot = path.resolve(rootDir);
  const readyByFile = new Map<string, Map<number, { beforeLine: string; afterLines: string[] }>>();

  for (const edit of plan.edits) {
    if (edit.status !== 'ready' || edit.afterLine === undefined) continue;
    const rel = edit.file.replace(/\\/g, '/').replace(/^\/+/, '');
    let lineMap = readyByFile.get(rel);
    if (!lineMap) {
      lineMap = new Map();
      readyByFile.set(rel, lineMap);
    }
    lineMap.set(edit.line - 1, {
      beforeLine: edit.beforeLine,
      afterLines: edit.afterLine.split('\n'),
    });
  }

  const appliedFiles: string[] = [];
  let appliedEdits = 0;
  let skippedEdits = plan.edits.length - [...readyByFile.values()].reduce((s, m) => s + m.size, 0);
  const verificationHints = new Set<string>();

  for (const [rel, lineMap] of readyByFile.entries()) {
    const absTarget = path.resolve(absRoot, rel);
    // Strict path-traversal guard
    if (absTarget !== absRoot && !absTarget.startsWith(absRoot + path.sep)) {
      skippedEdits += lineMap.size;
      continue;
    }

    let raw: string;
    try {
      raw = await fs.readFile(absTarget, 'utf8');
    } catch {
      skippedEdits += lineMap.size;
      continue;
    }

    // Hard privacy guard: never touch any file containing a private key block
    if (hasPrivateKeyBlock(raw)) {
      skippedEdits += lineMap.size;
      continue;
    }

    const usesCrlf = raw.includes('\r\n');
    const eol = usesCrlf ? '\r\n' : '\n';
    const lines = raw.split(/\r?\n/);
    const nextLines: string[] = [];
    let fileChanged = false;

    for (let i = 0; i < lines.length; i++) {
      const patch = lineMap.get(i);
      if (patch && lines[i] === patch.beforeLine) {
        nextLines.push(...patch.afterLines);
        appliedEdits += 1;
        fileChanged = true;
      } else {
        if (patch) skippedEdits += 1;
        nextLines.push(lines[i]!);
      }
    }

    if (fileChanged) {
      await fs.writeFile(absTarget, nextLines.join(eol), 'utf8');
      appliedFiles.push(rel);

      const lower = rel.toLowerCase();
      if (lower.includes('nginx') || lower.endsWith('.conf')) {
        verificationHints.add('Run `nginx -t` on your target container/server to verify OpenSSL 3.5+ curve support.');
      }
      if (lower.endsWith('.tf')) {
        verificationHints.add('Run `terraform validate && terraform plan` before applying AWS TLS policy changes.');
      }
      if (lower.includes('sshd_config') || lower.includes('ssh_config')) {
        verificationHints.add('Run `sshd -t` on the target host before restarting sshd (requires OpenSSH >= 9.9/10.0).');
      }
      if (lower.endsWith('dockerfile') || lower.includes('dockerfile.')) {
        verificationHints.add('Run `docker build .` and your test suite after upgrading container base images.');
      }
      if (lower.endsWith('.sql') || lower.endsWith('.prisma')) {
        verificationHints.add('Test schema widening against staging and use online DDL (`ALGORITHM=INPLACE` / expand-contract) on large tables.');
      }
      if (lower.endsWith('.h') || lower.endsWith('.c') || lower.includes('makefile')) {
        verificationHints.add('Rebuild firmware/binaries and verify TLS RAM footprint & 64-bit time_t ABI compatibility.');
      }
    }
  }

  return {
    appliedFiles,
    appliedEdits,
    skippedEdits,
    verificationHints: [...verificationHints],
  };
}
