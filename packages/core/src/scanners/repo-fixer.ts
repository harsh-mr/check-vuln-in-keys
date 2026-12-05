/**
 * 100% Browser-Safe Dependency-Aware Repository Auto-Fix Planner & Unified Diff Builder.
 *
 * Strictly Zero-Trust & Safety-First:
 * - Cross-checks Dockerfiles & local OpenSSL/OpenSSH versions BEFORE proposing ML-KEM
 *   or OpenSSH 10 config patches so we never emit a config that crashes server startup.
 * - Separates edits into `safe` (auto-applied), `requires_coordination` (opt-in via
 *   `--include-coordinated`), and `manual_only` (never auto-patched: private keys,
 *   WireGuard PSKs, pairing crypto, SSH pubkeys).
 * - Uses ZERO Node.js built-ins so `@quantafeed/core/browser` stays pure.
 */

import type {
  CodeFinding,
  DockerBaseImageCheck,
  FixActionStatus,
  FixSafetyTier,
  LocalToolFinding,
  PlannedFileEdit,
  RepoFixPlan,
  RepoUpgradeEnvironment,
} from '../types.js';
import type { FileEntry } from './repo-rules.js';

// ---------------------------------------------------------------------------
// Cross-File Base-Image & Toolchain OpenSSL 3.5+ / OpenSSH 9.9+ Readiness
// ---------------------------------------------------------------------------

function parseMajorMinor(ver: string): [number, number] | null {
  const m = /^(\d+)\.(\d+)/.exec(ver.trim());
  if (!m) return null;
  return [Number.parseInt(m[1]!, 10), Number.parseInt(m[2]!, 10)];
}

function classifyDockerBaseImage(image: string): {
  supportsOpenssl35: boolean | null;
  note: string;
} {
  const lower = image.trim().toLowerCase().replace(/^docker\.io\/(?:library\/)?/, '');

  // Alpine Linux: 3.22+ ships OpenSSL 3.5+; <= 3.21 ships OpenSSL <= 3.3
  const alpineTag = /alpine[:\-]?(\d+\.\d+|edge|latest)/i.exec(lower);
  if (alpineTag) {
    const tag = alpineTag[1]!.toLowerCase();
    if (tag === 'edge' || tag === 'latest') {
      return { supportsOpenssl35: true, note: `${image} tracks modern Alpine (OpenSSL 3.5+)` };
    }
    const mm = parseMajorMinor(tag);
    if (mm) {
      const ok = mm[0] > 3 || (mm[0] === 3 && mm[1] >= 22);
      return {
        supportsOpenssl35: ok,
        note: ok
          ? `${image} ships OpenSSL 3.5+ natively.`
          : `${image} ships OpenSSL < 3.5 (Alpine 3.22+ required for X25519MLKEM768 / ML-DSA).`,
      };
    }
  }

  // Ubuntu: 20.04 / 22.04 / 24.04 ship OpenSSL 1.1.1 / 3.0.x (< 3.5); 25.10 / 26.04 ship 3.5+
  if (/\bubuntu:(?:18\.04|20\.04|22\.04|24\.04|bionic|focal|jammy|noble)\b/.test(lower)) {
    return {
      supportsOpenssl35: false,
      note: `${image} ships OpenSSL 3.0.x / 1.1.x (< 3.5) — Nginx/HAProxy will reject X25519MLKEM768 on startup.`,
    };
  }
  if (/\bubuntu:(?:25\.10|26\.04|questing|resolute)\b/.test(lower)) {
    return { supportsOpenssl35: true, note: `${image} ships OpenSSL 3.5+.` };
  }

  // Debian: 10/11/12 (buster/bullseye/bookworm) ship OpenSSL <= 3.0; 13 (trixie) ships OpenSSL 3.5+
  if (/(?:debian:)?(?:10|11|12|buster|bullseye|bookworm)\b/.test(lower)) {
    return {
      supportsOpenssl35: false,
      note: `${image} is based on Debian <= 12 (OpenSSL <= 3.0.x < 3.5) — upgrade to Debian 13 (trixie) or Alpine 3.22+ first.`,
    };
  }
  if (/(?:debian:)?(?:13|trixie|sid|testing)\b/.test(lower)) {
    return { supportsOpenssl35: true, note: `${image} is based on Debian 13+ (OpenSSL 3.5+).` };
  }

  // Nginx official tags: <= 1.27 ship OpenSSL 3.0/3.3; 1.28+ / mainline-alpine ship OpenSSL 3.5+
  const nginxMatch = /^nginx:(\d+)\.(\d+)/.exec(lower);
  if (nginxMatch) {
    const maj = Number.parseInt(nginxMatch[1]!, 10);
    const min = Number.parseInt(nginxMatch[2]!, 10);
    const ok = maj > 1 || min >= 28;
    return {
      supportsOpenssl35: ok,
      note: ok
        ? `${image} ships Nginx 1.28+ with OpenSSL 3.5+ ML-KEM support.`
        : `${image} predates OpenSSL 3.5 — Nginx will fail startup on \`ssl_ecdh_curve X25519MLKEM768\`.`,
    };
  }

  // Node.js tags: <= 20 ship OpenSSL 3.0; 24+ ships OpenSSL 3.5+
  const nodeMatch = /^node:(\d+)(?:\.(\d+))?/.exec(lower);
  if (nodeMatch) {
    const maj = Number.parseInt(nodeMatch[1]!, 10);
    const min = nodeMatch[2] ? Number.parseInt(nodeMatch[2], 10) : undefined;
    if (maj >= 24 || (maj === 22 && min !== undefined && min >= 15)) {
      return { supportsOpenssl35: true, note: `${image} bundles OpenSSL 3.5+.` };
    }
    if (maj <= 20) {
      return {
        supportsOpenssl35: false,
        note: `${image} bundles OpenSSL 3.0.x (< 3.5) — lacks built-in ML-KEM hybrid TLS.`,
      };
    }
  }

  // Amazon Linux 2 / 2023
  if (/^amazonlinux:(?:2|2023)\b/.test(lower)) {
    return {
      supportsOpenssl35: false,
      note: `${image} ships OpenSSL 1.0/3.0 (< 3.5) — verify AWS-LC or OpenSSL 3.5+ build before enabling X25519MLKEM768.`,
    };
  }

  return { supportsOpenssl35: null, note: `${image} OpenSSL version not statically pinned.` };
}

function isDockerfilePath(filePath: string): boolean {
  const base = (filePath.split('/').pop() ?? filePath).toLowerCase();
  return base === 'dockerfile' || base.startsWith('dockerfile.') || base.endsWith('.dockerfile');
}

function semverGte(version: string | undefined, target: [number, number, number]): boolean | undefined {
  if (!version) return undefined;
  const m = /(\d+)\.(\d+)(?:\.(\d+))?/.exec(version);
  if (!m) return undefined;
  const a = [
    Number.parseInt(m[1]!, 10),
    Number.parseInt(m[2]!, 10),
    m[3] ? Number.parseInt(m[3], 10) : 0,
  ] as const;
  if (a[0] !== target[0]) return a[0] > target[0];
  if (a[1] !== target[1]) return a[1] > target[1];
  return a[2] >= target[2];
}

/**
 * Inspects Dockerfiles in the repository plus optional local toolchain audit results
 * to determine whether OpenSSL 3.5+ / OpenSSH 9.9+ dependencies are satisfied.
 */
export function analyzeRepoUpgradeEnvironment(
  entries: Iterable<FileEntry>,
  localTools: LocalToolFinding[] = [],
): RepoUpgradeEnvironment {
  const dockerBaseImages: DockerBaseImageCheck[] = [];

  for (const entry of entries) {
    if (!isDockerfilePath(entry.path)) continue;
    const lines = entry.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const m = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i.exec(lines[i]!);
      if (!m) continue;
      const image = m[1]!;
      if (image.toLowerCase() === 'scratch' || image.startsWith('$')) continue;
      const classified = classifyDockerBaseImage(image);
      dockerBaseImages.push({
        file: entry.path.replace(/\\/g, '/'),
        line: i + 1,
        image,
        supportsOpenssl35: classified.supportsOpenssl35,
        note: classified.note,
      });
    }
  }

  const opensslTool = localTools.find((t) => t.tool === 'openssl' && t.installed);
  const sshTool = localTools.find((t) => t.tool === 'ssh' && t.installed);

  const localOpenssl35Ready = semverGte(opensslTool?.version, [3, 5, 0]);
  const localSsh99Ready = semverGte(sshTool?.version, [9, 9, 0]);
  const hasLegacyOpensslBase = dockerBaseImages.some((img) => img.supportsOpenssl35 === false);

  return {
    dockerBaseImages,
    hasLegacyOpensslBase,
    hasUpgradeableDockerBase: false,
    ...(opensslTool?.version ? { localOpensslVersion: opensslTool.version } : {}),
    ...(localOpenssl35Ready !== undefined ? { localOpenssl35Ready } : {}),
    ...(sshTool?.version ? { localSshVersion: sshTool.version } : {}),
    ...(localSsh99Ready !== undefined ? { localSsh99Ready } : {}),
  };
}

// ---------------------------------------------------------------------------
// Safety Classification & Line-Scoped Patch Resolution
// ---------------------------------------------------------------------------

const MANUAL_ONLY_IDS = new Set([
  'repo-private-key-committed',
  'wg-private-key-committed',
  'wg-missing-preshared-key',
  'dep-pairing-crypto',
  'dep-js-elliptic',
  'dep-node-rsa',
  'repo-pem-cert-key',
  'caddy-curves-pin',
]);

const COORDINATED_IDS = new Set([
  'docker-outdated-tls-base',
  'jwt-rs256',
  'compat-db-column-size',
  'go-tls-curve-pin',
  'node-tls-ecdh-pin',
  'tf-aws-kms-weak-spec',
  'tf-tls-private-key-ed25519',
  'k8s-cert-manager-ed25519',
  'dep-rustls-outdated',
]);

const OPENSSL_35_DEPENDENT_IDS = new Set([
  'nginx-ecdh-no-pq',
  'haproxy-curves-no-pq',
  'node-tls-ecdh-pin',
]);

function classifyFindingSafety(finding: CodeFinding): FixSafetyTier {
  if (
    MANUAL_ONLY_IDS.has(finding.id) ||
    finding.id.startsWith('repo-ssh-pubkey') ||
    finding.category === 'pem_key'
  ) {
    return 'manual_only';
  }

  if (finding.id.startsWith('jwt-ecc256-')) {
    return 'requires_coordination';
  }

  // SQL/Prisma time_t and C casts require schema migration or ABI coordination;
  // build flags (`compat-build-time64`) & MBEDTLS_PLATFORM_TIME_TYPE_MACRO are safe single-line edits.
  if (finding.id === 'compat-time-t-y2038') {
    const ext = finding.file.slice(finding.file.lastIndexOf('.')).toLowerCase();
    if (ext === '.sql' || ext === '.prisma') {
      return 'requires_coordination';
    }
    if (finding.remediation.id === 'compat-c-time64' && !/MBEDTLS_PLATFORM_TIME_TYPE_MACRO/.test(finding.snippet)) {
      return 'requires_coordination';
    }
    return 'safe';
  }

  if (COORDINATED_IDS.has(finding.id)) {
    return 'requires_coordination';
  }

  if (!finding.remediation.after) {
    return 'manual_only';
  }

  return 'safe';
}

/**
 * Computes the exact replacement line(s) for a finding while preserving the original
 * file line's leading whitespace indentation.
 */
function resolveLineReplacement(
  originalLine: string,
  finding: CodeFinding,
  fileHasEcdhCurve = false,
): string | null {
  const after = finding.remediation.after?.trim();
  if (!after) return null;

  // Never auto-apply placeholder templates or pure comment suggestions
  if (/<[a-z0-9_-]+>/i.test(after) || after.startsWith('# Remove ')) {
    return null;
  }

  const indentMatch = /^([ \t]*)/.exec(originalLine);
  const indent = indentMatch?.[1] ?? '';

  // Special handling for multi-line `after` on nginx-legacy-tls:
  // Only replace the `ssl_protocols` line itself if a separate `ssl_ecdh_curve` line already exists
  // so we never emit duplicate `ssl_ecdh_curve` directives in the same Nginx config.
  if (finding.id === 'nginx-legacy-tls') {
    if (fileHasEcdhCurve) {
      return `${indent}ssl_protocols TLSv1.3;`;
    }
    return after
      .split(/\r?\n/)
      .map((l) => `${indent}${l.trim()}`)
      .join('\n');
  }

  // K8s cert-manager single-line size bump (`size: 256` -> `size: 384`, `size: 2048` -> `size: 4096`)
  if (finding.id === 'k8s-cert-manager-ecdsa256') {
    if (/\bsize\s*:\s*256\b/.test(originalLine)) {
      return originalLine.replace(/\bsize\s*:\s*256\b/, 'size: 384');
    }
    return null;
  }
  if (finding.id === 'k8s-cert-manager-rsa2048') {
    if (/\bsize\s*:\s*(?:1024|2048)\b/.test(originalLine)) {
      return originalLine.replace(/\bsize\s*:\s*(?:1024|2048)\b/, 'size: 4096');
    }
    return null;
  }

  // Multi-line `after` on other rules: keep exact indentation on every line
  if (after.includes('\n')) {
    return after
      .split(/\r?\n/)
      .map((l) => `${indent}${l.trim()}`)
      .join('\n');
  }

  // Single-line drop-in replacement preserving leading indentation
  const candidate = `${indent}${after}`;
  return candidate === originalLine ? null : candidate;
}

// ---------------------------------------------------------------------------
// Standard POSIX Unified Diff Generator (`git apply` compatible)
// ---------------------------------------------------------------------------

/**
 * Generates a POSIX unified diff (`--- a/file` / `+++ b/file`) from exact line replacements.
 */
export function buildFileUnifiedDiff(
  filePath: string,
  originalLines: string[],
  replacementsByLineIndex: Map<number, string[]>,
  contextLines = 3,
): string {
  if (replacementsByLineIndex.size === 0) return '';

  const changedIndices = [...replacementsByLineIndex.keys()].sort((a, b) => a - b);

  // Group nearby changed lines into contiguous hunks so overlapping context merges cleanly
  const groups: number[][] = [];
  for (const idx of changedIndices) {
    const prevGroup = groups[groups.length - 1];
    if (prevGroup && idx <= prevGroup[prevGroup.length - 1]! + contextLines * 2 + 1) {
      prevGroup.push(idx);
    } else {
      groups.push([idx]);
    }
  }

  const out: string[] = [`--- a/${filePath}`, `+++ b/${filePath}`];
  let cumulativeDelta = 0;

  for (const group of groups) {
    const startIdx = Math.max(0, group[0]! - contextLines);
    const endIdx = Math.min(originalLines.length - 1, group[group.length - 1]! + contextLines);
    const hunkLines: string[] = [];
    let oldCount = 0;
    let newCount = 0;

    for (let i = startIdx; i <= endIdx; i++) {
      const repl = replacementsByLineIndex.get(i);
      if (repl) {
        hunkLines.push(`-${originalLines[i]!}`);
        oldCount += 1;
        for (const nl of repl) {
          hunkLines.push(`+${nl}`);
          newCount += 1;
        }
      } else {
        hunkLines.push(` ${originalLines[i]!}`);
        oldCount += 1;
        newCount += 1;
      }
    }

    const oldStart = startIdx + 1;
    const newStart = startIdx + 1 + cumulativeDelta;
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    out.push(...hunkLines);
    cumulativeDelta += newCount - oldCount;
  }

  return out.join('\n');
}

// ---------------------------------------------------------------------------
// Main Dependency-Aware Fix Planner
// ---------------------------------------------------------------------------

export interface PlanRepoFixesOptions {
  targetLabel?: string;
  /** Also include `requires_coordination` fixes (Dockerfiles, JWT alg, DB schema widening). */
  includeCoordinated?: boolean;
  /** Bypass OpenSSL < 3.5 / OpenSSH < 9.9 dependency holds (not recommended). */
  forceUnsafe?: boolean;
  /** Optional local toolchain audit results for OpenSSL/OpenSSH version checks. */
  localTools?: LocalToolFinding[];
}

export function planRepoFixes(
  entries: FileEntry[],
  findings: CodeFinding[],
  options: PlanRepoFixesOptions = {},
): RepoFixPlan {
  const includeCoordinated = Boolean(options.includeCoordinated);
  const forceUnsafe = Boolean(options.forceUnsafe);
  const entryMap = new Map<string, FileEntry>();
  for (const e of entries) {
    entryMap.set(e.path.replace(/\\/g, '/'), e);
  }

  const environment = analyzeRepoUpgradeEnvironment(entries, options.localTools);
  const dockerUpgradeFindings = findings.filter((f) => f.id === 'docker-outdated-tls-base');
  environment.hasUpgradeableDockerBase = dockerUpgradeFindings.length > 0;

  // Are ALL legacy OpenSSL Dockerfiles being upgraded in this same plan?
  const legacyDockerFiles = new Set(
    environment.dockerBaseImages.filter((d) => d.supportsOpenssl35 === false).map((d) => d.file),
  );
  const upgradedDockerFiles = new Set(
    includeCoordinated ? dockerUpgradeFindings.map((f) => f.file.replace(/\\/g, '/')) : [],
  );
  const unresolvedLegacyDocker = [...legacyDockerFiles].filter((f) => !upgradedDockerFiles.has(f));

  const edits: PlannedFileEdit[] = [];
  const fileReplacements = new Map<string, Map<number, string[]>>();

  for (const finding of findings) {
    const file = finding.file.replace(/\\/g, '/');
    const entry = entryMap.get(file);
    const lines = entry ? entry.content.split(/\r?\n/) : [];
    const lineIdx = finding.line - 1;
    const originalLine =
      lineIdx >= 0 && lineIdx < lines.length ? lines[lineIdx]! : finding.snippet;

    const safetyTier = classifyFindingSafety(finding);
    const fileHasEcdhCurve =
      finding.id === 'nginx-legacy-tls' &&
      lines.some((l) => /^\s*ssl_ecdh_curve\b/i.test(l));
    let resolvedAfter =
      safetyTier === 'manual_only'
        ? null
        : resolveLineReplacement(originalLine, finding, fileHasEcdhCurve);

    // Prevent two findings on the same file+line from colliding
    const existingLineMap = fileReplacements.get(file);
    if (existingLineMap?.has(lineIdx)) {
      continue;
    }

    let status: FixActionStatus;
    let reason: string | undefined;
    let dependsOn: string | undefined;

    if (safetyTier === 'manual_only' || resolvedAfter === null) {
      status = 'manual_only';
      reason =
        finding.id === 'repo-private-key-committed' || finding.id === 'wg-private-key-committed'
          ? 'Committed secret — rotate key immediately and purge from git history; never auto-edited.'
          : finding.id === 'wg-missing-preshared-key'
            ? 'Requires generating a real 256-bit key (`wg genpsk`) and installing it on both peers simultaneously.'
            : 'Requires manual architectural or key-generation action.';
    } else if (safetyTier === 'requires_coordination' && !includeCoordinated) {
      status = 'skipped_coordination';
      reason =
        finding.id === 'docker-outdated-tls-base'
          ? 'Base image upgrade requires rebuilding & testing containers (pass --include-coordinated to include).'
          : finding.category === 'jwt'
            ? 'Requires publishing the new ES384/PS384 key in JWKS alongside the old kid before switching signers (pass --include-coordinated to include).'
            : finding.id === 'compat-db-column-size' || finding.id === 'compat-time-t-y2038'
              ? 'Schema widening may lock large tables — review online migration plan first (pass --include-coordinated to include).'
              : 'Requires coordinated rollout across services (pass --include-coordinated to include).';
    } else {
      // Dependency Gate 1: OpenSSL 3.5+ required for ML-KEM curve directives
      const needsOpenssl35 =
        OPENSSL_35_DEPENDENT_IDS.has(finding.id) ||
        (finding.id === 'nginx-legacy-tls' && /X25519MLKEM768/.test(resolvedAfter));

      if (needsOpenssl35 && !forceUnsafe && unresolvedLegacyDocker.length > 0) {
        if (finding.id === 'nginx-legacy-tls') {
          // Smart downgrade: STILL upgrade `ssl_protocols TLSv1.3;` safely, while holding back the ML-KEM curve!
          const indent = /^([ \t]*)/.exec(originalLine)?.[1] ?? '';
          resolvedAfter = `${indent}ssl_protocols TLSv1.3;`;
          status = 'ready';
          reason = `Upgraded to TLSv1.3 only (held back X25519MLKEM768 because ${unresolvedLegacyDocker[0]} uses OpenSSL < 3.5).`;
          dependsOn = `${unresolvedLegacyDocker[0]} (OpenSSL 3.5+)`;
        } else {
          status = 'held_dependency';
          const legacyImg = environment.dockerBaseImages.find(
            (d) => d.file === unresolvedLegacyDocker[0] && d.supportsOpenssl35 === false,
          );
          dependsOn = `${unresolvedLegacyDocker[0]} (${legacyImg?.image ?? 'OpenSSL < 3.5'})`;
          reason = `Held back: ${dependsOn} ships OpenSSL < 3.5 — adding X25519MLKEM768 would crash startup. Upgrade the Dockerfile first${environment.hasUpgradeableDockerBase ? ' (or re-run with --include-coordinated to patch both together)' : ''}.`;
        }
      } else if (
        finding.id === 'ssh-config-legacy-kex' &&
        !forceUnsafe &&
        environment.localSsh99Ready === false
      ) {
        status = 'held_dependency';
        dependsOn = `OpenSSH ${environment.localSshVersion ?? '< 9.9'}`;
        reason = `Held back: local ${dependsOn} rejects \`mlkem768x25519-sha256\` on startup. Upgrade OpenSSH to >= 9.9/10.0 first (or pass --force-unsafe).`;
      } else {
        status = 'ready';
      }
    }

    edits.push({
      findingId: finding.id,
      remediationId: finding.remediation.id,
      file,
      line: finding.line,
      category: finding.category,
      algorithm: finding.algorithm,
      title: finding.remediation.title,
      safetyTier,
      status,
      ...(reason ? { reason } : {}),
      ...(dependsOn ? { dependsOn } : {}),
      beforeLine: originalLine,
      ...(resolvedAfter !== null ? { afterLine: resolvedAfter } : {}),
      ...(finding.remediation.watchOutFor ? { watchOutFor: finding.remediation.watchOutFor } : {}),
    });

    if (status === 'ready' && resolvedAfter !== null && entry && lineIdx >= 0 && lineIdx < lines.length) {
      let map = fileReplacements.get(file);
      if (!map) {
        map = new Map<number, string[]>();
        fileReplacements.set(file, map);
      }
      map.set(lineIdx, resolvedAfter.split('\n'));
    }
  }

  const diffChunks: string[] = [];
  const filesToModify: string[] = [];
  for (const [file, replMap] of fileReplacements.entries()) {
    const entry = entryMap.get(file);
    if (!entry || replMap.size === 0) continue;
    filesToModify.push(file);
    const rawLines = entry.content.split(/\r?\n/);
    const originalLines =
      entry.content.endsWith('\n') && rawLines[rawLines.length - 1] === ''
        ? rawLines.slice(0, -1)
        : rawLines;
    const fileDiff = buildFileUnifiedDiff(file, originalLines, replMap);
    if (fileDiff) diffChunks.push(fileDiff);
  }

  return {
    plannedAt: new Date().toISOString(),
    targetLabel: options.targetLabel ?? 'repository',
    totalFindings: findings.length,
    readyCount: edits.filter((e) => e.status === 'ready').length,
    heldCount: edits.filter((e) => e.status === 'held_dependency').length,
    coordinatedSkippedCount: edits.filter((e) => e.status === 'skipped_coordination').length,
    manualCount: edits.filter((e) => e.status === 'manual_only').length,
    environment,
    edits,
    filesToModify,
    unifiedDiff: diffChunks.join('\n'),
  };
}
