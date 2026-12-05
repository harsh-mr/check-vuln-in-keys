/**
 * Zero-Install Public GitHub Repository Tarball Scanner.
 *
 * Fetches `https://codeload.github.com/<owner>/<repo>/tar.gz/HEAD` directly
 * (bypassing the 60 req/hr unauthenticated GitHub REST API rate limit),
 * enforces a strict 5 MB compressed download cap and 8s timeout, parses
 * POSIX/ustar TAR headers in pure TS, and runs the exact `repo-rules.ts`
 * ruleset over up to 200 text/config files.
 */

import * as zlib from 'node:zlib';
import type { LocalAndRepoAudit } from '../types.js';
import {
  isConventionalSshPrivateKeyName,
  redactPrivateKeyBlocks,
  scanFileEntries,
  shouldScanPath,
  type FileEntry,
} from './repo-rules.js';
import { aggregateLocalVerdict } from './repo-scanner.js';

const MAX_COMPRESSED_BYTES = 5 * 1024 * 1024; // 5 MB compressed cap
const MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024; // 32 MB gzip-bomb guard
const FETCH_TIMEOUT_MS = 8000;
const DEFAULT_MAX_TAR_FILES = 200;
const DEFAULT_MAX_FILE_BYTES = 256 * 1024;

const REPO_SPEC_STRICT_RE = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/;
const PRIVATE_KEY_HEADER_RE =
  /^\s*-----BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY(?:\s+BLOCK)?-----/im;

export function parseGithubRepoSpec(repoSpec: string): {
  owner: string;
  repo: string;
  normalized: string;
} {
  let cleaned = repoSpec.trim();
  cleaned = cleaned.replace(/^https?:\/\/(?:www\.)?github\.com\//i, '');
  cleaned = cleaned.replace(/^(?:www\.)?github\.com\//i, '');
  cleaned = cleaned.replace(/^\/+/, '');

  const segments = cleaned.split('/').filter(Boolean);
  if (segments.length < 2) {
    throw new Error(
      `Invalid GitHub repository "${repoSpec}". Expected "owner/repo" or "https://github.com/owner/repo".`,
    );
  }

  const owner = segments[0]!;
  const repo = segments[1]!.replace(/\.git$/i, '');
  const normalized = `${owner}/${repo}`;

  if (
    !REPO_SPEC_STRICT_RE.test(normalized) ||
    owner === '.' ||
    owner === '..' ||
    repo === '.' ||
    repo === '..'
  ) {
    throw new Error(
      `Invalid GitHub repository "${repoSpec}". Owner and repo must match [a-zA-Z0-9_.-].`,
    );
  }

  return { owner, repo, normalized };
}

function readAsciiZ(buf: Uint8Array, start: number, len: number): string {
  let end = start;
  const max = Math.min(buf.length, start + len);
  while (end < max && buf[end] !== 0) end++;
  return Buffer.from(buf.subarray(start, end)).toString('utf8');
}

function parseTarSize(buf: Uint8Array, offset: number): number {
  const first = buf[offset]!;
  // GNU base-256 binary encoding when high bit is set
  if ((first & 0x80) !== 0) {
    let val = 0;
    for (let i = 1; i < 12; i++) {
      val = val * 256 + buf[offset + i]!;
    }
    return val;
  }
  const raw = readAsciiZ(buf, offset, 12).trim();
  if (!raw) return 0;
  const parsed = Number.parseInt(raw, 8);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}

function parsePaxPath(paxBytes: Uint8Array): string | null {
  const text = Buffer.from(paxBytes).toString('utf8');
  const m = /\d+\s+path=([^\n]+)\n/.exec(text);
  return m?.[1] ?? null;
}

function isZeroBlock(buf: Uint8Array, offset: number): boolean {
  const end = Math.min(buf.length, offset + 512);
  for (let i = offset; i < end; i++) {
    if (buf[i] !== 0) return false;
  }
  return true;
}

function hasNullByte(buf: Uint8Array, len: number): boolean {
  const limit = Math.min(buf.length, len);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function stripTopArchiveDir(rawPath: string): string {
  const clean = rawPath.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
  const slashIdx = clean.indexOf('/');
  return slashIdx === -1 ? clean : clean.slice(slashIdx + 1);
}

/**
 * Pure-TS POSIX / ustar TAR archive reader returning extracted text entries plus
 * whether additional scannable files were skipped due to the `maxFiles` cap.
 */
export function extractTarTextEntriesWithStats(
  tarBytes: Uint8Array,
  options?: { maxFiles?: number; maxFileBytes?: number; stripTopDir?: boolean },
): { entries: FileEntry[]; truncated: boolean } {
  const maxFiles = options?.maxFiles ?? DEFAULT_MAX_TAR_FILES;
  const maxFileBytes = options?.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const stripTopDir = options?.stripTopDir ?? true;

  const entries: FileEntry[] = [];
  let truncated = false;
  let offset = 0;
  let pendingLongName: string | null = null;
  let pendingPaxPath: string | null = null;

  while (offset + 512 <= tarBytes.length) {
    if (isZeroBlock(tarBytes, offset)) {
      offset += 512;
      if (offset + 512 <= tarBytes.length && isZeroBlock(tarBytes, offset)) {
        break;
      }
      continue;
    }

    const nameField = readAsciiZ(tarBytes, offset, 100);
    const prefixField = readAsciiZ(tarBytes, offset + 345, 155);
    const size = parseTarSize(tarBytes, offset + 124);
    const typeFlag = tarBytes[offset + 156]!;

    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    const paddedSize = Math.ceil(size / 512) * 512;
    const nextOffset = dataStart + paddedSize;

    if (dataEnd > tarBytes.length) break;

    // GNU LongLink ('L' = 76)
    if (typeFlag === 76) {
      pendingLongName = readAsciiZ(tarBytes, dataStart, size);
      offset = nextOffset;
      continue;
    }

    // PAX extended header ('x' = 120)
    if (typeFlag === 120) {
      pendingPaxPath = parsePaxPath(tarBytes.subarray(dataStart, dataEnd));
      offset = nextOffset;
      continue;
    }

    // Regular file ('0' = 48 or '\0' = 0)
    const fullName =
      pendingPaxPath ??
      pendingLongName ??
      (prefixField ? `${prefixField}/${nameField}` : nameField);
    pendingLongName = null;
    pendingPaxPath = null;

    if ((typeFlag === 48 || typeFlag === 0) && size > 0 && size <= maxFileBytes) {
      const relPath = stripTopDir ? stripTopArchiveDir(fullName) : fullName;
      if (relPath && shouldScanPath(relPath)) {
        const baseName = relPath.split('/').pop() ?? '';
        const slice = tarBytes.subarray(dataStart, dataEnd);
        const isConventionalKey = isConventionalSshPrivateKeyName(baseName);
        if (isConventionalKey || !hasNullByte(slice, Math.min(slice.length, 512))) {
          if (entries.length >= maxFiles) {
            truncated = true;
            break;
          }
          if (isConventionalKey) {
            entries.push({
              path: relPath,
              content: '-----BEGIN PRIVATE KEY-----\n',
            });
          } else {
            const headText = Buffer.from(
              slice.subarray(0, Math.min(slice.length, 512)),
            ).toString('utf8');

            // Never retain private key body even from public tarballs
            if (PRIVATE_KEY_HEADER_RE.test(headText)) {
              entries.push({
                path: relPath,
                content: '-----BEGIN PRIVATE KEY-----\n',
              });
            } else {
              entries.push({
                path: relPath,
                content: redactPrivateKeyBlocks(Buffer.from(slice).toString('utf8')),
              });
            }
          }
        }
      }
    }

    offset = nextOffset;
  }

  return { entries, truncated };
}

/**
 * Pure-TS POSIX / ustar TAR archive reader extracting text/config `FileEntry` records.
 */
export function extractTarTextEntries(
  tarBytes: Uint8Array,
  options?: { maxFiles?: number; maxFileBytes?: number; stripTopDir?: boolean },
): FileEntry[] {
  return extractTarTextEntriesWithStats(tarBytes, options).entries;
}

async function fetchCappedBytes(url: string): Promise<Buffer> {
  const response = await fetch(url, {
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    redirect: 'follow',
    headers: {
      'User-Agent': 'quantafeed/0.1.0 (+https://github.com/harsh-mr/check-vuln-in-keys)',
      Accept: 'application/gzip, application/octet-stream, */*',
    },
  });

  if (response.status === 404) {
    throw new Error(
      'Repository not found or is private. For private repositories, clone locally and run `npx quantafeed-pqc-scan`.',
    );
  }
  if (!response.ok) {
    throw new Error(
      `Failed to fetch public repository tarball (HTTP ${response.status}).`,
    );
  }

  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > MAX_COMPRESSED_BYTES) {
      throw new Error(
        `Repository tarball exceeds the 5 MB compressed limit (${(declared / (1024 * 1024)).toFixed(1)} MB). Run \`npx quantafeed-pqc-scan\` locally instead.`,
      );
    }
  }

  if (!response.body) {
    const arr = new Uint8Array(await response.arrayBuffer());
    if (arr.byteLength > MAX_COMPRESSED_BYTES) {
      throw new Error(
        'Repository tarball exceeds the 5 MB compressed limit. Run `npx quantafeed-pqc-scan` locally instead.',
      );
    }
    return Buffer.from(arr);
  }

  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > MAX_COMPRESSED_BYTES) {
        await reader.cancel();
        throw new Error(
          'Repository tarball exceeds the 5 MB compressed limit. Clone locally and run `npx quantafeed-pqc-scan` instead.',
        );
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks, total);
}

export async function scanPublicGithubRepo(
  repoSpec: string,
): Promise<LocalAndRepoAudit> {
  const { owner, repo, normalized } = parseGithubRepoSpec(repoSpec);
  const tarballUrl = `https://codeload.github.com/${owner}/${repo}/tar.gz/HEAD`;

  const compressed = await fetchCappedBytes(tarballUrl);

  let tarBuffer: Buffer;
  try {
    tarBuffer = zlib.gunzipSync(compressed, {
      maxOutputLength: MAX_DECOMPRESSED_BYTES,
    });
  } catch (err) {
    throw new Error(
      `Failed to decompress repository archive for ${normalized}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const { entries, truncated } = extractTarTextEntriesWithStats(tarBuffer, {
    maxFiles: DEFAULT_MAX_TAR_FILES,
    maxFileBytes: DEFAULT_MAX_FILE_BYTES,
    stripTopDir: true,
  });

  const { findings, filesScanned } = scanFileEntries(entries);
  const verdict = aggregateLocalVerdict(
    findings.filter((f) => f.category !== 'compatibility').map((f) => f.verdict),
  );

  return {
    scannedAt: new Date().toISOString(),
    targetLabel: normalized,
    source: 'github_repo',
    privacyGuarantee:
      'Public repository tarball fetched read-only via codeload.github.com (no GitHub REST API token required; private key bytes are never echoed).',
    tools: [],
    sshKeys: [],
    codeFindings: findings,
    filesScanned,
    verdict,
    ...(truncated
      ? {
          partial: true,
          truncatedReason: `Reached the ${DEFAULT_MAX_TAR_FILES}-file remote tarball limit. Clone locally and run \`npx quantafeed-pqc-scan\` for full repository coverage.`,
        }
      : {}),
  };
}
