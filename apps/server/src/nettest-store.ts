/**
 * Zero-PII Anonymous Network Measurement Aggregator Store.
 *
 * Strictly stores COUNTS ONLY keyed by:
 *   (day, country, browserFamily, browserMajor, test, outcome, latencyBucket)
 *
 * Hard privacy invariants:
 * - NEVER stores IP addresses, raw User-Agent strings, or sub-day timestamps.
 * - Rejects unknown keys in submissions and enforces a 4 KB max request body.
 * - Suppresses every bucket with n < 20 (k-anonymity) from public summaries.
 * - Optional periodic JSON snapshot to `NETTEST_STORE_PATH` (in-memory by default).
 */

import fs from 'node:fs';
import path from 'node:path';

export const NETTEST_MAX_BODY_BYTES = 4096;
export const NETTEST_K_ANONYMITY = 20;
const MAX_BUCKETS = 50_000;

export const ALLOWED_BROWSER_FAMILIES = new Set([
  'chrome',
  'edge',
  'firefox',
  'safari',
  'opera',
  'brave',
  'cli',
  'other',
] as const);

export type NettestBrowserFamily =
  | 'chrome'
  | 'edge'
  | 'firefox'
  | 'safari'
  | 'opera'
  | 'brave'
  | 'cli'
  | 'other';

export const ALLOWED_NETTEST_IDS = new Set([
  'pq_only',
  'control',
  'big_chain',
  'h3',
  'big_dns',
] as const);

export type NettestId = 'pq_only' | 'control' | 'big_chain' | 'h3' | 'big_dns';

export const ALLOWED_NETTEST_OUTCOMES = new Set([
  'ok',
  'failed_fast',
  'timed_out',
  'unsupported',
  'not_configured',
] as const);

export type NettestOutcome =
  | 'ok'
  | 'failed_fast'
  | 'timed_out'
  | 'unsupported'
  | 'not_configured';

export type LatencyBucket =
  | 'none'
  | '<50ms'
  | '50-150ms'
  | '150-500ms'
  | '500-1500ms'
  | '1500-6000ms'
  | '>=6000ms';

export interface NettestResultEntry {
  test: NettestId;
  outcome: NettestOutcome;
  latencyMs?: number | null;
}

export interface NettestSubmission {
  browserFamily: NettestBrowserFamily;
  browserMajor: number;
  results: NettestResultEntry[];
}

export interface NettestSummaryBucket {
  day: string;
  country: string;
  browserFamily: NettestBrowserFamily;
  browserMajor: number;
  test: NettestId;
  outcome: NettestOutcome;
  latencyBucket: LatencyBucket;
  count: number;
}

export interface NettestSummaryResponse {
  kThreshold: number;
  generatedDay: string;
  buckets: NettestSummaryBucket[];
}

export interface NettestStoreOptions {
  /** Optional path to persist periodic JSON count snapshots (defaults to `NETTEST_STORE_PATH`). */
  snapshotPath?: string | null;
  /** Snapshot flush interval in ms (default 60_000). */
  snapshotIntervalMs?: number;
  /** Optional clock override for deterministic tests. */
  now?: () => Date;
}

interface StoredBucketKey {
  day: string;
  country: string;
  browserFamily: NettestBrowserFamily;
  browserMajor: number;
  test: NettestId;
  outcome: NettestOutcome;
  latencyBucket: LatencyBucket;
}

const ALLOWED_TOP_LEVEL_KEYS = new Set(['browserFamily', 'browserMajor', 'results']);
const ALLOWED_RESULT_KEYS = new Set(['test', 'outcome', 'latencyMs']);

export function normalizeCountryHeader(raw: string | undefined): string {
  if (!raw) return 'zz';
  const trimmed = raw.trim().toLowerCase();
  if (!/^[a-z]{2}$/.test(trimmed)) return 'zz';
  // Cloudflare uses XX (unknown) and T1 (Tor) — map non-ISO codes to 'zz'
  if (trimmed === 'xx' || trimmed === 't1') return 'zz';
  return trimmed;
}

export function toLatencyBucket(
  latencyMs: number | null | undefined,
  outcome: NettestOutcome,
): LatencyBucket {
  if (
    latencyMs === null ||
    latencyMs === undefined ||
    !Number.isFinite(latencyMs) ||
    latencyMs < 0 ||
    outcome === 'not_configured' ||
    outcome === 'unsupported'
  ) {
    return 'none';
  }
  if (latencyMs < 50) return '<50ms';
  if (latencyMs < 150) return '50-150ms';
  if (latencyMs < 500) return '150-500ms';
  if (latencyMs < 1500) return '500-1500ms';
  if (latencyMs < 6000) return '1500-6000ms';
  return '>=6000ms';
}

export function validateNettestSubmission(
  raw: unknown,
): { ok: true; value: NettestSubmission } | { ok: false; error: string } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'Payload must be a JSON object.' };
  }

  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      return { ok: false, error: `Unexpected field '${key}' is not permitted.` };
    }
  }

  const familyRaw = obj.browserFamily;
  if (typeof familyRaw !== 'string' || !ALLOWED_BROWSER_FAMILIES.has(familyRaw as NettestBrowserFamily)) {
    return { ok: false, error: 'Invalid browserFamily.' };
  }

  const majorRaw = obj.browserMajor;
  if (
    typeof majorRaw !== 'number' ||
    !Number.isInteger(majorRaw) ||
    majorRaw < 0 ||
    majorRaw > 999
  ) {
    return { ok: false, error: 'browserMajor must be an integer between 0 and 999.' };
  }

  if (!Array.isArray(obj.results) || obj.results.length === 0 || obj.results.length > 10) {
    return { ok: false, error: 'results must be a non-empty array with at most 10 entries.' };
  }

  const seenTests = new Set<string>();
  const results: NettestResultEntry[] = [];

  for (const item of obj.results) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, error: 'Each result entry must be an object.' };
    }
    const rec = item as Record<string, unknown>;
    for (const key of Object.keys(rec)) {
      if (!ALLOWED_RESULT_KEYS.has(key)) {
        return { ok: false, error: `Unexpected result field '${key}' is not permitted.` };
      }
    }

    const test = rec.test;
    if (typeof test !== 'string' || !ALLOWED_NETTEST_IDS.has(test as NettestId)) {
      return { ok: false, error: 'Invalid test identifier.' };
    }
    if (seenTests.has(test)) {
      return { ok: false, error: `Duplicate test entry '${test}'.` };
    }
    seenTests.add(test);

    const outcome = rec.outcome;
    if (typeof outcome !== 'string' || !ALLOWED_NETTEST_OUTCOMES.has(outcome as NettestOutcome)) {
      return { ok: false, error: 'Invalid test outcome.' };
    }

    const latencyMs = rec.latencyMs;
    if (latencyMs !== undefined && latencyMs !== null) {
      if (typeof latencyMs !== 'number' || !Number.isFinite(latencyMs) || latencyMs < 0 || latencyMs > 60_000) {
        return { ok: false, error: 'latencyMs must be a finite number between 0 and 60000.' };
      }
    }

    results.push({
      test: test as NettestId,
      outcome: outcome as NettestOutcome,
      latencyMs: typeof latencyMs === 'number' ? latencyMs : null,
    });
  }

  return {
    ok: true,
    value: {
      browserFamily: familyRaw as NettestBrowserFamily,
      browserMajor: majorRaw,
      results,
    },
  };
}

function encodeBucketKey(k: StoredBucketKey): string {
  return `${k.day}|${k.country}|${k.browserFamily}|${k.browserMajor}|${k.test}|${k.outcome}|${k.latencyBucket}`;
}

function decodeBucketKey(encoded: string): StoredBucketKey | null {
  const parts = encoded.split('|');
  if (parts.length !== 7) return null;
  const [day, country, family, majorStr, test, outcome, latencyBucket] = parts;
  if (!day || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return null;
  if (!country || !/^[a-z]{2}$/.test(country)) return null;
  if (!family || !ALLOWED_BROWSER_FAMILIES.has(family as NettestBrowserFamily)) return null;
  const browserMajor = Number.parseInt(majorStr ?? '', 10);
  if (!Number.isInteger(browserMajor) || browserMajor < 0 || browserMajor > 999) return null;
  if (!test || !ALLOWED_NETTEST_IDS.has(test as NettestId)) return null;
  if (!outcome || !ALLOWED_NETTEST_OUTCOMES.has(outcome as NettestOutcome)) return null;
  if (!latencyBucket) return null;
  return {
    day,
    country,
    browserFamily: family as NettestBrowserFamily,
    browserMajor,
    test: test as NettestId,
    outcome: outcome as NettestOutcome,
    latencyBucket: latencyBucket as LatencyBucket,
  };
}

export class NettestAggregatorStore {
  private readonly counts = new Map<string, number>();
  private readonly snapshotPath: string | null;
  private readonly now: () => Date;
  private dirty = false;
  private flushTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: NettestStoreOptions = {}) {
    const envPath = process.env.NETTEST_STORE_PATH?.trim() || null;
    this.snapshotPath =
      options.snapshotPath !== undefined ? options.snapshotPath : envPath;
    this.now = options.now ?? (() => new Date());

    if (this.snapshotPath) {
      this.loadFromDisk();
      const interval = Math.max(5_000, options.snapshotIntervalMs ?? 60_000);
      this.flushTimer = setInterval(() => {
        if (this.dirty) {
          this.flushToDisk();
        }
      }, interval);
      this.flushTimer.unref?.();
    }
  }

  record(submission: NettestSubmission, cfCountryHeader?: string): number {
    const day = this.now().toISOString().slice(0, 10);
    const country = normalizeCountryHeader(cfCountryHeader);
    let recorded = 0;

    for (const item of submission.results) {
      if (item.outcome === 'not_configured') continue;
      const key = encodeBucketKey({
        day,
        country,
        browserFamily: submission.browserFamily,
        browserMajor: submission.browserMajor,
        test: item.test,
        outcome: item.outcome,
        latencyBucket: toLatencyBucket(item.latencyMs, item.outcome),
      });

      const prev = this.counts.get(key);
      if (prev === undefined && this.counts.size >= MAX_BUCKETS) {
        // Evict oldest key to keep memory strictly bounded
        const oldest = this.counts.keys().next().value;
        if (oldest !== undefined) this.counts.delete(oldest);
      }
      this.counts.set(key, (prev ?? 0) + 1);
      recorded += 1;
      this.dirty = true;
    }

    return recorded;
  }

  getSummary(minCount = NETTEST_K_ANONYMITY): NettestSummaryResponse {
    const threshold = Math.max(1, Math.floor(minCount));
    const buckets: NettestSummaryBucket[] = [];

    for (const [encoded, count] of this.counts.entries()) {
      if (count < threshold) continue;
      const decoded = decodeBucketKey(encoded);
      if (!decoded) continue;
      buckets.push({ ...decoded, count });
    }

    buckets.sort((a, b) => {
      if (a.day !== b.day) return b.day.localeCompare(a.day);
      if (a.count !== b.count) return b.count - a.count;
      return `${a.country}:${a.test}:${a.outcome}`.localeCompare(
        `${b.country}:${b.test}:${b.outcome}`,
      );
    });

    return {
      kThreshold: threshold,
      generatedDay: this.now().toISOString().slice(0, 10),
      buckets,
    };
  }

  /** Serializes raw count map (no PII) for inspection in tests or snapshots. */
  exportRawCounts(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const [k, v] of this.counts.entries()) {
      out[k] = v;
    }
    return out;
  }

  flushToDisk(): void {
    if (!this.snapshotPath) return;
    try {
      const abs = path.resolve(this.snapshotPath);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      const tmp = `${abs}.tmp.${process.pid}`;
      const payload = JSON.stringify(
        {
          version: 1,
          updatedDay: this.now().toISOString().slice(0, 10),
          counts: this.exportRawCounts(),
        },
        null,
        2,
      );
      fs.writeFileSync(tmp, `${payload}\n`, 'utf8');
      fs.renameSync(tmp, abs);
      this.dirty = false;
    } catch {
      // Never crash request handling on snapshot write error.
    }
  }

  private loadFromDisk(): void {
    if (!this.snapshotPath) return;
    try {
      const abs = path.resolve(this.snapshotPath);
      if (!fs.existsSync(abs)) return;
      const parsed = JSON.parse(fs.readFileSync(abs, 'utf8')) as {
        version?: number;
        counts?: Record<string, unknown>;
      };
      if (!parsed || parsed.version !== 1 || !parsed.counts || typeof parsed.counts !== 'object') {
        return;
      }
      for (const [k, v] of Object.entries(parsed.counts)) {
        if (typeof v !== 'number' || !Number.isInteger(v) || v <= 0) continue;
        if (!decodeBucketKey(k)) continue;
        if (this.counts.size >= MAX_BUCKETS) break;
        this.counts.set(k, v);
      }
    } catch {
      // Ignore corrupt/missing snapshot file and start clean.
    }
  }

  dispose(): void {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.dirty && this.snapshotPath) {
      this.flushToDisk();
    }
  }
}
