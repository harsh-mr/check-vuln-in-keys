import type { LocalAndRepoAudit } from '@quantafeed/core';

export const SYNC_CODE_REGEX = /^[A-Z0-9-]{4,16}$/;
export const SYNC_TTL_MS = 30 * 60 * 1000;
export const SYNC_MAX_ENTRIES = 200;
export const SYNC_MAX_PAYLOAD_BYTES = 5 * 1024 * 1024;

const PRIVATE_KEY_MARKER_RE = /-----BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY-----/i;

export interface SyncRecord {
  code: string;
  audit: LocalAndRepoAudit;
  createdAt: number;
  expiresAt: number;
}

export type SyncListener = (audit: LocalAndRepoAudit) => void;

export function isValidSyncCode(code: string): boolean {
  return SYNC_CODE_REGEX.test(code);
}

export function validateSyncAuditPayload(
  raw: unknown,
  rawText?: string,
): { ok: true; audit: LocalAndRepoAudit } | { ok: false; error: string } {
  if (rawText !== undefined) {
    if (Buffer.byteLength(rawText, 'utf8') > SYNC_MAX_PAYLOAD_BYTES) {
      return { ok: false, error: 'Sync payload exceeds 5 MB safety limit.' };
    }
    if (PRIVATE_KEY_MARKER_RE.test(rawText)) {
      return {
        ok: false,
        error: 'Private key material detected and rejected. Never transmit private keys.',
      };
    }
  }

  if (!raw || typeof raw !== 'object') {
    return { ok: false, error: 'Request body must be a JSON object.' };
  }

  const candidate =
    'audit' in raw &&
    raw.audit &&
    typeof raw.audit === 'object' &&
    !Array.isArray(raw.audit)
      ? (raw.audit as Record<string, unknown>)
      : (raw as Record<string, unknown>);

  if (
    typeof candidate.scannedAt !== 'string' ||
    typeof candidate.targetLabel !== 'string' ||
    !Array.isArray(candidate.tools) ||
    !Array.isArray(candidate.sshKeys) ||
    !Array.isArray(candidate.codeFindings) ||
    typeof candidate.verdict !== 'string'
  ) {
    return {
      ok: false,
      error:
        'Invalid LocalAndRepoAudit payload. Expected scannedAt, targetLabel, tools[], sshKeys[], codeFindings[], and verdict.',
    };
  }

  if (rawText === undefined) {
    const serialized = JSON.stringify(candidate);
    if (Buffer.byteLength(serialized, 'utf8') > SYNC_MAX_PAYLOAD_BYTES) {
      return { ok: false, error: 'Sync payload exceeds 5 MB safety limit.' };
    }
    if (PRIVATE_KEY_MARKER_RE.test(serialized)) {
      return {
        ok: false,
        error: 'Private key material detected and rejected. Never transmit private keys.',
      };
    }
  }

  return { ok: true, audit: candidate as unknown as LocalAndRepoAudit };
}

/**
 * Pure in-memory ephemeral CLI-to-Browser sync bridge.
 * Zero disk persistence. Enforces 30-minute TTL, write-once session codes, and 200-entry hard ceiling.
 */
export class SyncStore {
  private readonly entries = new Map<string, SyncRecord>();
  private readonly listeners = new Map<string, Set<SyncListener>>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;

  constructor(ttlMs = SYNC_TTL_MS, maxEntries = SYNC_MAX_ENTRIES) {
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
  }

  /**
   * Stores an audit only if `code` is unused (or expired). Prevents one client from
   * overwriting another user's active sync session.
   */
  trySet(
    code: string,
    audit: LocalAndRepoAudit,
    now = Date.now(),
  ): { ok: true; record: SyncRecord } | { ok: false; reason: 'already_exists' } {
    this.pruneExpired(now);
    const existing = this.entries.get(code);
    if (existing && now <= existing.expiresAt) {
      return { ok: false, reason: 'already_exists' };
    }
    return { ok: true, record: this.set(code, audit, now) };
  }

  set(code: string, audit: LocalAndRepoAudit, now = Date.now()): SyncRecord {
    this.pruneExpired(now);

    if (this.entries.has(code)) {
      // Refresh insertion order so recently updated entries stay warm.
      this.entries.delete(code);
    } else if (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }

    const record: SyncRecord = {
      code,
      audit,
      createdAt: now,
      expiresAt: now + this.ttlMs,
    };
    this.entries.set(code, record);

    const subs = this.listeners.get(code);
    if (subs && subs.size > 0) {
      for (const listener of [...subs]) {
        try {
          listener(audit);
        } catch {
          // Ignore broken SSE stream callbacks; cleanup runs on abort.
        }
      }
    }

    return record;
  }

  get(code: string, now = Date.now()): LocalAndRepoAudit | undefined {
    const record = this.entries.get(code);
    if (!record) return undefined;
    if (now > record.expiresAt) {
      this.entries.delete(code);
      return undefined;
    }
    return record.audit;
  }

  subscribe(code: string, listener: SyncListener): () => void {
    let subs = this.listeners.get(code);
    if (!subs) {
      subs = new Set();
      this.listeners.set(code, subs);
    }
    subs.add(listener);

    return () => {
      const current = this.listeners.get(code);
      if (!current) return;
      current.delete(listener);
      if (current.size === 0) {
        this.listeners.delete(code);
      }
    };
  }

  pruneExpired(now = Date.now()): number {
    let removed = 0;
    for (const [code, record] of this.entries) {
      if (now > record.expiresAt) {
        this.entries.delete(code);
        removed += 1;
      }
    }
    return removed;
  }

  size(now = Date.now()): number {
    this.pruneExpired(now);
    return this.entries.size;
  }
}
