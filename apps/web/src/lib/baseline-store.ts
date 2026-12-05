/**
 * Zero-Trust client-side baseline snapshot storage (public scan metadata only).
 *
 * Uses localStorage keyed by domain plus stateless `qf1.<base64url>` URL tokens
 * so Before/After proof survives browser reloads and server restarts with zero database.
 */

import {
  decodeBaselineToken,
  encodeBaselineToken,
  type BaselineSnapshot,
} from '@quantafeed/core/browser';

const STORAGE_PREFIX = 'quantafeed:baseline:v1:';

function storageKey(domain: string): string {
  return `${STORAGE_PREFIX}${domain.trim().toLowerCase()}`;
}

export function saveBaselineForDomain(snapshot: BaselineSnapshot): void {
  try {
    localStorage.setItem(storageKey(snapshot.domain), encodeBaselineToken(snapshot));
  } catch {
    // Ignore quota or private-mode storage errors
  }
}

export function loadBaselineForDomain(domain: string): BaselineSnapshot | null {
  try {
    const raw = localStorage.getItem(storageKey(domain));
    if (!raw) return null;
    return decodeBaselineToken(raw);
  } catch {
    return null;
  }
}

export function clearBaselineForDomain(domain: string): void {
  try {
    localStorage.removeItem(storageKey(domain));
  } catch {
    // Ignore storage errors
  }
}

export function readBaselineFromUrl(): BaselineSnapshot | null {
  try {
    const params = new URLSearchParams(window.location.search);
    const token = params.get('baseline');
    if (!token) return null;
    return decodeBaselineToken(token);
  } catch {
    return null;
  }
}

export function buildShareableBaselineUrl(snapshot: BaselineSnapshot, origin: string): string {
  const token = encodeBaselineToken(snapshot);
  const cleanOrigin = origin.replace(/\/+$/, '');
  return `${cleanOrigin}/report/${encodeURIComponent(snapshot.domain)}?baseline=${encodeURIComponent(token)}`;
}
