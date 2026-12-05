import type {
  CompareReport,
  DkimCutoverVerifyResult,
  ExposureReport,
  GithubUserKeysResult,
  JwksRolloverVerifyResult,
  LeaderboardEntry,
  LocalAndRepoAudit,
  ScanEvent,
  TlsCutoverVerifyResult,
} from '@quantafeed/core/browser';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const body = (await res.json()) as { error?: string; message?: string };
      if (body.error) msg = body.error;
      else if (body.message) msg = body.message;
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}

export function streamDomainScan(
  domain: string,
  demo: boolean,
  callbacks: {
    onEvent: (event: ScanEvent) => void;
    onError: (message: string) => void;
  },
): () => void {
  const qs = new URLSearchParams({ domain, demo: demo ? '1' : '0' });
  const es = new EventSource(`/api/scan/domain?${qs.toString()}`);
  let finished = false;
  let receivedAnyEvent = false;
  const fallbackAbort = new AbortController();

  const handleScan = (raw: string) => {
    try {
      const parsed = JSON.parse(raw) as ScanEvent;
      receivedAnyEvent = true;
      if (parsed.type === 'complete' || parsed.type === 'error') {
        finished = true;
        es.close();
      }
      callbacks.onEvent(parsed);
    } catch {
      // ignore malformed event chunk
    }
  };

  es.addEventListener('scan', (e) => {
    handleScan((e as MessageEvent<string>).data);
  });

  es.onmessage = (e) => {
    handleScan(e.data as string);
  };

  es.onerror = () => {
    if (finished) return;
    es.close();
    // If SSE was blocked by a proxy before delivering events, seamlessly fall back to JSON fetch
    if (!receivedAnyEvent) {
      const jsonQs = new URLSearchParams({ domain, demo: demo ? '1' : '0', format: 'json' });
      void fetchJson<ExposureReport>(`/api/scan/domain?${jsonQs.toString()}`, {
        signal: fallbackAbort.signal,
      })
        .then((report) => {
          if (finished) return;
          finished = true;
          callbacks.onEvent({ type: 'complete', report });
        })
        .catch((err) => {
          if (finished) return;
          finished = true;
          callbacks.onError(
            err instanceof Error
              ? err.message
              : 'Scanner stream disconnected. Ensure the quantafeed API server is running on port 3001.',
          );
        });
      return;
    }
    finished = true;
    callbacks.onError(
      'Scanner stream disconnected before completion. Click Re-Scan to retry.',
    );
  };

  return () => {
    finished = true;
    fallbackAbort.abort();
    es.close();
  };
}

export async function fetchDemoReport(
  id: 'acme' | 'cloudflare' | 'gov-cnsa',
): Promise<ExposureReport> {
  return fetchJson<ExposureReport>(`/api/demo/${encodeURIComponent(id)}`);
}

export function normalizeGithubUsername(raw: string): string {
  return raw
    .trim()
    .replace(/^@/, '')
    .replace(/^(?:https?:\/\/)?(?:www\.)?github\.com\//i, '')
    .split(/[?#]/)[0]!
    .split('/')[0]!
    .replace(/\.keys$/i, '')
    .trim();
}

export function normalizeGithubRepo(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/^(?:https?:\/\/)?(?:www\.)?github\.com\//i, '')
    .split(/[?#]/)[0]!
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '');
  const parts = cleaned.split('/').filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0]}/${parts[1]!.replace(/\.git$/i, '')}`;
  }
  return cleaned;
}

export async function fetchGithubUserKeys(username: string): Promise<GithubUserKeysResult> {
  const cleaned = normalizeGithubUsername(username);
  return fetchJson<GithubUserKeysResult>(
    `/api/scan/github-user?user=${encodeURIComponent(cleaned)}`,
  );
}

export async function fetchGithubRepoAudit(repo: string): Promise<LocalAndRepoAudit> {
  const cleaned = normalizeGithubRepo(repo);
  return fetchJson<LocalAndRepoAudit>(
    `/api/scan/github-repo?repo=${encodeURIComponent(cleaned)}`,
  );
}

export async function fetchCompare(domainA: string, domainB: string): Promise<CompareReport> {
  const qs = new URLSearchParams({ a: domainA.trim(), b: domainB.trim() });
  return fetchJson<CompareReport>(`/api/compare?${qs.toString()}`);
}

export async function fetchLeaderboard(): Promise<LeaderboardEntry[]> {
  const data = await fetchJson<{ entries: LeaderboardEntry[] }>('/api/leaderboard');
  return data.entries;
}

export async function fetchLocalPreload(): Promise<LocalAndRepoAudit | null> {
  try {
    const data = await fetchJson<{ audit: LocalAndRepoAudit | null }>('/api/local-preload');
    return data.audit ?? null;
  } catch {
    return null;
  }
}

export function generateSyncCode(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const pick = (n: number) => {
    const out: string[] = [];
    const buf = new Uint8Array(n);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
      crypto.getRandomValues(buf);
    } else {
      for (let i = 0; i < n; i++) buf[i] = Math.floor(Math.random() * 256);
    }
    for (let i = 0; i < n; i++) {
      out.push(chars[buf[i]! % chars.length]!);
    }
    return out.join('');
  };
  return `PQ-${pick(4)}-${pick(4)}`;
}

export function subscribeSyncStream(
  code: string,
  onSynced: (audit: LocalAndRepoAudit) => void,
  onError?: (message: string) => void,
): () => void {
  const es = new EventSource(`/api/sync/${encodeURIComponent(code)}/stream`);
  let done = false;

  const handlePayload = (raw: string) => {
    try {
      const parsed = JSON.parse(raw) as { type?: string; audit?: LocalAndRepoAudit };
      if (parsed.audit) {
        done = true;
        es.close();
        onSynced(parsed.audit);
      }
    } catch {
      // ignore ping or non-json frames
    }
  };

  es.addEventListener('synced', (e) => handlePayload((e as MessageEvent<string>).data));
  es.addEventListener('sync', (e) => handlePayload((e as MessageEvent<string>).data));
  es.onmessage = (e) => handlePayload(e.data as string);

  es.onerror = () => {
    if (!done && onError) {
      onError('Waiting for backend sync bridge (/api/sync)...');
    }
  };

  return () => {
    done = true;
    es.close();
  };
}

export async function fetchVerifyTls(
  staging: string,
  prod?: string,
  demo = false,
): Promise<TlsCutoverVerifyResult> {
  const qs = new URLSearchParams();
  if (demo) {
    qs.set('demo', '1');
  } else {
    qs.set('staging', staging.trim());
    if (prod?.trim()) qs.set('prod', prod.trim());
  }
  return fetchJson<TlsCutoverVerifyResult>(`/api/verify/tls?${qs.toString()}`);
}

export async function fetchVerifyDkim(
  domain: string,
  selector: string,
  expectedSha256?: string,
  demo = false,
): Promise<DkimCutoverVerifyResult> {
  const qs = new URLSearchParams();
  if (demo) {
    qs.set('demo', '1');
  } else {
    qs.set('domain', domain.trim());
    qs.set('selector', selector.trim());
    if (expectedSha256?.trim()) qs.set('expectedSha256', expectedSha256.trim());
  }
  return fetchJson<DkimCutoverVerifyResult>(`/api/verify/dkim?${qs.toString()}`);
}

export async function fetchVerifyJwks(
  target: string,
  oldKid?: string,
  newKid?: string,
  demo = false,
): Promise<JwksRolloverVerifyResult> {
  const qs = new URLSearchParams();
  if (demo) {
    qs.set('demo', '1');
  } else {
    qs.set('target', target.trim());
    if (oldKid?.trim()) qs.set('oldKid', oldKid.trim());
    if (newKid?.trim()) qs.set('newKid', newKid.trim());
  }
  return fetchJson<JwksRolloverVerifyResult>(`/api/verify/jwks?${qs.toString()}`);
}

