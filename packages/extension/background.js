/**
 * quantafeed MV3 Service Worker
 *
 * Privacy guarantee:
 * - Tracks hostnames ONLY (never URL paths, query strings, cookies, or headers).
 * - Respects user `autoCheck` setting (when disabled, only probes when popup is opened).
 * - Caches per-host results in memory + chrome.storage.session for 10 minutes.
 */

const DEFAULT_SETTINGS = {
  autoCheck: false,
  apiBase: 'https://www.quantafeed.com',
  webBase: 'https://www.quantafeed.com',
};

const CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_HOSTS_PER_TAB = 25;

const BADGE_MAP = {
  CNSA_2_READY: { text: 'PQ+', color: '#0B6B46' },
  RFC_10024_HYBRID: { text: 'PQ', color: '#0E6E78' },
  CNSA_1_INTERIM: { text: '384', color: '#9A5B00' },
  PP_26_4956_EXPOSED: { text: '256', color: '#B42318' },
  INCONCLUSIVE: { text: '?', color: '#475467' },
};

/** @type {Map<number, { primaryHost: string, thirdPartyHosts: Set<string> }>} */
const tabRegistry = new Map();

/** @type {Map<string, { result: any, expiresAt: number }>} */
const hostCache = new Map();

function isPublicHostname(host) {
  if (!host || typeof host !== 'string') return false;
  const h = host.toLowerCase().replace(/\.$/, '');
  if (!h.includes('.')) return false;
  if (
    h === 'localhost' ||
    h.endsWith('.local') ||
    h.endsWith('.localhost') ||
    h.endsWith('.internal') ||
    h.endsWith('.arpa')
  ) {
    return false;
  }
  // Reject raw IPv4 / IPv6 literals
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':')) return false;
  return true;
}

function extractHostname(urlString) {
  try {
    const u = new URL(urlString);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return null;
  }
}

/**
 * Simple effective apex extractor (handles common multi-part ccTLDs like .co.uk, .com.au).
 */
function extractApexDomain(hostname) {
  if (!hostname) return '';
  const parts = hostname.toLowerCase().replace(/\.$/, '').split('.');
  if (parts.length <= 2) return hostname;
  const lastTwo = parts.slice(-2).join('.');
  const multiTlds = new Set([
    'co.uk',
    'org.uk',
    'gov.uk',
    'ac.uk',
    'com.au',
    'net.au',
    'org.au',
    'co.jp',
    'ne.jp',
    'co.in',
    'com.br',
    'com.sg',
    'co.nz',
  ]);
  if (multiTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

async function getSettings() {
  const stored = await chrome.storage.local.get(DEFAULT_SETTINGS);
  return {
    autoCheck: Boolean(stored.autoCheck),
    apiBase: String(stored.apiBase || DEFAULT_SETTINGS.apiBase).replace(/\/+$/, ''),
    webBase: String(stored.webBase || DEFAULT_SETTINGS.webBase).replace(/\/+$/, ''),
  };
}

async function persistTabHosts(tabId) {
  const entry = tabRegistry.get(tabId);
  if (!entry) return;
  try {
    await chrome.storage.session.set({
      [`tab:${tabId}`]: {
        primaryHost: entry.primaryHost,
        thirdPartyHosts: Array.from(entry.thirdPartyHosts),
      },
    });
  } catch {
    // storage.session may be unavailable in older environments
  }
}

async function loadTabEntry(tabId) {
  let entry = tabRegistry.get(tabId);
  if (entry) return entry;
  try {
    const data = await chrome.storage.session.get(`tab:${tabId}`);
    const saved = data[`tab:${tabId}`];
    if (saved) {
      entry = {
        primaryHost: saved.primaryHost || '',
        thirdPartyHosts: new Set(Array.isArray(saved.thirdPartyHosts) ? saved.thirdPartyHosts : []),
      };
      tabRegistry.set(tabId, entry);
      return entry;
    }
  } catch {
    // ignore
  }
  entry = { primaryHost: '', thirdPartyHosts: new Set() };
  tabRegistry.set(tabId, entry);
  return entry;
}

async function getCachedHost(host) {
  const now = Date.now();
  const mem = hostCache.get(host);
  if (mem && mem.expiresAt > now) {
    return mem.result;
  }
  try {
    const key = `host:${host}`;
    const stored = await chrome.storage.session.get(key);
    const item = stored[key];
    if (item && item.expiresAt > now) {
      hostCache.set(host, item);
      return item.result;
    }
  } catch {
    // ignore
  }
  return null;
}

async function setCachedHost(host, result) {
  const item = { result, expiresAt: Date.now() + CACHE_TTL_MS };
  hostCache.set(host, item);
  try {
    await chrome.storage.session.set({ [`host:${host}`]: item });
  } catch {
    // ignore
  }
}

async function clearBadge(tabId) {
  try {
    await chrome.action.setBadgeText({ tabId, text: '' });
  } catch {
    // tab may already be closed
  }
}

async function setVerdictBadge(tabId, verdict) {
  const cfg = BADGE_MAP[verdict] || BADGE_MAP.INCONCLUSIVE;
  try {
    await chrome.action.setBadgeText({ tabId, text: cfg.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color });
    if (chrome.action.setBadgeTextColor) {
      await chrome.action.setBadgeTextColor({ tabId, color: '#FFFFFF' });
    }
  } catch {
    // tab closed
  }
}

async function setOfflineBadge(tabId) {
  try {
    await chrome.action.setBadgeText({ tabId, text: 'OFF' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#475467' });
    if (chrome.action.setBadgeTextColor) {
      await chrome.action.setBadgeTextColor({ tabId, color: '#FFFFFF' });
    }
  } catch {
    // tab closed
  }
}

async function probeQuickHost(host, apiBase, bypassCache = false) {
  if (!bypassCache) {
    const cached = await getCachedHost(host);
    if (cached) return { ok: true, result: cached };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const url = `${apiBase}/api/quick?host=${encodeURIComponent(host)}${bypassCache ? '&refresh=1' : ''}`;
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) {
      return { ok: false, error: `Scanner returned HTTP ${res.status}` };
    }
    const result = await res.json();
    await setCachedHost(host, result);
    return { ok: true, result };
  } catch (err) {
    return {
      ok: false,
      offline: true,
      error: err instanceof Error ? err.message : 'Unable to reach local quantafeed API',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function probeBatchHosts(hosts, apiBase) {
  const cleanHosts = Array.from(
    new Set(hosts.map((h) => String(h).toLowerCase()).filter(isPublicHostname)),
  ).slice(0, 15);

  if (cleanHosts.length === 0) {
    return { ok: true, results: [] };
  }

  const cachedMap = new Map();
  const missing = [];
  for (const h of cleanHosts) {
    const c = await getCachedHost(h);
    if (c) cachedMap.set(h, c);
    else missing.push(h);
  }

  if (missing.length > 0) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const res = await fetch(`${apiBase}/api/quick/batch`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hosts: missing }),
        signal: controller.signal,
      });
      if (!res.ok) {
        return { ok: false, error: `Batch probe failed (${res.status})` };
      }
      const data = await res.json();
      const list = Array.isArray(data.results) ? data.results : [];
      for (const item of list) {
        if (item && item.host) {
          const key = item.host.toLowerCase();
          cachedMap.set(key, item);
          await setCachedHost(key, item);
        }
      }
    } catch (err) {
      return {
        ok: false,
        offline: true,
        error: err instanceof Error ? err.message : 'Unable to reach quantafeed batch API',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  const ordered = cleanHosts
    .map((h) => cachedMap.get(h))
    .filter(Boolean);
  return { ok: true, results: ordered };
}

async function evaluateTabBadge(tabId, urlString) {
  const host = extractHostname(urlString);
  if (!host || !isPublicHostname(host)) {
    await clearBadge(tabId);
    return;
  }

  const settings = await getSettings();
  if (!settings.autoCheck) {
    await clearBadge(tabId);
    return;
  }

  const probe = await probeQuickHost(host, settings.apiBase, false);
  if (probe.ok && probe.result) {
    await setVerdictBadge(tabId, probe.result.verdict);
  } else if (probe.offline) {
    await setOfflineBadge(tabId);
  } else {
    await setVerdictBadge(tabId, 'INCONCLUSIVE');
  }
}

// Observe completed web requests: store HOSTNAMES ONLY (zero paths, query strings, headers)
chrome.webRequest.onCompleted.addListener(
  (details) => {
    if (details.tabId < 0) return;
    const reqHost = extractHostname(details.url);
    if (!reqHost || !isPublicHostname(reqHost)) return;

    let entry = tabRegistry.get(details.tabId);
    if (!entry) {
      entry = { primaryHost: '', thirdPartyHosts: new Set() };
      tabRegistry.set(details.tabId, entry);
    }

    if (details.type === 'main_frame') {
      if (entry.primaryHost !== reqHost) {
        entry.primaryHost = reqHost;
        entry.thirdPartyHosts = new Set();
        void persistTabHosts(details.tabId);
      }
      return;
    }

    if (reqHost === entry.primaryHost) return;
    if (entry.thirdPartyHosts.size >= MAX_HOSTS_PER_TAB) return;
    if (!entry.thirdPartyHosts.has(reqHost)) {
      entry.thirdPartyHosts.add(reqHost);
      void persistTabHosts(details.tabId);
    }
  },
  { urls: ['http://*/*', 'https://*/*'] },
);

// Reset third-party set on top-level navigation and refresh badge if autoCheck is on
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'loading' && changeInfo.url) {
    const nextHost = extractHostname(changeInfo.url) || '';
    const existing = tabRegistry.get(tabId);
    if (!existing || existing.primaryHost !== nextHost) {
      tabRegistry.set(tabId, { primaryHost: nextHost, thirdPartyHosts: new Set() });
      void persistTabHosts(tabId);
    }
  }
  if (changeInfo.status === 'complete' && tab.url) {
    void evaluateTabBadge(tabId, tab.url);
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab.url) {
      await evaluateTabBadge(tabId, tab.url);
    }
  } catch {
    // ignore
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabRegistry.delete(tabId);
  try {
    void chrome.storage.session.remove(`tab:${tabId}`);
  } catch {
    // ignore
  }
});

// Popup RPC Message Bridge
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || typeof msg.type !== 'string') return false;

  (async () => {
    try {
      const settings = await getSettings();

      if (msg.type === 'GET_TAB_STATE' || msg.type === 'REFRESH_TAB') {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || tab.id === undefined || !tab.url) {
          sendResponse({ ok: true, unsupported: true, settings });
          return;
        }
        const host = extractHostname(tab.url);
        if (!host || !isPublicHostname(host)) {
          sendResponse({ ok: true, unsupported: true, host: host || '', settings });
          return;
        }

        const entry = await loadTabEntry(tab.id);
        const thirdPartyHosts = Array.from(entry.thirdPartyHosts).filter((h) => h !== host);
        const bypass = msg.type === 'REFRESH_TAB';
        const probe = await probeQuickHost(host, settings.apiBase, bypass);

        if (probe.ok && probe.result) {
          await setVerdictBadge(tab.id, probe.result.verdict);
        } else if (probe.offline) {
          await setOfflineBadge(tab.id);
        }

        sendResponse({
          ok: true,
          unsupported: false,
          tabId: tab.id,
          host,
          apexDomain: extractApexDomain(host),
          primaryResult: probe.ok ? probe.result : null,
          offlineError: probe.ok ? null : probe.error || 'Scanner API unavailable',
          thirdPartyHosts,
          settings,
        });
        return;
      }

      if (msg.type === 'CHECK_BATCH') {
        const hosts = Array.isArray(msg.hosts) ? msg.hosts : [];
        const batch = await probeBatchHosts(hosts, settings.apiBase);
        sendResponse(batch);
        return;
      }

      if (msg.type === 'UPDATE_SETTINGS') {
        const sanitizeHttpUrl = (raw, fallback) => {
          if (typeof raw !== 'string' || !raw.trim()) return fallback;
          try {
            const parsed = new URL(raw.trim());
            if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return fallback;
            return parsed.origin + parsed.pathname.replace(/\/+$/, '');
          } catch {
            return fallback;
          }
        };
        const next = {
          autoCheck:
            typeof msg.autoCheck === 'boolean' ? msg.autoCheck : settings.autoCheck,
          apiBase: sanitizeHttpUrl(msg.apiBase, settings.apiBase),
          webBase: sanitizeHttpUrl(msg.webBase, settings.webBase),
        };
        await chrome.storage.local.set(next);

        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (tab && tab.id !== undefined && tab.url) {
          if (next.autoCheck) {
            await evaluateTabBadge(tab.id, tab.url);
          } else {
            await clearBadge(tab.id);
          }
        }
        sendResponse({ ok: true, settings: next });
        return;
      }

      sendResponse({ ok: false, error: 'Unknown message type' });
    } catch (err) {
      sendResponse({
        ok: false,
        error: err instanceof Error ? err.message : 'Extension background error',
      });
    }
  })();

  return true;
});
