const VERDICT_COPY = {
  CNSA_2_READY: {
    pill: 'FUTURE-PROOF',
    plain: 'Quantum-Safe (Top Tier)',
    simpleExplain:
      'Your connection to this site uses top-tier quantum-resistant encryption. Even future quantum computers cannot decrypt recorded traffic later.',
  },
  RFC_10024_HYBRID: {
    pill: 'QUANTUM SAFE',
    plain: 'Protected Against Quantum Decryption',
    simpleExplain:
      'Safe to use — this site combines classic and modern quantum-resistant locks to protect your traffic against future decryption.',
  },
  CNSA_1_INTERIM: {
    pill: 'TEMP UPGRADE',
    plain: 'Stronger Classic Lock (Upgrade Pending)',
    simpleExplain:
      'Uses a stronger traditional lock approved as a short-term stopgap, though it has not enabled full quantum-safe encryption yet.',
  },
  PP_26_4956_EXPOSED: {
    pill: 'OLDER LOCK',
    plain: 'Uses Older Encryption',
    simpleExplain:
      'Not hacked right now — safe for normal browsing, but still relies on older 256-bit encryption that security agencies recommend upgrading.',
  },
  INCONCLUSIVE: {
    pill: 'UNVERIFIED',
    plain: 'Could Not Verify Encryption',
    simpleExplain:
      'The server timed out or blocked the check. This does not automatically mean the site is unsafe.',
  },
};

function isPqcSafe(verdict) {
  return verdict === 'CNSA_2_READY' || verdict === 'RFC_10024_HYBRID';
}

const els = {
  refreshBtn: document.getElementById('refreshBtn'),
  loadingState: document.getElementById('loadingState'),
  unsupportedState: document.getElementById('unsupportedState'),
  offlineState: document.getElementById('offlineState'),
  offlineHost: document.getElementById('offlineHost'),
  offlineMsg: document.getElementById('offlineMsg'),
  retryBtn: document.getElementById('retryBtn'),
  primaryCard: document.getElementById('primaryCard'),
  primaryHost: document.getElementById('primaryHost'),
  primaryBadge: document.getElementById('primaryBadge'),
  primaryPlainVerdict: document.getElementById('primaryPlainVerdict'),
  primarySummary: document.getElementById('primarySummary'),
  metricGroup: document.getElementById('metricGroup'),
  metricCdn: document.getElementById('metricCdn'),
  metricLatency: document.getElementById('metricLatency'),
  xrayCard: document.getElementById('xrayCard'),
  xrayCount: document.getElementById('xrayCount'),
  xraySummaryRow: document.getElementById('xraySummaryRow'),
  xrayMeterFill: document.getElementById('xrayMeterFill'),
  xrayList: document.getElementById('xrayList'),
  openFullReportBtn: document.getElementById('openFullReportBtn'),
  settingsToggle: document.getElementById('settingsToggle'),
  settingsPanel: document.getElementById('settingsPanel'),
  autoCheckInput: document.getElementById('autoCheckInput'),
  autoCheckHint: document.getElementById('autoCheckHint'),
  apiBaseInput: document.getElementById('apiBaseInput'),
  webBaseInput: document.getElementById('webBaseInput'),
  saveSettingsBtn: document.getElementById('saveSettingsBtn'),
  settingsSavedMsg: document.getElementById('settingsSavedMsg'),
};

let currentApexDomain = '';
let currentWebBase = 'https://www.quantafeed.com';

function hideAllSections() {
  els.loadingState.classList.add('hidden');
  els.unsupportedState.classList.add('hidden');
  els.offlineState.classList.add('hidden');
  els.primaryCard.classList.add('hidden');
  els.xrayCard.classList.add('hidden');
  els.openFullReportBtn.classList.add('hidden');
}

function applySettingsToForm(settings) {
  if (!settings) return;
  els.autoCheckInput.checked = Boolean(settings.autoCheck);
  els.autoCheckHint.textContent = settings.autoCheck
    ? 'Toolbar badge updates automatically on each site'
    : 'Check on click only — zero background probes';
  els.apiBaseInput.value = settings.apiBase || 'https://www.quantafeed.com';
  els.webBaseInput.value = settings.webBase || 'https://www.quantafeed.com';
  currentWebBase = (settings.webBase || 'https://www.quantafeed.com').replace(/\/+$/, '');
}

function renderPrimary(host, result) {
  const verdict = result.verdict || 'INCONCLUSIVE';
  const copy = VERDICT_COPY[verdict] || VERDICT_COPY.INCONCLUSIVE;

  els.primaryHost.textContent = host;
  els.primaryBadge.textContent = copy.pill;
  els.primaryBadge.className = `verdict-pill verdict-${verdict}`;
  els.primaryPlainVerdict.textContent = copy.plain;
  els.primarySummary.textContent = copy.simpleExplain || result.summary || '';

  els.metricGroup.textContent = result.negotiatedGroup || '—';
  els.metricCdn.textContent = result.cdnProvider || 'Direct / Origin';
  els.metricLatency.textContent =
    typeof result.latencyMs === 'number' ? `${result.latencyMs} ms` : '—';

  els.primaryCard.classList.remove('hidden');
}

function renderXrayEmpty() {
  els.xrayCount.textContent = '0';
  els.xraySummaryRow.textContent =
    'No background servers captured yet on this tab — reload the page once to capture every third-party host.';
  els.xrayMeterFill.style.width = '0%';
  els.xrayList.innerHTML = '';
  els.xrayCard.classList.remove('hidden');
}

function renderXrayResults(results) {
  const total = results.length;
  const safe = results.filter((r) => isPqcSafe(r.verdict)).length;
  const pct = total > 0 ? Math.round((safe / total) * 100) : 0;

  els.xrayCount.textContent = String(total);
  els.xraySummaryRow.textContent = `${safe} of ${total} background server${total === 1 ? '' : 's'} quantum-safe`;
  els.xrayMeterFill.style.width = `${pct}%`;
  els.xrayMeterFill.style.background =
    safe === total ? '#0B6B46' : safe > 0 ? '#0E6E78' : '#B42318';

  els.xrayList.innerHTML = '';
  for (const item of results) {
    const li = document.createElement('li');
    li.className = 'xray-row';

    const left = document.createElement('div');
    left.className = 'xray-host-wrap';

    const dot = document.createElement('span');
    dot.className = `status-dot dot-${item.verdict || 'INCONCLUSIVE'}`;
    dot.title = (VERDICT_COPY[item.verdict] || VERDICT_COPY.INCONCLUSIVE).plain;

    const hostSpan = document.createElement('span');
    hostSpan.className = 'xray-host';
    hostSpan.textContent = item.host;
    hostSpan.title = item.host;

    left.appendChild(dot);
    left.appendChild(hostSpan);

    const right = document.createElement('span');
    right.className = 'xray-group';
    right.textContent = item.negotiatedGroup || (item.error ? 'err' : '—');

    li.appendChild(left);
    li.appendChild(right);
    els.xrayList.appendChild(li);
  }

  els.xrayCard.classList.remove('hidden');
}

async function loadPopup(forceRefresh = false) {
  hideAllSections();
  els.loadingState.classList.remove('hidden');
  const res = await chrome.runtime.sendMessage({
    type: forceRefresh ? 'REFRESH_TAB' : 'GET_TAB_STATE',
  });
  els.loadingState.classList.add('hidden');

  if (!res || !res.ok) {
    els.offlineHost.textContent = 'Extension Error';
    els.offlineMsg.textContent = res?.error || 'Could not inspect current tab.';
    els.offlineState.classList.remove('hidden');
    return;
  }

  applySettingsToForm(res.settings);

  if (res.unsupported) {
    els.unsupportedState.classList.remove('hidden');
    return;
  }

  currentApexDomain = res.apexDomain || res.host;
  els.openFullReportBtn.classList.remove('hidden');

  if (!res.primaryResult) {
    els.offlineHost.textContent = res.host;
    els.offlineMsg.textContent =
      res.offlineError ||
      'Unable to reach https://www.quantafeed.com (or your custom API URL in Settings).';
    els.offlineState.classList.remove('hidden');
    return;
  }

  renderPrimary(res.host, res.primaryResult);

  const hosts = Array.isArray(res.thirdPartyHosts) ? res.thirdPartyHosts : [];
  if (hosts.length === 0) {
    renderXrayEmpty();
    return;
  }

  els.xrayCount.textContent = String(hosts.length);
  els.xraySummaryRow.textContent = `Probing ${hosts.length} observed background server${hosts.length === 1 ? '' : 's'}…`;
  els.xrayMeterFill.style.width = '0%';
  els.xrayList.innerHTML = '';
  els.xrayCard.classList.remove('hidden');

  const batch = await chrome.runtime.sendMessage({ type: 'CHECK_BATCH', hosts });
  if (batch && batch.ok && Array.isArray(batch.results)) {
    renderXrayResults(batch.results);
  } else {
    els.xraySummaryRow.textContent = 'Could not probe background servers.';
  }
}

els.refreshBtn.addEventListener('click', () => {
  void loadPopup(true);
});

els.retryBtn.addEventListener('click', () => {
  void loadPopup(true);
});

els.openFullReportBtn.addEventListener('click', () => {
  if (!currentApexDomain) return;
  const targetUrl = `${currentWebBase}/?domain=${encodeURIComponent(currentApexDomain)}`;
  void chrome.tabs.create({ url: targetUrl });
});

els.settingsToggle.addEventListener('click', () => {
  const hidden = els.settingsPanel.classList.toggle('hidden');
  els.settingsToggle.textContent = hidden ? 'Settings ▾' : 'Settings ▴';
});

els.autoCheckInput.addEventListener('change', () => {
  els.autoCheckHint.textContent = els.autoCheckInput.checked
    ? 'Toolbar badge updates automatically on each site'
    : 'Check on click only — zero background probes';
});

els.saveSettingsBtn.addEventListener('click', async () => {
  const res = await chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS',
    autoCheck: els.autoCheckInput.checked,
    apiBase: els.apiBaseInput.value.trim(),
    webBase: els.webBaseInput.value.trim(),
  });
  if (res && res.ok) {
    applySettingsToForm(res.settings);
    els.settingsSavedMsg.textContent = 'Saved';
    setTimeout(() => {
      els.settingsSavedMsg.textContent = '';
    }, 1600);
    void loadPopup(false);
  }
});

void loadPopup(false);
