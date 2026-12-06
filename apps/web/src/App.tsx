import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import { FolderGit2, ShieldCheck, Terminal } from 'lucide-react';
import {
  inspectPastedCrypto,
  type ExposureReport,
  type GithubUserKeysResult,
  type LocalAndRepoAudit,
  type PasteInspectionResult,
  type ScanEvent,
} from '@quantafeed/core/browser';
import {
  fetchDemoReport,
  fetchGithubRepoAudit,
  fetchGithubUserKeys,
  fetchLocalPreload,
  normalizeGithubRepo,
  normalizeGithubUsername,
  streamDomainScan,
} from './lib/api';
import type { PresetItem } from './lib/samples';
import { getCnsa2DaysRemaining, type LiveScanProgress } from './lib/verdict';
import { useAudience } from './lib/audience';
import { buildScanModel } from './lib/scan-model';
import {
  WEB_FIX_PAGES,
  WEB_FIX_PAGES_BY_SLUG,
  WEB_TOOL_PAGES,
  WEB_TOOL_PAGES_BY_SLUG,
} from './lib/seo-pages';
import { CdnIllusionReportView } from './components/CdnIllusionReportView';
import { CompareView } from './components/CompareView';
import { DomainReportView } from './components/DomainReportView';
import { DropOverlay } from './components/DropOverlay';
import { ExtensionModal } from './components/ExtensionModal';
import { FixArticleView } from './components/FixArticleView';
import { GithubUserView } from './components/GithubUserView';
import { HomeView } from './components/HomeView';
import { LeaderboardView } from './components/LeaderboardView';
import { LocalRepoPanel } from './components/LocalRepoPanel';
import { NetworkTestView } from './components/NetworkTestView';
import { NsaAdvisoryGuide } from './components/NsaAdvisoryGuide';
import { OmniInput, type OmniIntent } from './components/OmniInput';
import { PasteResultView } from './components/PasteResultView';
import { PreCutoverVerifyView, type VerifyTabId } from './components/PreCutoverVerifyView';
import { ScannerCompareView } from './components/ScannerCompareView';
import { Sidebar, type NavView, type ScanTab, type SidebarCounts } from './components/Sidebar';
import { SizeLimitsGuideView } from './components/SizeLimitsGuideView';
import { ToolLandingView } from './components/ToolLandingView';

function isLocalAuditJson(obj: unknown): obj is LocalAndRepoAudit {
  return (
    typeof obj === 'object' &&
    obj !== null &&
    Array.isArray((obj as LocalAndRepoAudit).tools) &&
    Array.isArray((obj as LocalAndRepoAudit).sshKeys) &&
    Array.isArray((obj as LocalAndRepoAudit).codeFindings)
  );
}

function isExposureReportJson(obj: unknown): obj is ExposureReport {
  return (
    typeof obj === 'object' &&
    obj !== null &&
    typeof (obj as ExposureReport).domain === 'string' &&
    typeof (obj as ExposureReport).apex === 'object' &&
    typeof (obj as ExposureReport).cdnIllusion === 'object'
  );
}

function normalizeHostDisplay(raw: string): string {
  return raw
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]!
    .split(':')[0]!
    .replace(/\.$/, '')
    .toLowerCase();
}

export function App() {
  const { isSimple } = useAudience();
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    try {
      return localStorage.getItem('quantafeed-theme') === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });

  const [view, setView] = useState<NavView>('home');
  const [activeToolSlug, setActiveToolSlug] = useState<string>('ssl-tls-checker');
  const [activeFixSlug, setActiveFixSlug] = useState<string>('enable-x25519mlkem768-nginx');
  const [scanTab, setScanTab] = useState<ScanTab>('overview');
  const [liveScan, setLiveScan] = useState<LiveScanProgress | null>(null);
  const [localAudit, setLocalAudit] = useState<LocalAndRepoAudit | null>(null);
  const [pasteResult, setPasteResult] = useState<PasteInspectionResult | null>(null);
  const [ghUser, setGhUser] = useState<{
    username: string;
    loading: boolean;
    result: GithubUserKeysResult | null;
    error: string | null;
  }>({ username: '', loading: false, result: null, error: null });
  const [ghRepoState, setGhRepoState] = useState<{
    repo: string;
    loading: boolean;
    audit: LocalAndRepoAudit | null;
    error: string | null;
  }>({ repo: '', loading: false, audit: null, error: null });
  const [compareSeed, setCompareSeed] = useState<{
    left: string;
    right: string;
    autoRun?: boolean;
  }>({
    left: 'acme.example',
    right: 'cloudflare.com',
    autoRun: true,
  });
  const [verifySeed, setVerifySeed] = useState<{
    tab: VerifyTabId;
    domain: string;
    prod: string;
    target: string;
  }>({
    tab: 'tls',
    domain: '',
    prod: '',
    target: '',
  });

  const [extModalOpen, setExtModalOpen] = useState(false);
  const [draggingJson, setDraggingJson] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [omniSeed, setOmniSeed] = useState('');

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const closeStreamRef = useRef<(() => void) | null>(null);
  const dragCounterRef = useRef(0);

  // Sync theme attribute, theme-color meta & localStorage
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', theme === 'dark' ? '#0E0E10' : '#F7F8FA');
    }
    try {
      localStorage.setItem('quantafeed-theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  // Dynamic SEO title, meta description, OG image, and canonical URL per active view
  useEffect(() => {
    const baseOrigin = 'https://www.quantafeed.com';
    let title = 'QuantaFeed — Free SSL/TLS, Post-Quantum (PQC), SSH, JWKS & CBOM Security Scanner';
    let description =
      'Free open-source SSL/TLS 1.3, Post-Quantum (X25519MLKEM768), CT subdomain, SSH, OIDC/JWKS, DNSSEC, MTA-STS, DKIM, and CycloneDX 1.6 CBOM scanner with copy-paste fixes and CLI.';
    let canonical = `${baseOrigin}/`;
    let ogImage = `${baseOrigin}/og-card-v2.png`;

    if (view === 'domain' && liveScan?.domain) {
      const enc = encodeURIComponent(liveScan.domain);
      title = `${liveScan.domain} Quantum Safety Report & Fix Playbook — QuantaFeed`;
      description = `Live Post-Quantum Cryptography (RFC 10024 TLS 1.3 ML-KEM) & NSA PP-26-4956 audit for ${liveScan.domain}: apex, subdomains, email, SaaS vendors, 0–100 score, and zero-downtime fixes.`;
      canonical = `${baseOrigin}/report/${enc}`;
      ogImage = `${baseOrigin}/og/${enc}.svg`;
    } else if (view === 'tool') {
      const toolSpec = WEB_TOOL_PAGES_BY_SLUG.get(activeToolSlug) ?? WEB_TOOL_PAGES[0]!;
      title = toolSpec.title;
      description = toolSpec.description;
      canonical = `${baseOrigin}${toolSpec.path}`;
    } else if (view === 'fix') {
      const fixSpec = WEB_FIX_PAGES_BY_SLUG.get(activeFixSlug) ?? WEB_FIX_PAGES[0]!;
      title = fixSpec.title;
      description = fixSpec.description;
      canonical = `${baseOrigin}${fixSpec.path}`;
    } else if (view === 'scanner_compare') {
      title = 'Best Free Post-Quantum Cryptography (PQC) & TLS Scanners Compared (2026) — QuantaFeed';
      description =
        'Side-by-side comparison of QuantaFeed vs. Qualys SSL Labs, SecurityHeaders, Ciphersound, DigiCert PQC Checker, QuReady, and QRAMM.';
      canonical = `${baseOrigin}/compare/pqc-scanners-2026`;
    } else if (view === 'cdn_report') {
      title = 'State of the CDN Illusion (Dec 2026): Live Post-Quantum Audit of 50 Top Tech & Gov Domains — QuantaFeed';
      description =
        'Live RFC 10024 TLS 1.3 audit of 50 major Tech, AI, Cloud, Finance & Gov domains comparing homepage CDN PQC protection against operational subdomains.';
      canonical = `${baseOrigin}/reports/state-of-the-cdn-illusion-2026`;
    } else if (view === 'compare') {
      title = `Compare ${compareSeed.left} vs ${compareSeed.right} Quantum Safety — QuantaFeed`;
      description = `Side-by-side Post-Quantum Cryptography & NSA PP-26-4956 comparison between ${compareSeed.left} and ${compareSeed.right}.`;
      canonical = `${baseOrigin}/compare/${encodeURIComponent(compareSeed.left)}-vs-${encodeURIComponent(compareSeed.right)}`;
    } else if (view === 'leaderboard') {
      title = 'Top Sites Post-Quantum & CDN Illusion Benchmarks — QuantaFeed';
      description =
        'Benchmark how major global sites handle RFC 10024 TLS 1.3 ML-KEM across their apex homepage, subdomains, and email infrastructure.';
      canonical = `${baseOrigin}/leaderboard`;
    } else if (view === 'guide') {
      title = 'Why Post-Quantum Encryption Matters — NSA PP-26-4956 Guide — QuantaFeed';
      description =
        'Plain-English and technical breakdown of NSA Advisory PP-26-4956 (Dec 2, 2026): flagged 256-bit ECC algorithms, six immediate upgrade actions, and 2027–2035 CNSA 2.0 deadlines.';
      canonical = `${baseOrigin}/guides/nsa-pp-26-4956-december-2026`;
    } else if (view === 'size_guide') {
      title = 'Will the Post-Quantum Fix Break Something? PQC Size Limits & Compatibility Guide — QuantaFeed';
      description =
        'Field guide to DNSSEC 1,232 B UDP MTU & TCP/53, DKIM split TXT reassembly, TLS IW10 first-burst & middlebox drops, ML-DSA JWT 4 KB cookie / 8 KB header limits, embedded buffers, DB columns, 32-bit time_t, and hardware caps.';
      canonical = `${baseOrigin}/guides/pqc-size-limits-what-breaks`;
    } else if (view === 'verify') {
      title = 'Safe to Switch? Zero-Trust PQC Pre-Cutover Verifiers (TLS, DKIM & JWKS) — QuantaFeed';
      description =
        'Verify your post-quantum upgrade BEFORE cutting over production: Staging vs. Prod TLS ML-KEM + classical fallback, DKIM 255-byte public-key splitter & live check, and JWKS zero-logout dual-key rollover.';
      canonical = `${baseOrigin}/verify`;
    } else if (view === 'network') {
      title = 'Test Your Network & Device for Post-Quantum Encryption (X25519MLKEM768 & HTTP/3) — QuantaFeed';
      description =
        'Test whether your browser, Wi-Fi, VPN, firewall, and device handle post-quantum TLS 1.3 (X25519MLKEM768), ~16 KB cert flights, HTTP/3 (QUIC), >1,232-byte DNSSEC, and local ML-KEM / ML-DSA crypto speed.';
      canonical = `${baseOrigin}/network`;
    } else if (view === 'github_user' && ghUser.username) {
      title = `@${ghUser.username} GitHub SSH Keys Quantum Audit — QuantaFeed`;
      canonical = `${baseOrigin}/?user=${encodeURIComponent(ghUser.username)}`;
    } else if (view === 'github_repo' && ghRepoState.repo) {
      title = `${ghRepoState.repo} Repository Post-Quantum Audit — QuantaFeed`;
      canonical = `${baseOrigin}/?repo=${encodeURIComponent(ghRepoState.repo)}`;
    }

    document.title = title;
    const setMeta = (selector: string, attr: 'content' | 'href', val: string) => {
      const el = document.querySelector(selector);
      if (el) el.setAttribute(attr, val);
    };
    setMeta('meta[name="description"]', 'content', description);
    setMeta('meta[property="og:title"]', 'content', title);
    setMeta('meta[property="og:description"]', 'content', description);
    setMeta('meta[property="og:url"]', 'content', canonical);
    setMeta('meta[property="og:image"]', 'content', ogImage);
    setMeta('meta[name="twitter:image"]', 'content', ogImage);
    setMeta('link[rel="canonical"]', 'href', canonical);
  }, [view, activeToolSlug, activeFixSlug, liveScan?.domain, compareSeed.left, compareSeed.right, ghUser.username, ghRepoState.repo]);

  useEffect(() => {
    return () => {
      closeStreamRef.current?.();
    };
  }, []);

  const stopActiveStream = useCallback(() => {
    closeStreamRef.current?.();
    closeStreamRef.current = null;
  }, []);

  const pushCleanPath = useCallback((nextPath: string) => {
    try {
      const target = new URL(nextPath, window.location.origin);
      if (target.pathname + target.search !== window.location.pathname + window.location.search) {
        window.history.pushState({}, '', target.pathname + target.search);
      }
    } catch {
      // ignore history errors
    }
  }, []);

  const updateUrlQuery = useCallback((params: Record<string, string | null>) => {
    try {
      const url = new URL(window.location.origin + '/');
      for (const [k, v] of Object.entries(params)) {
        if (v !== null) url.searchParams.set(k, v);
      }
      const next = url.pathname + url.search;
      if (next !== window.location.pathname + window.location.search) {
        window.history.pushState({}, '', next);
      }
    } catch {
      // ignore history errors
    }
  }, []);

  const startDomainScan = useCallback(
    (rawDomain: string, demo = false, initialTab: ScanTab = 'overview') => {
      stopActiveStream();
      setImportError(null);
      const domain = normalizeHostDisplay(rawDomain);
      if (!domain) return;

      setOmniSeed(domain);
      setScanTab(initialTab);
      setView('domain');
      if (demo) {
        updateUrlQuery({ domain, demo: '1' });
      } else {
        pushCleanPath(`/report/${encodeURIComponent(domain)}`);
      }

      const startedAt = new Date().toISOString();
      setLiveScan({
        domain,
        startedAt,
        streaming: true,
        telemetry: [{ message: `Opening RFC 10024 TLS 1.3 probe stream for ${domain}…`, ts: startedAt }],
        subdomains: [],
        saasVendors: [],
      });

      const close = streamDomainScan(domain, demo, {
        onEvent: (event: ScanEvent) => {
          setLiveScan((prev) => {
            if (!prev || prev.domain !== domain) return prev;
            switch (event.type) {
              case 'started':
                return { ...prev, startedAt: event.startedAt };
              case 'telemetry':
                return {
                  ...prev,
                  telemetry: [...prev.telemetry.slice(-40), { message: event.message, ts: event.ts }],
                };
              case 'apex':
                return { ...prev, apex: event.data };
              case 'email_dns':
                return { ...prev, emailDns: event.data };
              case 'subdomain':
                return {
                  ...prev,
                  subdomains: [
                    ...prev.subdomains.filter((s) => s.host !== event.data.host),
                    event.data,
                  ],
                };
              case 'saas_vendor':
                return {
                  ...prev,
                  saasVendors: [
                    ...prev.saasVendors.filter((v) => v.id !== event.data.id),
                    event.data,
                  ],
                };
              case 'identity':
                return { ...prev, identity: event.data };
              case 'complete':
                return {
                  ...prev,
                  streaming: false,
                  apex: event.report.apex,
                  subdomains: event.report.subdomains,
                  emailDns: event.report.emailDns,
                  saasVendors: event.report.saasVendors,
                  identity: event.report.identity,
                  report: event.report,
                };
              case 'error':
                return { ...prev, streaming: false, error: event.message };
              default:
                return prev;
            }
          });
        },
        onError: (message) => {
          setLiveScan((prev) => (prev ? { ...prev, streaming: false, error: message } : prev));
        },
      });
      closeStreamRef.current = close;
    },
    [stopActiveStream, updateUrlQuery],
  );

  const loadDemoAcme = useCallback(
    async (initialTab: ScanTab = 'overview') => {
      stopActiveStream();
      setImportError(null);
      setOmniSeed('acme.example');
      setScanTab(initialTab);
      setView('domain');
      updateUrlQuery({ domain: 'acme.example', demo: '1', repo: null, user: null, compare: null });

      const startedAt = new Date().toISOString();
      setLiveScan({
        domain: 'acme.example',
        startedAt,
        streaming: true,
        telemetry: [{ message: 'Loading Full-Stack Sample (acme.example)…', ts: startedAt }],
        subdomains: [],
        saasVendors: [],
      });

      try {
        const report = await fetchDemoReport('acme');
        setLiveScan({
          domain: report.domain,
          startedAt: report.scannedAt,
          streaming: false,
          telemetry: [],
          apex: report.apex,
          subdomains: report.subdomains,
          emailDns: report.emailDns,
          saasVendors: report.saasVendors,
          identity: report.identity,
          report,
        });
      } catch {
        startDomainScan('acme.example', true, initialTab);
      }
    },
    [stopActiveStream, startDomainScan, updateUrlQuery],
  );

  const runGithubUser = useCallback(
    async (raw: string) => {
      stopActiveStream();
      setImportError(null);
      const username = normalizeGithubUsername(raw);
      if (!username) return;
      setOmniSeed(`@${username}`);
      setView('github_user');
      updateUrlQuery({ user: username, domain: null, demo: null, repo: null, compare: null });
      setGhUser({ username, loading: true, result: null, error: null });
      try {
        const result = await fetchGithubUserKeys(username);
        setGhUser({ username, loading: false, result, error: null });
      } catch (err) {
        setGhUser({
          username,
          loading: false,
          result: null,
          error: err instanceof Error ? err.message : 'Unable to fetch GitHub user keys',
        });
      }
    },
    [stopActiveStream, updateUrlQuery],
  );

  const runGithubRepo = useCallback(
    async (raw: string) => {
      stopActiveStream();
      setImportError(null);
      const repo = normalizeGithubRepo(raw);
      if (!repo) return;
      setOmniSeed(repo);
      setView('github_repo');
      updateUrlQuery({ repo, domain: null, demo: null, user: null, compare: null });
      setGhRepoState({ repo, loading: true, audit: null, error: null });
      try {
        const audit = await fetchGithubRepoAudit(repo);
        setGhRepoState({ repo, loading: false, audit, error: null });
        setLocalAudit(audit);
      } catch (err) {
        setGhRepoState({
          repo,
          loading: false,
          audit: null,
          error: err instanceof Error ? err.message : 'Unable to scan GitHub repository',
        });
      }
    },
    [stopActiveStream, updateUrlQuery],
  );

  const runLocalPaste = useCallback(
    (raw: string) => {
      stopActiveStream();
      setImportError(null);
      const res = inspectPastedCrypto(raw);
      setPasteResult(res);
      setView('paste');
      updateUrlQuery({ domain: null, demo: null, repo: null, user: null, compare: null });
    },
    [stopActiveStream, updateUrlQuery],
  );

  const openCompare = useCallback(
    (left: string, right: string) => {
      stopActiveStream();
      setImportError(null);
      const cleanLeft = normalizeHostDisplay(left) || 'acme.example';
      const cleanRight = normalizeHostDisplay(right) || 'cloudflare.com';
      setCompareSeed({ left: cleanLeft, right: cleanRight, autoRun: true });
      setView('compare');
      pushCleanPath(`/compare/${encodeURIComponent(cleanLeft)}-vs-${encodeURIComponent(cleanRight)}`);
    },
    [stopActiveStream, pushCleanPath],
  );

  const applyLocationPath = useCallback(
    (pathname: string, search: string, pushHistory = false): boolean => {
      const cleanPath = pathname.replace(/\/+$/, '') || '/';
      if (pushHistory) {
        pushCleanPath(search ? `${cleanPath}${search}` : cleanPath);
      }

      if (cleanPath.startsWith('/tools/')) {
        const slug = cleanPath.slice('/tools/'.length).toLowerCase();
        const found = WEB_TOOL_PAGES_BY_SLUG.get(slug) ?? WEB_TOOL_PAGES[0]!;
        stopActiveStream();
        setActiveToolSlug(found.slug);
        setView('tool');
        window.scrollTo({ top: 0 });
        return true;
      }
      if (cleanPath.startsWith('/fix/')) {
        const slug = cleanPath.slice('/fix/'.length).toLowerCase();
        const found = WEB_FIX_PAGES_BY_SLUG.get(slug) ?? WEB_FIX_PAGES[0]!;
        stopActiveStream();
        setActiveFixSlug(found.slug);
        setView('fix');
        window.scrollTo({ top: 0 });
        return true;
      }
      if (cleanPath === '/compare/pqc-scanners-2026') {
        stopActiveStream();
        setView('scanner_compare');
        window.scrollTo({ top: 0 });
        return true;
      }
      if (cleanPath.startsWith('/compare/')) {
        const slug = cleanPath.slice('/compare/'.length);
        if (slug.includes('-vs-')) {
          const [a, b] = slug.split('-vs-');
          stopActiveStream();
          setCompareSeed({
            left: normalizeHostDisplay(decodeURIComponent(a || '')) || 'google.com',
            right: normalizeHostDisplay(decodeURIComponent(b || '')) || 'stripe.com',
            autoRun: true,
          });
          setView('compare');
          window.scrollTo({ top: 0 });
          return true;
        }
      }
      if (
        cleanPath === '/reports/state-of-the-cdn-illusion-2026' ||
        cleanPath === '/guides/the-cdn-illusion'
      ) {
        stopActiveStream();
        setView('cdn_report');
        window.scrollTo({ top: 0 });
        return true;
      }
      if (cleanPath === '/guides/nsa-pp-26-4956-december-2026') {
        stopActiveStream();
        setView('guide');
        window.scrollTo({ top: 0 });
        return true;
      }
      if (cleanPath === '/guides/pqc-size-limits-what-breaks') {
        stopActiveStream();
        setView('size_guide');
        window.scrollTo({ top: 0 });
        return true;
      }
      if (cleanPath === '/verify') {
        stopActiveStream();
        const params = new URLSearchParams(search);
        const rawTab = params.get('tab')?.toLowerCase();
        const tab: VerifyTabId =
          rawTab === 'dkim' || rawTab === 'jwks' || rawTab === 'tls' ? rawTab : 'tls';
        setVerifySeed({
          tab,
          domain: params.get('domain') ?? '',
          prod: params.get('prod') ?? '',
          target: params.get('target') ?? '',
        });
        setView('verify');
        window.scrollTo({ top: 0 });
        return true;
      }
      if (cleanPath === '/network') {
        stopActiveStream();
        setView('network');
        window.scrollTo({ top: 0 });
        return true;
      }
      if (cleanPath === '/leaderboard') {
        stopActiveStream();
        setView('leaderboard');
        window.scrollTo({ top: 0 });
        return true;
      }
      if (cleanPath.startsWith('/report/')) {
        const rawHost = decodeURIComponent(cleanPath.slice('/report/'.length));
        const host = normalizeHostDisplay(rawHost);
        if (host) {
          if (host === 'acme.example') {
            void loadDemoAcme('overview');
          } else {
            startDomainScan(host, false, 'overview');
          }
          return true;
        }
      }
      return false;
    },
    [pushCleanPath, stopActiveStream, loadDemoAcme, startDomainScan],
  );

  const navigatePath = useCallback(
    (nextPath: string) => {
      if (nextPath === '/' || nextPath === '') {
        stopActiveStream();
        setView('home');
        pushCleanPath('/');
        window.scrollTo({ top: 0 });
        return;
      }
      try {
        const u = new URL(nextPath, window.location.origin);
        applyLocationPath(u.pathname, u.search, true);
      } catch {
        applyLocationPath(nextPath, '', true);
      }
    },
    [applyLocationPath, pushCleanPath, stopActiveStream],
  );

  const handleOmniSubmit = useCallback(
    (raw: string, intent: OmniIntent) => {
      if (intent === 'paste_crypto') {
        runLocalPaste(raw);
      } else if (intent === 'github_user') {
        void runGithubUser(raw);
      } else if (intent === 'github_repo') {
        void runGithubRepo(raw);
      } else if (intent === 'domain') {
        if (normalizeHostDisplay(raw) === 'acme.example') {
          void loadDemoAcme('overview');
        } else {
          startDomainScan(raw, false, 'overview');
        }
      }
    },
    [runLocalPaste, runGithubUser, runGithubRepo, loadDemoAcme, startDomainScan],
  );

  const handleSelectPreset = useCallback(
    (preset: PresetItem) => {
      if (preset.kind === 'demo_acme') {
        void loadDemoAcme('overview');
      } else if (preset.kind === 'domain') {
        startDomainScan(preset.value, false, 'overview');
      } else if (preset.kind === 'github_user') {
        void runGithubUser(preset.value);
      } else if (preset.kind === 'paste') {
        runLocalPaste(preset.value);
      }
    },
    [loadDemoAcme, startDomainScan, runGithubUser, runLocalPaste],
  );

  const handleSelectScanTab = useCallback(
    (tab: ScanTab) => {
      if (liveScan) {
        setScanTab(tab);
        setView('domain');
        window.scrollTo({ top: 0 });
      } else {
        void loadDemoAcme(tab);
      }
    },
    [liveScan, loadDemoAcme],
  );

  const processImportedFile = useCallback(
    async (file: File) => {
      setImportError(null);
      try {
        const text = await file.text();
        const parsed: unknown = JSON.parse(text);
        if (isExposureReportJson(parsed)) {
          stopActiveStream();
          if (parsed.localAudit) setLocalAudit(parsed.localAudit);
          setLiveScan({
            domain: parsed.domain,
            startedAt: parsed.scannedAt,
            streaming: false,
            telemetry: [],
            apex: parsed.apex,
            subdomains: parsed.subdomains,
            emailDns: parsed.emailDns,
            saasVendors: parsed.saasVendors,
            identity: parsed.identity,
            report: parsed,
          });
          setScanTab('overview');
          setView('domain');
        } else if (isLocalAuditJson(parsed)) {
          const imported: LocalAndRepoAudit = {
            ...parsed,
            source: 'uploaded_json',
            privacyGuarantee:
              parsed.privacyGuarantee ||
              'Merged 100% locally in your browser from CLI JSON — zero upload, private keys never read.',
          };
          setLocalAudit(imported);
          if (view === 'domain') {
            setScanTab('local');
          } else {
            setView('local');
          }
        } else {
          setImportError(
            'Unrecognized JSON format. Export with `npx quantafeed-pqc-scan --json --out quantafeed-report.json`.',
          );
        }
      } catch {
        setImportError('Failed to parse JSON file. Ensure the file is valid quantafeed JSON output.');
      }
    },
    [stopActiveStream, view],
  );

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void processImportedFile(file);
    e.target.value = '';
  };

  // Global drag-and-drop overlay handlers
  useEffect(() => {
    const onDragEnter = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      dragCounterRef.current += 1;
      setDraggingJson(true);
    };
    const onDragOver = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
    };
    const onDragLeave = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      dragCounterRef.current = Math.max(0, dragCounterRef.current - 1);
      if (dragCounterRef.current === 0) setDraggingJson(false);
    };
    const onDrop = (e: DragEvent) => {
      e.preventDefault();
      dragCounterRef.current = 0;
      setDraggingJson(false);
      const file = e.dataTransfer?.files?.[0];
      if (file) void processImportedFile(file);
    };

    window.addEventListener('dragenter', onDragEnter);
    window.addEventListener('dragover', onDragOver);
    window.addEventListener('dragleave', onDragLeave);
    window.addEventListener('drop', onDrop);
    return () => {
      window.removeEventListener('dragenter', onDragEnter);
      window.removeEventListener('dragover', onDragOver);
      window.removeEventListener('dragleave', onDragLeave);
      window.removeEventListener('drop', onDrop);
    };
  }, [processImportedFile]);

  // Initial mount: auto-preload (`npx quantafeed-pqc-scan --ui`), clean paths, AND legacy query params
  useEffect(() => {
    let handledRoute = applyLocationPath(window.location.pathname, window.location.search, false);

    if (!handledRoute) {
      const params = new URLSearchParams(window.location.search);
      const domainParam = params.get('domain');
      const demoParam = params.get('demo') === '1';
      const repoParam = params.get('repo');
      const userParam = params.get('user');
      const compareParam = params.get('compare');
      const viewParam = params.get('view');

      if (domainParam) {
        handledRoute = true;
        if (demoParam && normalizeHostDisplay(domainParam) === 'acme.example') {
          void loadDemoAcme('overview');
        } else {
          startDomainScan(domainParam, demoParam, 'overview');
        }
      } else if (repoParam) {
        handledRoute = true;
        void runGithubRepo(repoParam);
      } else if (userParam) {
        handledRoute = true;
        void runGithubUser(userParam);
      } else if (compareParam) {
        handledRoute = true;
        const [a, b] = compareParam.split(',');
        setCompareSeed({
          left: a || 'acme.example',
          right: b || 'cloudflare.com',
          autoRun: true,
        });
        setView('compare');
      } else if (viewParam === 'guide' || viewParam === 'leaderboard') {
        handledRoute = true;
        setView(viewParam);
      }
    }

    void fetchLocalPreload().then((preloaded) => {
      if (!preloaded) return;
      setLocalAudit(preloaded);
      if (!handledRoute) {
        setView('local');
      }
    });

    const onPopState = () => {
      if (applyLocationPath(window.location.pathname, window.location.search, false)) {
        return;
      }
      const next = new URLSearchParams(window.location.search);
      const d = next.get('domain');
      const isDemo = next.get('demo') === '1';
      const r = next.get('repo');
      const u = next.get('user');
      const cmp = next.get('compare');
      const v = next.get('view');

      if (d) {
        if (isDemo && normalizeHostDisplay(d) === 'acme.example') void loadDemoAcme('overview');
        else startDomainScan(d, isDemo, 'overview');
      } else if (r) {
        void runGithubRepo(r);
      } else if (u) {
        void runGithubUser(u);
      } else if (cmp) {
        const [a, b] = cmp.split(',');
        setCompareSeed({ left: a || 'acme.example', right: b || 'cloudflare.com', autoRun: true });
        setView('compare');
      } else if (v === 'guide' || v === 'leaderboard') {
        stopActiveStream();
        setView(v);
      } else {
        stopActiveStream();
        setView('home');
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Derive consistent live Sidebar badge counts from the active scan
  const sidebarCounts: SidebarCounts = useMemo(() => {
    if (!liveScan) return {};
    const report = liveScan.report;
    const effectiveLocal = localAudit ?? report?.localAudit ?? null;
    const model = buildScanModel({
      domain: liveScan.domain,
      apex: report?.apex ?? liveScan.apex,
      subdomains: report?.subdomains ?? liveScan.subdomains,
      emailDns: report?.emailDns ?? liveScan.emailDns,
      saasVendors: report?.saasVendors ?? liveScan.saasVendors,
      identity: report?.identity ?? liveScan.identity,
      localAudit: effectiveLocal,
    });
    return {
      activeDomain: liveScan.domain,
      isDemo: report?.mode === 'demo',
      websiteExposed: model.areaStats.website.exposed,
      emailIssues: model.areaStats.email.exposed,
      loginExposed: model.areaStats.login.exposed,
      appsExposed: model.areaStats.apps.exposed,
      codeFindings: model.areaStats.code.exposed,
    };
  }, [liveScan, localAudit]);

  const daysRemaining = getCnsa2DaysRemaining();

  return (
    <div className="qf-app-shell">
      <input
        ref={fileInputRef}
        type="file"
        accept=".json,application/json"
        className="sr-only"
        onChange={handleFileChange}
        aria-label="Import quantafeed JSON report"
      />

      <Sidebar
        activeView={view}
        activeScanTab={scanTab}
        counts={sidebarCounts}
        theme={theme}
        onGoHome={() => {
          stopActiveStream();
          setView('home');
          pushCleanPath('/');
          window.scrollTo({ top: 0 });
        }}
        onSelectScanTab={handleSelectScanTab}
        onSelectView={(target) => {
          stopActiveStream();
          if (target === 'verify') {
            setVerifySeed({
              tab: 'tls',
              domain: liveScan?.domain ?? '',
              prod: liveScan?.domain ?? '',
              target: liveScan?.domain ?? '',
            });
            setView('verify');
            pushCleanPath('/verify');
          } else if (target === 'network') {
            setView('network');
            pushCleanPath('/network');
          } else if (target === 'guide') {
            setView('guide');
            pushCleanPath('/guides/nsa-pp-26-4956-december-2026');
          } else if (target === 'leaderboard') {
            setView('leaderboard');
            pushCleanPath('/leaderboard');
          } else if (target === 'tool') {
            setActiveToolSlug('ssl-tls-checker');
            setView('tool');
            pushCleanPath('/tools/ssl-tls-checker');
          } else if (target === 'cdn_report') {
            setView('cdn_report');
            pushCleanPath('/reports/state-of-the-cdn-illusion-2026');
          } else if (target === 'scanner_compare') {
            setView('scanner_compare');
            pushCleanPath('/compare/pqc-scanners-2026');
          } else if (target === 'compare') {
            setView('compare');
            pushCleanPath(
              `/compare/${encodeURIComponent(compareSeed.left)}-vs-${encodeURIComponent(compareSeed.right)}`,
            );
          }
          window.scrollTo({ top: 0 });
        }}
        onOpenExtensionModal={() => setExtModalOpen(true)}
        onTriggerImportJson={() => fileInputRef.current?.click()}
        onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
      />

      <div className="qf-workspace">
        <main className="qf-main-stage">
          {/* Compact universal scan bar on non-Home / non-Compare / non-Tool views so you can always scan another domain */}
          {view !== 'home' && view !== 'compare' && view !== 'tool' && (
            <div
              className={`qf-top-search no-print${
                view === 'network' || view === 'verify' ? ' qf-top-search-hide-mobile' : ''
              }`}
            >
              <OmniInput
                key={`compact-${omniSeed}`}
                compact
                initialValue={omniSeed}
                busy={Boolean(liveScan?.streaming || ghUser.loading || ghRepoState.loading)}
                onSubmitInput={handleOmniSubmit}
                onSelectPreset={handleSelectPreset}
              />
            </div>
          )}

          {importError && (
            <div className="inline-error" style={{ marginBottom: 18 }} role="alert">
              <span>{importError}</span>
              <button type="button" className="btn btn-xs" onClick={() => setImportError(null)}>
                Dismiss
              </button>
            </div>
          )}

          {view === 'home' && (
            <HomeView
              busy={Boolean(liveScan?.streaming || ghUser.loading || ghRepoState.loading)}
              onSubmitInput={handleOmniSubmit}
              onSelectPreset={handleSelectPreset}
              onOpenSampleArea={(tab) => void loadDemoAcme(tab)}
              onOpenLeaderboard={() => {
                setView('leaderboard');
                pushCleanPath('/leaderboard');
                window.scrollTo({ top: 0 });
              }}
              onScanDomain={(d) => startDomainScan(d, false, 'overview')}
              onNavigatePath={navigatePath}
            />
          )}

          {view === 'domain' && liveScan && (
            <DomainReportView
              live={liveScan}
              activeTab={scanTab}
              localAudit={localAudit}
              onSelectTab={(tab) => {
                setScanTab(tab);
                window.scrollTo({ top: 0 });
              }}
              onAttachLocalAudit={(audit) => setLocalAudit(audit)}
              onTriggerFileImport={() => fileInputRef.current?.click()}
              onRescanLive={(domain) => startDomainScan(domain, false, scanTab)}
              onCancelScan={() => {
                stopActiveStream();
                setLiveScan((prev) => (prev ? { ...prev, streaming: false } : prev));
              }}
              onCompareWith={(a, b) => openCompare(a, b)}
              onNavigatePath={navigatePath}
            />
          )}

          {view === 'tool' && (
            <ToolLandingView
              tool={WEB_TOOL_PAGES_BY_SLUG.get(activeToolSlug) ?? WEB_TOOL_PAGES[0]!}
              busy={Boolean(liveScan?.streaming || ghUser.loading || ghRepoState.loading)}
              onScanDomain={(d, tab) => startDomainScan(d, false, tab ?? 'overview')}
              onScanGithubUser={(u) => void runGithubUser(u)}
              onNavigatePath={navigatePath}
            />
          )}

          {view === 'fix' && (
            <FixArticleView
              fix={WEB_FIX_PAGES_BY_SLUG.get(activeFixSlug) ?? WEB_FIX_PAGES[0]!}
              busy={Boolean(liveScan?.streaming || ghUser.loading || ghRepoState.loading)}
              onScanDomain={(d) => startDomainScan(d, false, 'overview')}
              onNavigatePath={navigatePath}
            />
          )}

          {view === 'scanner_compare' && (
            <ScannerCompareView
              onScanDomain={(d) => startDomainScan(d, false, 'overview')}
              onNavigatePath={navigatePath}
            />
          )}

          {view === 'cdn_report' && (
            <CdnIllusionReportView
              onLiveRescan={(d) => startDomainScan(d, false, 'overview')}
              onNavigatePath={navigatePath}
            />
          )}

          {view === 'leaderboard' && (
            <LeaderboardView
              onLiveRescan={(domain) => startDomainScan(domain, false, 'overview')}
              onCompareDomain={(a, b) => openCompare(a, b)}
            />
          )}

          {view === 'compare' && (
            <CompareView
              initialLeft={compareSeed.left}
              initialRight={compareSeed.right}
              autoRun={compareSeed.autoRun}
              onOpenDomain={(d) =>
                d.toLowerCase() === 'acme.example'
                  ? void loadDemoAcme('overview')
                  : startDomainScan(d, false, 'overview')
              }
              onSyncUrl={(a, b) =>
                pushCleanPath(`/compare/${encodeURIComponent(a)}-vs-${encodeURIComponent(b)}`)
              }
            />
          )}

          {view === 'guide' && (
            <section aria-label="Why post-quantum encryption matters now">
              <NsaAdvisoryGuide
                variant="guide"
                daysRemaining={daysRemaining}
                onScanExample={(domain) => startDomainScan(domain, false, 'overview')}
                onCompareDomains={(a, b) => openCompare(a, b)}
                onOpenDemo={() => void loadDemoAcme('overview')}
              />
            </section>
          )}

          {view === 'size_guide' && (
            <SizeLimitsGuideView
              onScanExample={(domain) => startDomainScan(domain, false, 'overview')}
              onOpenDemo={() => void loadDemoAcme('overview')}
              onNavigatePath={navigatePath}
            />
          )}

          {view === 'verify' && (
            <PreCutoverVerifyView
              initialTab={verifySeed.tab}
              initialDomain={verifySeed.domain}
              initialProd={verifySeed.prod}
              initialTarget={verifySeed.target}
              onScanDomain={(domain) => startDomainScan(domain, false, 'overview')}
              onNavigatePath={navigatePath}
            />
          )}

          {view === 'network' && <NetworkTestView onNavigatePath={navigatePath} />}

          {view === 'paste' && pasteResult && <PasteResultView result={pasteResult} />}

          {view === 'github_user' && (
            <GithubUserView
              loading={ghUser.loading}
              username={ghUser.username}
              result={ghUser.result}
              error={ghUser.error}
            />
          )}

          {view === 'github_repo' && (
            <div className="area-page-stack">
              <div className="page-header-row">
                <div>
                  <div className="page-h1-wrap">
                    <FolderGit2 size={20} strokeWidth={1.7} />
                    <h1 className="page-h1 mono">{ghRepoState.repo}</h1>
                  </div>
                  <p className="page-sub">Public GitHub repository post-quantum config &amp; key audit.</p>
                </div>
              </div>

              {ghRepoState.loading && (
                <div className="qf-card-panel">
                  <div className="clean-empty-state">
                    <span className="spinner" />
                    <span className="mono">Scanning {ghRepoState.repo}…</span>
                  </div>
                </div>
              )}

              {ghRepoState.error && (
                <div className="inline-error" role="alert">
                  <span>{ghRepoState.error}</span>
                </div>
              )}

              {ghRepoState.audit && (
                <LocalRepoPanel
                  audit={ghRepoState.audit}
                  onAttachAudit={(a) => {
                    setGhRepoState((s) => ({ ...s, audit: a }));
                    setLocalAudit(a);
                  }}
                  onTriggerFileImport={() => fileInputRef.current?.click()}
                  standalone
                />
              )}
            </div>
          )}

          {view === 'local' && localAudit && (
            <div className="area-page-stack">
              <div className="page-header-row">
                <div>
                  <div className="page-h1-wrap">
                    <Terminal size={20} strokeWidth={1.7} />
                    <h1 className="page-h1">Code &amp; keys</h1>
                  </div>
                  <p className="page-sub">
                    {isSimple
                      ? 'Loaded locally from your computer. Enter your domain above to combine.'
                      : 'Pre-loaded Layer 2 local machine & repository audit from quantafeed CLI.'}
                  </p>
                </div>
              </div>

              <LocalRepoPanel
                audit={localAudit}
                onAttachAudit={(a) => setLocalAudit(a)}
                onTriggerFileImport={() => fileInputRef.current?.click()}
                standalone
              />
            </div>
          )}
        </main>

        <footer className="qf-footer no-print">
          <div className="qf-footer-left">
            <ShieldCheck size={13} strokeWidth={1.7} />
            <span>
              <strong>QuantaFeed</strong> · Free &amp; open-source · Private keys never leave your device
            </span>
          </div>
          <nav className="qf-footer-links mono" aria-label="Developer resources">
            <a
              href="/network"
              onClick={(e) => {
                e.preventDefault();
                navigatePath('/network');
              }}
            >
              Test your network
            </a>
            <span>·</span>
            <a
              href="/verify"
              onClick={(e) => {
                e.preventDefault();
                navigatePath('/verify');
              }}
            >
              Verify cutover
            </a>
            <span>·</span>
            <a
              href="/tools/ssl-tls-checker"
              onClick={(e) => {
                e.preventDefault();
                navigatePath('/tools/ssl-tls-checker');
              }}
            >
              Tools
            </a>
            <span>·</span>
            <a
              href="/reports/state-of-the-cdn-illusion-2026"
              onClick={(e) => {
                e.preventDefault();
                navigatePath('/reports/state-of-the-cdn-illusion-2026');
              }}
            >
              2026 Study
            </a>
            <span>·</span>
            <a
              href="/compare/pqc-scanners-2026"
              onClick={(e) => {
                e.preventDefault();
                navigatePath('/compare/pqc-scanners-2026');
              }}
            >
              Compare
            </a>
            <span>·</span>
            <a
              href="/guides/pqc-size-limits-what-breaks"
              onClick={(e) => {
                e.preventDefault();
                navigatePath('/guides/pqc-size-limits-what-breaks');
              }}
            >
              What breaks?
            </a>
            <span>·</span>
            <a href="/llms.txt" target="_blank" rel="noreferrer">llms.txt</a>
            <span>·</span>
            <a href="/openapi.json" target="_blank" rel="noreferrer">OpenAPI</a>
            <span>·</span>
            <a href="https://github.com/harsh-mr/check-vuln-in-keys" target="_blank" rel="noreferrer">GitHub</a>
          </nav>
        </footer>
      </div>

      <ExtensionModal
        open={extModalOpen}
        defaultDomain={liveScan?.domain}
        onClose={() => setExtModalOpen(false)}
      />

      <DropOverlay visible={draggingJson} />
    </div>
  );
}
