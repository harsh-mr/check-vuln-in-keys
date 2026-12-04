import { useCallback, useEffect, useRef, useState, type ChangeEvent } from 'react';
import {
  FolderGit2,
  Layers,
  MailCheck,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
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
import { CompareView } from './components/CompareView';
import { DomainReportView } from './components/DomainReportView';
import { DropOverlay } from './components/DropOverlay';
import { ExtensionModal } from './components/ExtensionModal';
import { GithubUserView } from './components/GithubUserView';
import { LeaderboardView } from './components/LeaderboardView';
import { LocalRepoPanel } from './components/LocalRepoPanel';
import { Masthead, type NavView } from './components/Masthead';
import { NsaAdvisoryGuide } from './components/NsaAdvisoryGuide';
import { OmniInput, type OmniIntent } from './components/OmniInput';
import { PasteResultView } from './components/PasteResultView';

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
    left: 'cloudflare.com',
    right: 'github.com',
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
      metaTheme.setAttribute('content', theme === 'dark' ? '#090B0F' : '#F5F7FA');
    }
    try {
      localStorage.setItem('quantafeed-theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  // Dynamic SEO title, meta description, and canonical URL per active view
  useEffect(() => {
    const baseOrigin = 'https://www.quantafeed.com';
    let title = 'QuantaFeed — Quantum Safety Score, NSA PP-26-4956 & Post-Quantum Fix Playbook';
    let description =
      'Free Post-Quantum Cryptography (PQC) & NSA PP-26-4956 scanner with a 0–100 Quantum Safety Score, top-site benchmarks, copy-paste server fixes, and 1-click AI coding agent remediation prompts.';
    let canonical = `${baseOrigin}/`;

    if (view === 'domain' && liveScan?.domain) {
      title = `${liveScan.domain} Quantum Safety Report & Fix Playbook — QuantaFeed`;
      description = `Live Post-Quantum Cryptography (RFC 10024 TLS 1.3 ML-KEM) & NSA PP-26-4956 audit for ${liveScan.domain}: apex, subdomains, email, SaaS vendors, 0–100 score, and zero-downtime fixes.`;
      canonical = `${baseOrigin}/?domain=${encodeURIComponent(liveScan.domain)}`;
    } else if (view === 'compare') {
      title = `Compare ${compareSeed.left} vs ${compareSeed.right} Quantum Safety — QuantaFeed`;
      description = `Side-by-side Post-Quantum Cryptography & NSA PP-26-4956 comparison between ${compareSeed.left} and ${compareSeed.right}.`;
      canonical = `${baseOrigin}/?compare=${encodeURIComponent(`${compareSeed.left},${compareSeed.right}`)}`;
    } else if (view === 'leaderboard') {
      title = 'Top Sites Post-Quantum & CDN Illusion Benchmarks — QuantaFeed';
      description =
        'Benchmark how major global sites handle RFC 10024 TLS 1.3 ML-KEM across their apex homepage, subdomains, and email infrastructure.';
    } else if (view === 'github_user' && ghUser.username) {
      title = `@${ghUser.username} GitHub SSH Keys Quantum Audit — QuantaFeed`;
      description = `NSA PP-26-4956 post-quantum audit of public SSH keys published by GitHub user @${ghUser.username}.`;
      canonical = `${baseOrigin}/?user=${encodeURIComponent(ghUser.username)}`;
    } else if (view === 'github_repo' && ghRepoState.repo) {
      title = `${ghRepoState.repo} Repository Post-Quantum Audit — QuantaFeed`;
      description = `Static post-quantum cryptography configuration audit for public GitHub repository ${ghRepoState.repo}.`;
      canonical = `${baseOrigin}/?repo=${encodeURIComponent(ghRepoState.repo)}`;
    } else if (view === 'paste') {
      title = 'In-Browser Key, JWT & Config Quantum Inspector — QuantaFeed';
      description =
        'Inspect public SSH keys, JWT headers, WireGuard configs, and TLS settings 100% locally in your browser.';
    } else if (view === 'local') {
      title = 'Local Machine & Repository Audit (Layer 2) — QuantaFeed';
      description =
        'Local developer toolchain, SSH public key, and repository post-quantum cryptography audit loaded from quantafeed CLI.';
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
    setMeta('meta[name="twitter:title"]', 'content', title);
    setMeta('meta[name="twitter:description"]', 'content', description);
    setMeta('link[rel="canonical"]', 'href', canonical);
  }, [view, liveScan?.domain, compareSeed.left, compareSeed.right, ghUser.username, ghRepoState.repo]);

  // Clean up any active SSE stream on unmount
  useEffect(() => {
    return () => {
      closeStreamRef.current?.();
    };
  }, []);

  const stopActiveStream = useCallback(() => {
    closeStreamRef.current?.();
    closeStreamRef.current = null;
  }, []);

  const updateUrlQuery = useCallback((params: Record<string, string | null>) => {
    try {
      const url = new URL(window.location.href);
      for (const [k, v] of Object.entries(params)) {
        if (v === null) url.searchParams.delete(k);
        else url.searchParams.set(k, v);
      }
      if (url.toString() !== window.location.href) {
        window.history.pushState({}, '', url.toString());
      }
    } catch {
      // ignore history errors
    }
  }, []);

  const startDomainScan = useCallback(
    (rawDomain: string, demo = false) => {
      stopActiveStream();
      setImportError(null);
      const domain = normalizeHostDisplay(rawDomain);
      if (!domain) return;

      setOmniSeed(domain);
      setView('domain');
      updateUrlQuery({ domain, demo: demo ? '1' : null, repo: null, user: null, compare: null });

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
              case 'complete':
                return {
                  ...prev,
                  streaming: false,
                  apex: event.report.apex,
                  subdomains: event.report.subdomains,
                  emailDns: event.report.emailDns,
                  saasVendors: event.report.saasVendors,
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

  const loadDemoAcme = useCallback(async () => {
    stopActiveStream();
    setImportError(null);
    setOmniSeed('acme.example');
    setView('domain');
    updateUrlQuery({ domain: 'acme.example', demo: '1', repo: null, user: null, compare: null });

    const startedAt = new Date().toISOString();
    setLiveScan({
      domain: 'acme.example',
      startedAt,
      streaming: true,
      telemetry: [{ message: 'Loading Full-Stack Demo (acme.example)…', ts: startedAt }],
      subdomains: [],
      saasVendors: [],
    });

    try {
      const report = await fetchDemoReport('acme');
      // Never copy demo localAudit into global localAudit state, or it would leak onto subsequent live domain scans!
      setLiveScan({
        domain: report.domain,
        startedAt: report.scannedAt,
        streaming: false,
        telemetry: [],
        apex: report.apex,
        subdomains: report.subdomains,
        emailDns: report.emailDns,
        saasVendors: report.saasVendors,
        report,
      });
    } catch {
      // Fallback to SSE demo=1 stream if /api/demo/acme fails
      startDomainScan('acme.example', true);
    }
  }, [stopActiveStream, startDomainScan, updateUrlQuery]);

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
      const cleanLeft = normalizeHostDisplay(left) || 'flipkart.com';
      const cleanRight = normalizeHostDisplay(right) || 'google.com';
      setCompareSeed({ left: cleanLeft, right: cleanRight, autoRun: true });
      setView('compare');
      updateUrlQuery({
        compare: `${cleanLeft},${cleanRight}`,
        domain: null,
        demo: null,
        repo: null,
        user: null,
      });
    },
    [stopActiveStream, updateUrlQuery],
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
          void loadDemoAcme();
        } else {
          startDomainScan(raw, false);
        }
      }
    },
    [runLocalPaste, runGithubUser, runGithubRepo, loadDemoAcme, startDomainScan],
  );

  const handleSelectPreset = useCallback(
    (preset: PresetItem) => {
      if (preset.kind === 'demo_acme') {
        void loadDemoAcme();
      } else if (preset.kind === 'domain') {
        startDomainScan(preset.value, false);
      } else if (preset.kind === 'github_user') {
        void runGithubUser(preset.value);
      } else if (preset.kind === 'paste') {
        runLocalPaste(preset.value);
      }
    },
    [loadDemoAcme, startDomainScan, runGithubUser, runLocalPaste],
  );

  // Parse dropped or imported quantafeed-report.json 100% locally in browser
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
            report: parsed,
          });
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
          if (view !== 'domain') {
            setView('local');
          }
        } else {
          setImportError(
            'Unrecognized JSON format. Export with `npx quantafeed --json --out quantafeed-report.json`.',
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

  // Initial mount: auto-preload (`npx quantafeed --ui`) AND handle query params (`?domain=`, `?repo=`, `?user=`, `?compare=`)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const domainParam = params.get('domain');
    const demoParam = params.get('demo') === '1';
    const repoParam = params.get('repo');
    const userParam = params.get('user');
    const compareParam = params.get('compare');

    let handledRoute = false;
    if (domainParam) {
      handledRoute = true;
      if (demoParam && normalizeHostDisplay(domainParam) === 'acme.example') {
        void loadDemoAcme();
      } else {
        startDomainScan(domainParam, demoParam);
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
        left: a || 'cloudflare.com',
        right: b || 'github.com',
        autoRun: true,
      });
      setView('compare');
    }

    // Check /api/local-preload seamlessly (populates Layer 2 when launched via `npx quantafeed --ui`)
    void fetchLocalPreload().then((preloaded) => {
      if (!preloaded) return;
      setLocalAudit(preloaded);
      if (!handledRoute) {
        setView('local');
      }
    });

    const onPopState = () => {
      const next = new URLSearchParams(window.location.search);
      const d = next.get('domain');
      const isDemo = next.get('demo') === '1';
      const r = next.get('repo');
      const u = next.get('user');
      const cmp = next.get('compare');

      if (d) {
        if (isDemo && normalizeHostDisplay(d) === 'acme.example') void loadDemoAcme();
        else startDomainScan(d, isDemo);
      } else if (r) {
        void runGithubRepo(r);
      } else if (u) {
        void runGithubUser(u);
      } else if (cmp) {
        const [a, b] = cmp.split(',');
        setCompareSeed({ left: a || 'cloudflare.com', right: b || 'github.com', autoRun: true });
        setView('compare');
      } else {
        stopActiveStream();
        setView('home');
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const daysRemaining = getCnsa2DaysRemaining();

  return (
    <div className="app-shell">
      <input
        ref={fileInputRef}
        type="file"
        accept=".json,application/json"
        className="sr-only"
        onChange={handleFileChange}
        aria-label="Import quantafeed JSON report"
      />

      <Masthead
        activeView={view}
        theme={theme}
        onGoHome={() => {
          stopActiveStream();
          setView('home');
          updateUrlQuery({ domain: null, demo: null, repo: null, user: null, compare: null });
        }}
        onSelectView={(target) => {
          stopActiveStream();
          setView(target);
        }}
        onOpenExtensionModal={() => setExtModalOpen(true)}
        onTriggerImportJson={() => fileInputRef.current?.click()}
        onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
      />

      <main className="main-container">
        {/* Universal Omni-Input: Full Hero on home, crisp compact bar on result views (hidden on Compare so inputs don't compete) */}
        {view !== 'compare' && (
          <OmniInput
            key={view === 'home' ? 'hero' : `compact-${omniSeed}`}
            compact={view !== 'home'}
            initialValue={view === 'home' ? '' : omniSeed}
            busy={Boolean(liveScan?.streaming || ghUser.loading || ghRepoState.loading)}
            onSubmitInput={handleOmniSubmit}
            onSelectPreset={handleSelectPreset}
          />
        )}

        {importError && (
          <div className="inline-error" style={{ marginBottom: 16 }} role="alert">
            <span>{importError}</span>
            <button type="button" className="btn btn-xs" onClick={() => setImportError(null)}>
              Dismiss
            </button>
          </div>
        )}

        {/* HOME LANDING OVERVIEW */}
        {view === 'home' && (
          <section className="landing-overview" aria-label="Audit coverage overview">
            {isSimple ? (
              <div className="landing-grid">
                <div className="landing-column">
                  <div className="landing-col-head">
                    <Layers size={15} strokeWidth={1.8} className="landing-col-icon" aria-hidden="true" />
                    <h2 className="landing-col-title">See past a green homepage</h2>
                  </div>
                  <p className="landing-col-desc">
                    Sites often look safe behind a CDN like Cloudflare while login portals, APIs,
                    and mail servers still run older 256-bit locks behind the scenes.
                  </p>
                </div>

                <div className="landing-column">
                  <div className="landing-col-head">
                    <MailCheck size={15} strokeWidth={1.8} className="landing-col-icon" aria-hidden="true" />
                    <h2 className="landing-col-title">Audit email &amp; connected apps</h2>
                  </div>
                  <p className="landing-col-desc">
                    Maps your DNSSEC, email transport, and third-party vendors (Google, Microsoft,
                    Stripe, GitHub) with 1-click vendor upgrade emails.
                  </p>
                </div>

                <div className="landing-column">
                  <div className="landing-col-head">
                    <Terminal size={15} strokeWidth={1.8} className="landing-col-icon" aria-hidden="true" />
                    <h2 className="landing-col-title">Plain English &amp; copy-paste patches</h2>
                  </div>
                  <p className="landing-col-desc">
                    Clear 0–100 score for executives, plus raw TLS wire proofs and ready-to-apply
                    Nginx, Terraform, and WireGuard patches for engineering.
                  </p>
                </div>
              </div>
            ) : (
              <div className="landing-grid">
                <div className="landing-column">
                  <div className="landing-col-head">
                    <Layers size={15} strokeWidth={1.8} className="landing-col-icon" aria-hidden="true" />
                    <h2 className="landing-col-title">Expose the CDN Illusion</h2>
                  </div>
                  <p className="landing-col-desc">
                    Raw TLS 1.3 RFC 10024 ClientHello probes inspect{' '}
                    <span className="mono">0x11ec X25519MLKEM768</span>,{' '}
                    <span className="mono">0x11ed</span>, and{' '}
                    <span className="mono">0x0202 MLKEM1024</span> across apex, CT subdomains, and
                    X.509 chains.
                  </p>
                </div>

                <div className="landing-column">
                  <div className="landing-col-head">
                    <MailCheck size={15} strokeWidth={1.8} className="landing-col-icon" aria-hidden="true" />
                    <h2 className="landing-col-title">DNSSEC, MX &amp; Vendor Stack</h2>
                  </div>
                  <p className="landing-col-desc">
                    Audits DNSSEC <span className="mono">DNSKEY</span> algorithms, MTA-STS, DANE,
                    DKIM key sizes, and passive SaaS operational endpoints with PP-26-4956 drafts.
                  </p>
                </div>

                <div className="landing-column">
                  <div className="landing-col-head">
                    <Terminal size={15} strokeWidth={1.8} className="landing-col-icon" aria-hidden="true" />
                    <h2 className="landing-col-title">CLI, Repos &amp; Local Key Shield</h2>
                  </div>
                  <p className="landing-col-desc">
                    Pair <span className="mono">npx quantafeed</span> via JSON drop or{' '}
                    <span className="mono">--sync</span> SSE, audit public GitHub repos, or inspect
                    JWTs, SSH pubkeys, and WireGuard configs 100% locally.
                  </p>
                </div>
              </div>
            )}

            <NsaAdvisoryGuide
              variant="home"
              daysRemaining={daysRemaining}
              onScanExample={(domain) => startDomainScan(domain, false)}
              onCompareDomains={(a, b) => openCompare(a, b)}
              onOpenDemo={() => void loadDemoAcme()}
              onOpenGuide={() => {
                setView('guide');
                window.scrollTo({ top: 0 });
              }}
            />
          </section>
        )}

        {/* WHY IT MATTERS: the full advisory explainer, moved off the home page */}
        {view === 'guide' && (
          <section aria-label="Why post-quantum encryption matters now">
            <NsaAdvisoryGuide
              variant="guide"
              daysRemaining={daysRemaining}
              onScanExample={(domain) => startDomainScan(domain, false)}
              onCompareDomains={(a, b) => openCompare(a, b)}
              onOpenDemo={() => void loadDemoAcme()}
            />
          </section>
        )}

        {/* LIVE STREAMING / COMPLETED DOMAIN REPORT */}
        {view === 'domain' && liveScan && (
          <DomainReportView
            live={liveScan}
            localAudit={localAudit}
            onAttachLocalAudit={(audit) => setLocalAudit(audit)}
            onTriggerFileImport={() => fileInputRef.current?.click()}
            onRescanLive={(domain) => startDomainScan(domain, false)}
            onCancelScan={() => {
              stopActiveStream();
              setLiveScan((prev) => (prev ? { ...prev, streaming: false } : prev));
            }}
            onCompareWith={(a, b) => openCompare(a, b)}
          />
        )}

        {/* 100% IN-BROWSER PASTE INSPECTOR */}
        {view === 'paste' && pasteResult && <PasteResultView result={pasteResult} />}

        {/* GITHUB @USER PUBLIC SSH KEYS */}
        {view === 'github_user' && (
          <GithubUserView
            loading={ghUser.loading}
            username={ghUser.username}
            result={ghUser.result}
            error={ghUser.error}
          />
        )}

        {/* PUBLIC GITHUB REPO AUDIT VIEW */}
        {view === 'github_repo' && (
          <div className="report-wrap">
            <div className="report-meta-bar">
              <div className="report-domain-heading">
                <FolderGit2 size={20} strokeWidth={1.6} />
                <h2 className="report-domain-title">{ghRepoState.repo}</h2>
                <span className="meta-pill">PUBLIC GITHUB REPO AUDIT</span>
              </div>
            </div>

            {ghRepoState.loading && (
              <div className="panel">
                <div className="empty-state" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 10 }}>
                  <span className="spinner" />
                  <span className="mono">
                    Downloading &amp; scanning tarball for {ghRepoState.repo}…
                  </span>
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

        {/* STANDALONE LOCAL AUDIT VIEW (via `npx quantafeed --ui` preload or dropped JSON) */}
        {view === 'local' && localAudit && (
          <div className="report-wrap">
            <div className="report-meta-bar">
              <div className="report-domain-heading">
                <Terminal size={20} strokeWidth={1.6} />
                <h2 style={{ fontSize: 20 }}>Local Machine &amp; Repository Audit (Layer 2)</h2>
                <span className="meta-pill">PRE-LOADED FROM CLI</span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                  Enter your company domain above to pair Layer 1 + Layer 2
                </span>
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

        {/* HEAD-TO-HEAD COMPARE VIEW */}
        {view === 'compare' && (
          <CompareView
            initialLeft={compareSeed.left}
            initialRight={compareSeed.right}
            autoRun={compareSeed.autoRun}
            onOpenDomain={(d) => startDomainScan(d, false)}
            onSyncUrl={(a, b) =>
              updateUrlQuery({
                compare: `${a},${b}`,
                domain: null,
                demo: null,
                repo: null,
                user: null,
              })
            }
          />
        )}

        {/* TOP TECH & AI CDN ILLUSION LEADERBOARD */}
        {view === 'leaderboard' && (
          <LeaderboardView
            onLiveRescan={(domain) => startDomainScan(domain, false)}
            onCompareDomain={(a, b) => openCompare(a, b)}
          />
        )}
      </main>

      <footer className="app-footer no-print">
        <div className="app-footer-inner">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <ShieldCheck size={14} strokeWidth={1.6} />
            <span>
              <strong>quantafeed</strong> · RFC 10024 TLS 1.3 ML-KEM &amp; NSA PP-26-4956 Exposure
              Metrology
            </span>
          </div>
          <nav className="app-footer-links mono" aria-label="Developer and AI agent resources">
            <a href="/llms.txt" target="_blank" rel="noreferrer">
              AI Agents · llms.txt
            </a>
            <span aria-hidden="true">·</span>
            <a href="/openapi.json" target="_blank" rel="noreferrer">
              OpenAPI
            </a>
            <span aria-hidden="true">·</span>
            <a href="/sitemap.xml" target="_blank" rel="noreferrer">
              Sitemap
            </a>
            <span aria-hidden="true">·</span>
            <a
              href="https://github.com/harsh-mr/check-vuln-in-keys"
              target="_blank"
              rel="noreferrer"
            >
              GitHub
            </a>
          </nav>
          <div className="mono" style={{ fontSize: 11.5 }}>
            Private keys never leave your device · Open-source CLI &amp; MV3 Extension
          </div>
        </div>
      </footer>

      <ExtensionModal
        open={extModalOpen}
        defaultDomain={liveScan?.domain}
        onClose={() => setExtModalOpen(false)}
      />

      <DropOverlay visible={draggingJson} />
    </div>
  );
}
