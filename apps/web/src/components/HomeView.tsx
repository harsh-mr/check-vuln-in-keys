import { useState } from 'react';
import { ArrowRight, Check, Code2, Copy, Globe, LayoutGrid, Mail, Terminal, Wifi } from 'lucide-react';
import { useAudience } from '../lib/audience';
import { copyToClipboard } from '../lib/exporters';
import type { PresetItem } from '../lib/samples';
import { WEB_TOOL_PAGES } from '../lib/seo-pages';
import { OmniInput, type OmniIntent } from './OmniInput';
import type { ScanTab } from './Sidebar';

interface HomeViewProps {
  busy: boolean;
  onSubmitInput: (raw: string, intent: OmniIntent) => void;
  onSelectPreset: (preset: PresetItem) => void;
  onOpenSampleArea: (tab: ScanTab) => void;
  onOpenLeaderboard: () => void;
  onScanDomain: (domain: string) => void;
  onNavigatePath?: (path: string) => void;
}

interface BenchmarkRow {
  domain: string;
  exposed: number;
  total: number;
  score: number;
}

const HOME_BENCHMARKS: readonly BenchmarkRow[] = [
  { domain: 'google.com', exposed: 0, total: 6, score: 92 },
  { domain: 'cloudflare.com', exposed: 0, total: 8, score: 89 },
  { domain: 'nist.gov', exposed: 1, total: 6, score: 78 },
  { domain: 'vercel.com', exposed: 2, total: 7, score: 72 },
  { domain: 'stripe.com', exposed: 4, total: 8, score: 38 },
  { domain: 'github.com', exposed: 6, total: 8, score: 31 },
];

// Restrained geometric scatter dots for the hero card right canvas
const SCATTER_DOTS: { x: number; y: number; r: number; kind: 'red' | 'dim' | 'green' }[] = [
  { x: 42, y: 24, r: 4.2, kind: 'red' },
  { x: 112, y: 14, r: 2.2, kind: 'dim' },
  { x: 148, y: 58, r: 4.5, kind: 'red' },
  { x: 88, y: 92, r: 2.0, kind: 'dim' },
  { x: 206, y: 34, r: 2.5, kind: 'dim' },
  { x: 242, y: 88, r: 3.8, kind: 'red' },
  { x: 174, y: 122, r: 3.4, kind: 'red' },
  { x: 222, y: 142, r: 4.6, kind: 'red' },
  { x: 268, y: 118, r: 2.2, kind: 'dim' },
  { x: 298, y: 66, r: 2.6, kind: 'dim' },
  { x: 342, y: 42, r: 4.2, kind: 'red' },
  { x: 376, y: 96, r: 2.2, kind: 'dim' },
  { x: 316, y: 134, r: 3.6, kind: 'red' },
  { x: 368, y: 162, r: 2.4, kind: 'dim' },
  { x: 404, y: 130, r: 4.0, kind: 'red' },
  { x: 248, y: 184, r: 4.4, kind: 'red' },
  { x: 196, y: 174, r: 2.0, kind: 'dim' },
  { x: 132, y: 158, r: 3.2, kind: 'green' },
  { x: 286, y: 214, r: 3.8, kind: 'red' },
  { x: 346, y: 222, r: 2.6, kind: 'dim' },
  { x: 422, y: 198, r: 4.2, kind: 'red' },
  { x: 392, y: 244, r: 3.4, kind: 'red' },
  { x: 212, y: 236, r: 2.2, kind: 'dim' },
  { x: 152, y: 226, r: 3.8, kind: 'red' },
  { x: 96, y: 244, r: 2.4, kind: 'dim' },
  { x: 64, y: 188, r: 2.2, kind: 'dim' },
  { x: 324, y: 182, r: 3.0, kind: 'green' },
  { x: 438, y: 84, r: 2.4, kind: 'dim' },
];

export function HomeView({
  busy,
  onSubmitInput,
  onSelectPreset,
  onOpenSampleArea,
  onOpenLeaderboard,
  onScanDomain,
  onNavigatePath,
}: HomeViewProps) {
  const { isSimple } = useAudience();
  const [cliCopied, setCliCopied] = useState(false);
  const [mobilePane, setMobilePane] = useState<'benchmarks' | 'tools'>('benchmarks');

  const capabilities: {
    tab: ScanTab;
    icon: typeof Globe;
    title: string;
    simpleDesc: string;
    techDesc: string;
  }[] = [
    {
      tab: 'tls',
      icon: Globe,
      title: 'Website',
      simpleDesc: 'Your homepage and every page behind it.',
      techDesc: 'Key exchange on every address.',
    },
    {
      tab: 'email',
      icon: Mail,
      title: 'Email',
      simpleDesc: 'Company email locks and domain records.',
      techDesc: 'DKIM, DNSSEC, MTA-STS, DANE.',
    },
    {
      tab: 'saas',
      icon: LayoutGrid,
      title: 'Apps you use',
      simpleDesc: 'Connected services your domain relies on.',
      techDesc: 'The vendors your domain points to.',
    },
    {
      tab: 'local',
      icon: Code2,
      title: 'Code & keys',
      simpleDesc: 'Server settings, apps, and login keys.',
      techDesc: 'Configs, JWTs, VPN and SSH keys.',
    },
  ];

  const handleCopyCli = async () => {
    if (await copyToClipboard('npx quantafeed-pqc-scan')) {
      setCliCopied(true);
      window.setTimeout(() => setCliCopied(false), 1600);
    }
  };

  return (
    <div className="home-canvas" data-active-pane={mobilePane}>
      {/* 1. HERO SCAN CARD */}
      <section className="home-hero-card" aria-label="Check your domain for quantum safety">
        <svg
          className="home-hero-scatter"
          viewBox="0 0 460 270"
          fill="none"
          aria-hidden="true"
        >
          {SCATTER_DOTS.map((d, i) => (
            <circle
              key={i}
              cx={d.x}
              cy={d.y}
              r={d.r}
              className={`scatter-dot is-${d.kind}`}
            />
          ))}
        </svg>

        <div className="home-hero-content">
          <h1 className="home-hero-title">
            {isSimple ? 'Is your website quantum-safe?' : 'Is your domain quantum-safe?'}
          </h1>
          <p className="home-hero-sub">
            {isSimple
              ? 'One free scan checks your website, email, apps, and code in 30 seconds.'
              : 'One scan checks your website, subdomains, email, SaaS vendors, and code.'}
          </p>

          <OmniInput
            key="home-hero"
            embedded
            initialValue=""
            busy={busy}
            onSubmitInput={onSubmitInput}
            onSelectPreset={onSelectPreset}
          />
        </div>
      </section>

      {/* 1b. LIVE CLIENT-SIDE NETWORK & DEVICE SPOTLIGHT */}
      <a
        href="/network"
        className="home-network-banner"
        onClick={(e) => {
          if (onNavigatePath) {
            e.preventDefault();
            onNavigatePath('/network');
          }
        }}
      >
        <div className="home-network-left">
          <span className="home-network-icon-wrap" aria-hidden="true">
            <Wifi size={17} strokeWidth={1.9} />
          </span>
          <div className="home-network-copy">
            <div className="home-network-title-row">
              <span className="home-network-title">
                {isSimple
                  ? 'Test your own network & device'
                  : 'Test your browser, network & PQ speed'}
              </span>
              <span className="home-network-live-pill">Live check</span>
            </div>
            <p className="home-network-desc">
              {isSimple
                ? 'Check if your Wi-Fi, VPN, browser, and device already support post-quantum encryption — runs live in 2 seconds.'
                : 'Inspect live X25519MLKEM768 key exchange, HTTP/3 (QUIC), and local ML-KEM-768 / ML-DSA-65 CPU speed right from this browser.'}
            </p>
          </div>
        </div>
        <span className="home-network-cta">
          <span>Test your network</span>
          <ArrowRight size={14} strokeWidth={2} aria-hidden="true" />
        </span>
      </a>

      {/* 2. 4-COLUMN HAIRLINE CAPABILITY BAR */}
      <section className="home-cap-grid" aria-label="What one scan checks">
        {capabilities.map((cap) => {
          const Icon = cap.icon;
          return (
            <button
              key={cap.tab}
              type="button"
              className="home-cap-cell"
              onClick={() => onOpenSampleArea(cap.tab)}
            >
              <Icon size={16} strokeWidth={1.75} className="home-cap-icon" aria-hidden="true" />
              <div className="home-cap-title">{cap.title}</div>
              <div className="home-cap-desc">{isSimple ? cap.simpleDesc : cap.techDesc}</div>
            </button>
          );
        })}
      </section>

      <div className="qf-mobile-seg qf-mobile-seg-2 no-print" role="tablist" aria-label="Home sections">
        <button
          type="button"
          role="tab"
          aria-selected={mobilePane === 'benchmarks'}
          className={`qf-mobile-seg-btn${mobilePane === 'benchmarks' ? ' active' : ''}`}
          onClick={() => setMobilePane('benchmarks')}
        >
          <span>Top sites</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mobilePane === 'tools'}
          className={`qf-mobile-seg-btn${mobilePane === 'tools' ? ' active' : ''}`}
          onClick={() => setMobilePane('tools')}
        >
          <span>Free tools</span>
        </button>
      </div>

      {/* 3. HOW WELL-KNOWN SITES DO */}
      <section
        className="home-bench-section"
        data-mobile-pane="benchmarks"
        aria-label="How well-known sites do"
      >
        <div className="home-bench-header">
          <h2 className="home-bench-heading">How well-known sites do</h2>
          <button type="button" className="qf-link-btn" onClick={onOpenLeaderboard}>
            <span>Full leaderboard</span>
            <ArrowRight size={13} strokeWidth={2} />
          </button>
        </div>

        <div className="home-bench-card">
          <p className="home-bench-caption">
            {isSimple
              ? 'Pages behind the homepage that still use older locks.'
              : 'Addresses behind the homepage that are still exposed.'}
          </p>

          <div className="home-bench-list" role="list">
            {HOME_BENCHMARKS.map((site) => {
              const exposedPct = site.total > 0 ? Math.round((site.exposed / site.total) * 100) : 0;
              const isClean = site.exposed === 0;
              return (
                <button
                  key={site.domain}
                  type="button"
                  role="listitem"
                  className="home-bench-row"
                  onClick={() => onScanDomain(site.domain)}
                  title={`Run live scan of ${site.domain}`}
                >
                  <span className="home-bench-domain mono">{site.domain}</span>
                  <div className="home-bench-track" aria-hidden="true">
                    <div
                      className={`home-bench-bar${isClean ? ' is-good' : ' is-bad'}`}
                      style={{ width: isClean ? '2.2%' : `${Math.max(5, exposedPct)}%` }}
                    />
                  </div>
                  <span className="home-bench-ratio mono tabular">
                    {site.exposed}/{site.total}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {!isSimple && (
          <div className="home-cli-strip">
            <div className="home-cli-left">
              <Terminal size={13} strokeWidth={1.7} aria-hidden="true" />
              <span>Scan local repos &amp; ~/.ssh keys offline — keys never leave your laptop:</span>
            </div>
            <button type="button" className="home-cli-cmd mono" onClick={() => void handleCopyCli()}>
              <span>$ npx quantafeed-pqc-scan</span>
              {cliCopied ? (
                <Check size={12} strokeWidth={2} className="is-good-ink" />
              ) : (
                <Copy size={12} strokeWidth={1.6} />
              )}
            </button>
          </div>
        )}
      </section>

      {/* 4. UNBUNDLED FREE TOOLS & LIVE RESEARCH HUB */}
      <section
        className="home-tools-section"
        data-mobile-pane="tools"
        aria-label="Free security tools and 2026 research"
      >
        <div className="home-bench-header">
          <h2 className="home-bench-heading">Free standalone checkers &amp; 2026 benchmarks</h2>
          <a
            href="/reports/state-of-the-cdn-illusion-2026"
            className="qf-link-btn"
            onClick={(e) => {
              if (onNavigatePath) {
                e.preventDefault();
                onNavigatePath('/reports/state-of-the-cdn-illusion-2026');
              }
            }}
          >
            <span>50-domain CDN Illusion study</span>
            <ArrowRight size={13} strokeWidth={2} />
          </a>
        </div>

        <div className="seo-pill-cloud">
          {WEB_TOOL_PAGES.map((t) => (
            <a
              key={t.slug}
              href={t.path}
              className="qf-pill-btn sm"
              onClick={(e) => {
                if (onNavigatePath) {
                  e.preventDefault();
                  onNavigatePath(t.path);
                }
              }}
            >
              {t.shortName}
            </a>
          ))}
          <a
            href="/compare/pqc-scanners-2026"
            className="qf-pill-btn sm"
            onClick={(e) => {
              if (onNavigatePath) {
                e.preventDefault();
                onNavigatePath('/compare/pqc-scanners-2026');
              }
            }}
          >
            Compare PQC Scanners (2026)
          </a>
        </div>
      </section>
    </div>
  );
}
