import { useEffect, useState } from 'react';
import {
  BarChart2,
  BookOpen,
  Code2,
  Columns2,
  FileText,
  Globe,
  KeyRound,
  LayoutGrid,
  LayoutDashboard,
  Mail,
  Menu,
  Moon,
  Puzzle,
  ShieldCheck,
  Sun,
  Upload,
  Wifi,
  Wrench,
  X,
} from 'lucide-react';
import { useAudience } from '../lib/audience';

export type NavView =
  | 'home'
  | 'domain'
  | 'paste'
  | 'github_user'
  | 'github_repo'
  | 'local'
  | 'compare'
  | 'verify'
  | 'network'
  | 'leaderboard'
  | 'guide'
  | 'size_guide'
  | 'tool'
  | 'fix'
  | 'scanner_compare'
  | 'cdn_report';

export type ScanTab = 'overview' | 'tls' | 'email' | 'login' | 'saas' | 'local' | 'fix_plan';

export interface SidebarCounts {
  activeDomain?: string;
  isDemo?: boolean;
  websiteExposed?: number;
  emailIssues?: number;
  loginExposed?: number;
  appsExposed?: number;
  codeFindings?: number;
  fixCount?: number;
}

interface SidebarProps {
  activeView: NavView;
  activeScanTab: ScanTab;
  counts: SidebarCounts;
  theme: 'light' | 'dark';
  onGoHome: () => void;
  onSelectScanTab: (tab: ScanTab) => void;
  onSelectView: (
    view: 'verify' | 'network' | 'leaderboard' | 'compare' | 'guide' | 'tool' | 'cdn_report' | 'scanner_compare',
  ) => void;
  onOpenExtensionModal: () => void;
  onTriggerImportJson: () => void;
  onToggleTheme: () => void;
}

function BrandMark() {
  return (
    <span className="qf-brand-mark" aria-hidden="true">
      <svg width="24" height="24" viewBox="0 0 24 24" fill="none">
        <rect width="24" height="24" rx="6" fill="#F05A4E" />
        <rect x="5" y="5" width="5.5" height="5.5" rx="1.4" fill="#FFFFFF" />
        <rect x="13.5" y="5" width="5.5" height="5.5" rx="1.4" fill="#FFFFFF" fillOpacity="0.45" />
        <rect x="5" y="13.5" width="5.5" height="5.5" rx="1.4" fill="#FFFFFF" fillOpacity="0.45" />
        <rect x="13.5" y="13.5" width="5.5" height="5.5" rx="1.4" fill="#FFFFFF" />
      </svg>
    </span>
  );
}

export function Sidebar({
  activeView,
  activeScanTab,
  counts,
  theme,
  onGoHome,
  onSelectScanTab,
  onSelectView,
  onOpenExtensionModal,
  onTriggerImportJson,
  onToggleTheme,
}: SidebarProps) {
  const { mode, isSimple, setMode } = useAudience();
  const [drawerOpen, setDrawerOpen] = useState(false);

  useEffect(() => {
    if (!drawerOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDrawerOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [drawerOpen]);

  const closeAnd = (fn: () => void) => {
    setDrawerOpen(false);
    fn();
  };

  const hasActiveScan = Boolean(counts.activeDomain);

  const scanItems: {
    id: ScanTab;
    label: string;
    icon: typeof Globe;
    badge?: number;
  }[] = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'tls', label: 'Website', icon: Globe, badge: counts.websiteExposed },
    { id: 'email', label: 'Email', icon: Mail, badge: counts.emailIssues },
    { id: 'login', label: 'Logins', icon: KeyRound, badge: counts.loginExposed },
    { id: 'saas', label: 'Apps you use', icon: LayoutGrid, badge: counts.appsExposed },
    { id: 'local', label: 'Code & keys', icon: Code2, badge: counts.codeFindings },
    { id: 'fix_plan', label: 'Fix plan', icon: Wrench },
  ];

  const renderNavBody = () => (
    <div className="qf-sidebar-inner">
      <div className="qf-sidebar-top">
        <button
          type="button"
          className="qf-brand-btn"
          onClick={() => closeAnd(onGoHome)}
          title="Return to QuantaFeed home"
        >
          <BrandMark />
          <span className="qf-brand-name">QUANTAFEED</span>
        </button>

        <nav className="qf-nav-section" aria-label="Scan sections">
          <div className="qf-nav-heading">
            <span>SCAN</span>
            {counts.activeDomain && (
              <span className="qf-nav-domain mono" title={counts.activeDomain}>
                {counts.isDemo ? 'sample' : counts.activeDomain}
              </span>
            )}
          </div>
          {scanItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeView === 'domain' && activeScanTab === item.id;
            const showBadge = hasActiveScan && typeof item.badge === 'number' && item.badge > 0;
            return (
              <button
                key={item.id}
                type="button"
                className={`qf-nav-item${isActive ? ' active' : ''}`}
                aria-current={isActive ? 'page' : undefined}
                onClick={() => closeAnd(() => onSelectScanTab(item.id))}
              >
                <Icon size={15} strokeWidth={1.7} className="qf-nav-icon" aria-hidden="true" />
                <span className="qf-nav-text">{item.label}</span>
                {showBadge && (
                  <span className="qf-nav-badge tabular" aria-label={`${item.badge} needing attention`}>
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <nav className="qf-nav-section" aria-label="Explore">
          <div className="qf-nav-heading">
            <span>EXPLORE</span>
          </div>
          <button
            type="button"
            className={`qf-nav-item is-featured${activeView === 'network' ? ' active' : ''}`}
            aria-current={activeView === 'network' ? 'page' : undefined}
            onClick={() => closeAnd(() => onSelectView('network'))}
          >
            <Wifi size={15} strokeWidth={1.85} className="qf-nav-icon is-live-icon" aria-hidden="true" />
            <span className="qf-nav-text">Test your network</span>
            <span className="qf-nav-live-dot" aria-hidden="true" title="Live browser & network check" />
          </button>
          <button
            type="button"
            className={`qf-nav-item${activeView === 'verify' ? ' active' : ''}`}
            aria-current={activeView === 'verify' ? 'page' : undefined}
            onClick={() => closeAnd(() => onSelectView('verify'))}
          >
            <ShieldCheck size={15} strokeWidth={1.7} className="qf-nav-icon" aria-hidden="true" />
            <span className="qf-nav-text">Pre-cutover verify</span>
          </button>
          <button
            type="button"
            className={`qf-nav-item${activeView === 'leaderboard' ? ' active' : ''}`}
            aria-current={activeView === 'leaderboard' ? 'page' : undefined}
            onClick={() => closeAnd(() => onSelectView('leaderboard'))}
          >
            <BarChart2 size={15} strokeWidth={1.7} className="qf-nav-icon" aria-hidden="true" />
            <span className="qf-nav-text">Leaderboard</span>
          </button>
          <button
            type="button"
            className={`qf-nav-item${activeView === 'compare' ? ' active' : ''}`}
            aria-current={activeView === 'compare' ? 'page' : undefined}
            onClick={() => closeAnd(() => onSelectView('compare'))}
          >
            <Columns2 size={15} strokeWidth={1.7} className="qf-nav-icon" aria-hidden="true" />
            <span className="qf-nav-text">Compare</span>
          </button>
          <button
            type="button"
            className={`qf-nav-item${activeView === 'tool' || activeView === 'fix' ? ' active' : ''}`}
            aria-current={activeView === 'tool' || activeView === 'fix' ? 'page' : undefined}
            onClick={() => closeAnd(() => onSelectView('tool'))}
          >
            <Wrench size={15} strokeWidth={1.7} className="qf-nav-icon" aria-hidden="true" />
            <span className="qf-nav-text">Free tools</span>
          </button>
          <button
            type="button"
            className={`qf-nav-item${activeView === 'cdn_report' ? ' active' : ''}`}
            aria-current={activeView === 'cdn_report' ? 'page' : undefined}
            onClick={() => closeAnd(() => onSelectView('cdn_report'))}
          >
            <FileText size={15} strokeWidth={1.7} className="qf-nav-icon" aria-hidden="true" />
            <span className="qf-nav-text">CDN Illusion study</span>
          </button>
          <button
            type="button"
            className={`qf-nav-item${activeView === 'guide' ? ' active' : ''}`}
            aria-current={activeView === 'guide' ? 'page' : undefined}
            onClick={() => closeAnd(() => onSelectView('guide'))}
          >
            <BookOpen size={15} strokeWidth={1.7} className="qf-nav-icon" aria-hidden="true" />
            <span className="qf-nav-text">Why it matters</span>
          </button>
        </nav>
      </div>

      <div className="qf-sidebar-footer">
        <div className="qf-mode-group" role="group" aria-label="Explanation detail level">
          <button
            type="button"
            className={`qf-mode-btn${mode === 'simple' ? ' active' : ''}`}
            aria-pressed={mode === 'simple'}
            onClick={() => setMode('simple')}
            title="Plain English with zero technical jargon"
          >
            Simple
          </button>
          <button
            type="button"
            className={`qf-mode-btn${mode === 'technical' ? ' active' : ''}`}
            aria-pressed={mode === 'technical'}
            onClick={() => setMode('technical')}
            title="Full cryptography, wire groups & NSA PP-26-4956 details"
          >
            Technical
          </button>
        </div>

        <div className="qf-utility-row">
          <button
            type="button"
            className="qf-util-btn"
            onClick={() => closeAnd(onTriggerImportJson)}
            title={isSimple ? 'Open saved report file' : 'Import quantafeed-report.json'}
          >
            <Upload size={13} strokeWidth={1.7} />
            <span>{isSimple ? 'File' : 'JSON'}</span>
          </button>
          <button
            type="button"
            className="qf-util-btn"
            onClick={() => closeAnd(onOpenExtensionModal)}
            title="Browser extension & live trust badge"
          >
            <Puzzle size={13} strokeWidth={1.7} />
            <span>Ext</span>
          </button>
          <button
            type="button"
            className="qf-util-btn icon-only"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            title={theme === 'dark' ? 'Switch to Daylight' : 'Switch to Dark'}
          >
            {theme === 'dark' ? <Sun size={14} strokeWidth={1.7} /> : <Moon size={14} strokeWidth={1.7} />}
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop persistent left sidebar */}
      <aside className="qf-sidebar no-print" aria-label="Primary navigation">
        {renderNavBody()}
      </aside>

      {/* Mobile sticky top bar */}
      <header className="qf-mobile-bar no-print">
        <button
          type="button"
          className="qf-brand-btn"
          onClick={() => closeAnd(onGoHome)}
          title="Return to QuantaFeed home"
        >
          <BrandMark />
          <span className="qf-brand-name">QUANTAFEED</span>
        </button>

        <div className="qf-mobile-bar-right">
          <div className="qf-mode-group compact" role="group" aria-label="Explanation detail level">
            <button
              type="button"
              className={`qf-mode-btn${mode === 'simple' ? ' active' : ''}`}
              aria-pressed={mode === 'simple'}
              onClick={() => setMode('simple')}
            >
              Simple
            </button>
            <button
              type="button"
              className={`qf-mode-btn${mode === 'technical' ? ' active' : ''}`}
              aria-pressed={mode === 'technical'}
              onClick={() => setMode('technical')}
            >
              Tech
            </button>
          </div>

          <button
            type="button"
            className="qf-util-btn icon-only"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          >
            {theme === 'dark' ? <Sun size={15} strokeWidth={1.7} /> : <Moon size={15} strokeWidth={1.7} />}
          </button>

          <button
            type="button"
            className="qf-util-btn icon-only"
            onClick={() => setDrawerOpen((v) => !v)}
            aria-expanded={drawerOpen}
            aria-label={drawerOpen ? 'Close navigation menu' : 'Open navigation menu'}
          >
            {drawerOpen ? <X size={16} strokeWidth={1.8} /> : <Menu size={16} strokeWidth={1.8} />}
          </button>
        </div>
      </header>

      {/* Mobile slide-over drawer */}
      {drawerOpen && (
        <div
          className="qf-drawer-backdrop no-print"
          onClick={(e) => {
            if (e.target === e.currentTarget) setDrawerOpen(false);
          }}
        >
          <div className="qf-drawer-sheet" role="dialog" aria-modal="true" aria-label="Navigation menu">
            {renderNavBody()}
          </div>
        </div>
      )}
    </>
  );
}
