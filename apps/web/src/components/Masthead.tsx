import { useEffect, useState } from 'react';
import {
  BarChart3,
  BookOpen,
  Columns2,
  Menu,
  Moon,
  Puzzle,
  Sun,
  Upload,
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
  | 'leaderboard'
  | 'guide';

interface MastheadProps {
  activeView: NavView;
  theme: 'light' | 'dark';
  onGoHome: () => void;
  onSelectView: (view: 'leaderboard' | 'compare' | 'guide') => void;
  onOpenExtensionModal: () => void;
  onTriggerImportJson: () => void;
  onToggleTheme: () => void;
}

export function Masthead({
  activeView,
  theme,
  onGoHome,
  onSelectView,
  onOpenExtensionModal,
  onTriggerImportJson,
  onToggleTheme,
}: MastheadProps) {
  const { mode, setMode } = useAudience();
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [menuOpen]);

  const handleMobileAction = (fn: () => void) => {
    setMenuOpen(false);
    fn();
  };

  return (
    <header className="masthead no-print">
      <div className="masthead-inner">
        <div className="masthead-brand">
          <button
            type="button"
            className="brand-button"
            onClick={() => handleMobileAction(onGoHome)}
            title="Return to quantafeed home"
          >
            <span className="brand-mark" aria-hidden="true">
              <svg width="24" height="24" viewBox="0 0 32 32" fill="none">
                <rect
                  width="32"
                  height="32"
                  rx="7"
                  fill={theme === 'dark' ? '#151B26' : '#0F131A'}
                  stroke={theme === 'dark' ? 'rgba(56,189,248,0.35)' : 'rgba(15,19,26,0.9)'}
                  strokeWidth="1.5"
                />
                <path
                  d="M9.5 11.75L16 8L22.5 11.75V20.25L16 24L9.5 20.25V11.75Z"
                  stroke="#F3F5F8"
                  strokeWidth="1.8"
                  strokeLinejoin="round"
                />
                <path
                  d="M16 8V24M9.5 11.75L22.5 20.25M22.5 11.75L9.5 20.25"
                  stroke="#38BDF8"
                  strokeWidth="1.35"
                />
                <circle cx="16" cy="16" r="2.2" fill="#F3F5F8" />
              </svg>
            </span>
            <span className="brand-wordmark">quantafeed</span>
          </button>
          <span className="advisory-tag">
            {mode === 'simple' ? 'PQC SAFETY' : 'NSA PP-26-4956'}
          </span>
        </div>

        <nav className="masthead-nav" aria-label="Primary navigation">
          <div className="mode-toggle" role="group" aria-label="Explanation detail level">
            <button
              type="button"
              className={`mode-toggle-btn${mode === 'simple' ? ' active' : ''}`}
              aria-pressed={mode === 'simple'}
              onClick={() => setMode('simple')}
              title="Plain English explanations for everyone"
            >
              Simple
            </button>
            <button
              type="button"
              className={`mode-toggle-btn${mode === 'technical' ? ' active' : ''}`}
              aria-pressed={mode === 'technical'}
              onClick={() => setMode('technical')}
              title="Full cryptography, hex groups & NSA PP-26-4956 details"
            >
              Technical
            </button>
          </div>

          <span className="nav-divider desktop-only" aria-hidden="true" />

          <div className="desktop-nav-links">
            <button
              type="button"
              className={`nav-btn${activeView === 'leaderboard' ? ' active' : ''}`}
              onClick={() => onSelectView('leaderboard')}
            >
              <BarChart3 size={14} strokeWidth={1.65} />
              <span className="nav-label">Leaderboard</span>
            </button>

            <button
              type="button"
              className={`nav-btn${activeView === 'guide' ? ' active' : ''}`}
              onClick={() => onSelectView('guide')}
            >
              <BookOpen size={14} strokeWidth={1.65} />
              <span className="nav-label">Why it matters</span>
            </button>

            <button
              type="button"
              className={`nav-btn${activeView === 'compare' ? ' active' : ''}`}
              onClick={() => onSelectView('compare')}
            >
              <Columns2 size={14} strokeWidth={1.65} />
              <span className="nav-label">Compare</span>
            </button>

            <button
              type="button"
              className="nav-btn"
              onClick={onOpenExtensionModal}
            >
              <Puzzle size={14} strokeWidth={1.65} />
              <span className="nav-label">Extension</span>
            </button>

            <button
              type="button"
              className="nav-btn"
              onClick={onTriggerImportJson}
              title="Import quantafeed-report.json locally in your browser"
            >
              <Upload size={14} strokeWidth={1.65} />
              <span className="nav-label">Import JSON</span>
            </button>
          </div>

          <span className="nav-divider desktop-only" aria-hidden="true" />

          <button
            type="button"
            className="nav-btn nav-btn-icon"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Precision Dark'}
          >
            {theme === 'dark' ? (
              <Sun size={15} strokeWidth={1.7} />
            ) : (
              <Moon size={15} strokeWidth={1.7} />
            )}
          </button>

          <button
            type="button"
            className="nav-btn nav-btn-icon mobile-menu-btn"
            onClick={() => setMenuOpen((o) => !o)}
            aria-expanded={menuOpen}
            aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'}
          >
            {menuOpen ? <X size={16} strokeWidth={1.8} /> : <Menu size={16} strokeWidth={1.8} />}
          </button>
        </nav>
      </div>

      {menuOpen && (
        <div className="mobile-nav-drawer" role="menu" aria-label="Mobile navigation">
          <button
            type="button"
            role="menuitem"
            className={`mobile-nav-item${activeView === 'leaderboard' ? ' active' : ''}`}
            onClick={() => handleMobileAction(() => onSelectView('leaderboard'))}
          >
            <BarChart3 size={16} strokeWidth={1.7} />
            <span>Leaderboard</span>
          </button>
          <button
            type="button"
            role="menuitem"
            className={`mobile-nav-item${activeView === 'guide' ? ' active' : ''}`}
            onClick={() => handleMobileAction(() => onSelectView('guide'))}
          >
            <BookOpen size={16} strokeWidth={1.7} />
            <span>Why it matters</span>
          </button>
          <button
            type="button"
            role="menuitem"
            className={`mobile-nav-item${activeView === 'compare' ? ' active' : ''}`}
            onClick={() => handleMobileAction(() => onSelectView('compare'))}
          >
            <Columns2 size={16} strokeWidth={1.7} />
            <span>Compare Websites</span>
          </button>
          <button
            type="button"
            role="menuitem"
            className="mobile-nav-item"
            onClick={() => handleMobileAction(onOpenExtensionModal)}
          >
            <Puzzle size={16} strokeWidth={1.7} />
            <span>Browser Extension &amp; Badge</span>
          </button>
          <button
            type="button"
            role="menuitem"
            className="mobile-nav-item"
            onClick={() => handleMobileAction(onTriggerImportJson)}
          >
            <Upload size={16} strokeWidth={1.7} />
            <span>Import JSON Report</span>
          </button>
        </div>
      )}
    </header>
  );
}
