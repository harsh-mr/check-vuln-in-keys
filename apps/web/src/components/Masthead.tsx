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
  const { mode, isSimple, setMode } = useAudience();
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
                  x="0.75"
                  y="0.75"
                  width="30.5"
                  height="30.5"
                  rx="6.25"
                  fill={theme === 'dark' ? '#1D1E21' : '#0A0D12'}
                  stroke={theme === 'dark' ? '#3A3B44' : '#0A0D12'}
                  strokeWidth="1.5"
                />
                <path
                  d="M9.5 11.75L16 8L22.5 11.75V20.25L16 24L9.5 20.25V11.75Z"
                  stroke="#F4F4F6"
                  strokeWidth="1.8"
                  strokeLinejoin="round"
                />
                <path
                  d="M16 8V24M9.5 11.75L22.5 20.25M22.5 11.75L9.5 20.25"
                  stroke="#787886"
                  strokeWidth="1.2"
                />
                <circle cx="16" cy="16" r="2.2" fill="#10B981" />
              </svg>
            </span>
            <span className="brand-wordmark">quantafeed</span>
          </button>
          {!isSimple && <span className="advisory-tag">NSA PP-26-4956</span>}
        </div>

        <nav className="masthead-nav" aria-label="Primary navigation">
          <div className="desktop-nav-links">
            <button
              type="button"
              className={`nav-btn${activeView === 'leaderboard' ? ' active' : ''}`}
              onClick={() => onSelectView('leaderboard')}
            >
              <BarChart3 size={14} strokeWidth={1.65} />
              <span className="nav-label">{isSimple ? 'Top Sites' : 'Leaderboard'}</span>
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
              className={`nav-btn${activeView === 'guide' ? ' active' : ''}`}
              onClick={() => onSelectView('guide')}
            >
              <BookOpen size={14} strokeWidth={1.65} />
              <span className="nav-label">Why it matters</span>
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
              title={
                isSimple
                  ? 'Open a saved report file privately in your browser'
                  : 'Import quantafeed-report.json locally in your browser'
              }
            >
              <Upload size={14} strokeWidth={1.65} />
              <span className="nav-label">{isSimple ? 'Open File' : 'Import JSON'}</span>
            </button>
          </div>

          <span className="nav-divider desktop-only" aria-hidden="true" />

          <div className="mode-toggle" role="group" aria-label="Explanation detail level">
            <button
              type="button"
              className={`mode-toggle-btn${mode === 'simple' ? ' active' : ''}`}
              aria-pressed={mode === 'simple'}
              onClick={() => setMode('simple')}
              title="Plain English with zero technical jargon"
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

          <button
            type="button"
            className="nav-btn nav-btn-icon"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to daylight theme' : 'Switch to carbon dark theme'}
            title={theme === 'dark' ? 'Switch to Daylight' : 'Switch to Matte Carbon'}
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
            <span>{isSimple ? 'Top Sites' : 'Leaderboard'}</span>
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
            className={`mobile-nav-item${activeView === 'guide' ? ' active' : ''}`}
            onClick={() => handleMobileAction(() => onSelectView('guide'))}
          >
            <BookOpen size={16} strokeWidth={1.7} />
            <span>Why it matters</span>
          </button>
          <button
            type="button"
            role="menuitem"
            className="mobile-nav-item"
            onClick={() => handleMobileAction(onOpenExtensionModal)}
          >
            <Puzzle size={16} strokeWidth={1.7} />
            <span>{isSimple ? 'Chrome Extension' : 'Browser Extension & Badge'}</span>
          </button>
          <button
            type="button"
            role="menuitem"
            className="mobile-nav-item"
            onClick={() => handleMobileAction(onTriggerImportJson)}
          >
            <Upload size={16} strokeWidth={1.7} />
            <span>{isSimple ? 'Open Saved Report' : 'Import JSON Report'}</span>
          </button>
        </div>
      )}
    </header>
  );
}
