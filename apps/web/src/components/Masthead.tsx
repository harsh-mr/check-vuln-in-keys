import {
  BarChart3,
  Columns2,
  Moon,
  Puzzle,
  Sun,
  Upload,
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
  | 'leaderboard';

interface MastheadProps {
  activeView: NavView;
  theme: 'light' | 'dark';
  onGoHome: () => void;
  onSelectView: (view: 'leaderboard' | 'compare') => void;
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

  return (
    <header className="masthead no-print">
      <div className="masthead-inner">
        <div className="masthead-brand">
          <button
            type="button"
            className="brand-button"
            onClick={onGoHome}
            title="Return to quantafeed home"
          >
            <span className="brand-mark" aria-hidden="true">
              <svg width="22" height="22" viewBox="0 0 32 32" fill="none">
                <rect width="32" height="32" rx="6" fill="currentColor" />
                <path
                  d="M9.5 11.75L16 8L22.5 11.75V20.25L16 24L9.5 20.25V11.75Z"
                  stroke={theme === 'dark' ? '#0F1115' : '#F7F6F2'}
                  strokeWidth="1.9"
                  strokeLinejoin="round"
                />
                <path
                  d="M16 8V24M9.5 11.75L22.5 20.25M22.5 11.75L9.5 20.25"
                  stroke={theme === 'dark' ? '#1D4ED8' : '#60A5FA'}
                  strokeWidth="1.35"
                />
                <circle cx="16" cy="16" r="2.2" fill={theme === 'dark' ? '#0F1115' : '#F7F6F2'} />
              </svg>
            </span>
            <span>quantafeed</span>
          </button>
          <span className="advisory-tag">
            {mode === 'simple' ? 'QUANTUM SAFETY CHECK' : 'NSA PP-26-4956 · DEC 2026'}
          </span>
        </div>

        <nav className="masthead-nav" aria-label="Primary navigation">
          <div className="mode-toggle" role="group" aria-label="Explanation detail level">
            <button
              type="button"
              className={`mode-toggle-btn${mode === 'simple' ? ' active' : ''}`}
              onClick={() => setMode('simple')}
              title="Plain English explanations for everyone"
            >
              Simple
            </button>
            <button
              type="button"
              className={`mode-toggle-btn${mode === 'technical' ? ' active' : ''}`}
              onClick={() => setMode('technical')}
              title="Full cryptography, hex groups & NSA PP-26-4956 details"
            >
              Technical
            </button>
          </div>

          <span className="nav-divider" aria-hidden="true" />

          <button
            type="button"
            className={`nav-btn${activeView === 'leaderboard' ? ' active' : ''}`}
            onClick={() => onSelectView('leaderboard')}
          >
            <BarChart3 size={14} strokeWidth={1.6} />
            <span className="nav-label">Leaderboard</span>
          </button>

          <button
            type="button"
            className={`nav-btn${activeView === 'compare' ? ' active' : ''}`}
            onClick={() => onSelectView('compare')}
          >
            <Columns2 size={14} strokeWidth={1.6} />
            <span className="nav-label">Compare</span>
          </button>

          <button
            type="button"
            className="nav-btn"
            onClick={onOpenExtensionModal}
          >
            <Puzzle size={14} strokeWidth={1.6} />
            <span className="nav-label">Extension</span>
          </button>

          <button
            type="button"
            className="nav-btn"
            onClick={onTriggerImportJson}
            title="Import quantafeed-report.json locally in your browser"
          >
            <Upload size={14} strokeWidth={1.6} />
            <span className="nav-label">Import JSON</span>
          </button>

          <span className="nav-divider" aria-hidden="true" />

          <button
            type="button"
            className="nav-btn nav-btn-icon"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to alabaster light theme' : 'Switch to dark theme'}
            title={theme === 'dark' ? 'Switch to Alabaster Light' : 'Switch to Precision Dark'}
          >
            {theme === 'dark' ? (
              <Sun size={15} strokeWidth={1.6} />
            ) : (
              <Moon size={15} strokeWidth={1.6} />
            )}
          </button>
        </nav>
      </div>
    </header>
  );
}
