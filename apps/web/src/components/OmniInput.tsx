import {
  useEffect,
  useRef,
  useState,
  type ClipboardEvent,
  type FormEvent,
  type KeyboardEvent,
} from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  FileUp,
  Lock,
  Search,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react';
import { detectOmniInputIntent } from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { CONTRAST_PRESETS, PRIVATE_KEY_RE, SAMPLE_PASTES, type PresetItem } from '../lib/samples';
import { copyToClipboard } from '../lib/exporters';

export type OmniIntent = ReturnType<typeof detectOmniInputIntent>;

interface OmniInputProps {
  compact?: boolean;
  initialValue?: string;
  busy?: boolean;
  onSubmitInput: (raw: string, intent: OmniIntent) => void;
  onSelectPreset: (preset: PresetItem) => void;
}

const INTENT_DISPLAY: Record<
  Exclude<OmniIntent, 'empty' | 'private_key'>,
  { label: string; local?: boolean }
> = {
  domain: { label: 'DOMAIN AUDIT' },
  github_user: { label: 'GITHUB KEYS' },
  github_repo: { label: 'REPO SCAN' },
  paste_crypto: { label: 'LOCAL INSPECTOR', local: true },
};

export function OmniInput({
  compact = false,
  initialValue = '',
  busy = false,
  onSubmitInput,
  onSelectPreset,
}: OmniInputProps) {
  const { isSimple } = useAudience();
  const [value, setValue] = useState(initialValue);
  const [privateKeyBlocked, setPrivateKeyBlocked] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const intent: OmniIntent = value.trim() ? detectOmniInputIntent(value) : 'empty';
  const isMultiline = value.includes('\n') || value.length > 88;

  // Power-user "/" shortcut to focus the universal search bar
  useEffect(() => {
    const onGlobalKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) {
        return;
      }
      e.preventDefault();
      (textareaRef.current ?? inputRef.current)?.focus();
    };
    window.addEventListener('keydown', onGlobalKeyDown);
    return () => window.removeEventListener('keydown', onGlobalKeyDown);
  }, []);

  const triggerPrivacyShield = () => {
    setValue('');
    setPrivateKeyBlocked(true);
  };

  const handleChange = (next: string) => {
    if (PRIVATE_KEY_RE.test(next) || detectOmniInputIntent(next) === 'private_key') {
      triggerPrivacyShield();
      return;
    }
    if (privateKeyBlocked) setPrivateKeyBlocked(false);
    setValue(next);
  };

  const handlePaste = (e: ClipboardEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    const pasted = e.clipboardData.getData('text');
    if (PRIVATE_KEY_RE.test(pasted) || detectOmniInputIntent(pasted) === 'private_key') {
      e.preventDefault();
      triggerPrivacyShield();
    }
  };

  const submitCurrent = () => {
    const trimmed = value.trim();
    if (!trimmed) {
      (textareaRef.current ?? inputRef.current)?.focus();
      return;
    }
    if (PRIVATE_KEY_RE.test(trimmed)) {
      triggerPrivacyShield();
      return;
    }
    const resolvedIntent = detectOmniInputIntent(trimmed);
    if (resolvedIntent === 'private_key') {
      triggerPrivacyShield();
      return;
    }
    if (resolvedIntent === 'empty') return;
    onSubmitInput(trimmed, resolvedIntent);
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    submitCurrent();
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey || !e.shiftKey)) {
      if (!isMultiline || e.metaKey || e.ctrlKey) {
        e.preventDefault();
        submitCurrent();
      }
    }
  };

  const handleCopyCli = async (cmd: string) => {
    const ok = await copyToClipboard(cmd);
    if (ok) {
      setCopiedCmd(cmd);
      window.setTimeout(() => setCopiedCmd((cur) => (cur === cmd ? null : cur)), 1600);
    }
  };

  const intentBadge =
    intent !== 'empty' && intent !== 'private_key' ? INTENT_DISPLAY[intent] : null;

  const placeholderText = isSimple
    ? 'Enter any website (stripe.com, github.com) or paste a key…'
    : 'stripe.com, @torvalds, owner/repo, or paste SSH key / JWT / wg0.conf…';

  return (
    <section className={`hero-section${compact ? ' compact' : ''} no-print`}>
      {!compact && (
        <div className="hero-copy">
          <h1 className="hero-title">
            {isSimple
              ? "Your homepage looks quantum-safe. Your company isn't."
              : "Your CDN is quantum-ready. Your company isn't."}
          </h1>
          <p className="hero-subtitle">
            {isSimple
              ? 'Check any website in 30 seconds to see whether its front door, hidden subdomains, email, and third-party apps use quantum-safe encryption.'
              : 'Live RFC 10024 TLS 1.3 wire probes across apex, CT subdomains, DNSSEC, SaaS vendors, GitHub repos — or local in-browser key inspection.'}
          </p>
        </div>
      )}

      <form className="omni-form" onSubmit={handleSubmit}>
        <div className={`omni-box${isMultiline ? ' multiline' : ''}`}>
          <Search size={17} strokeWidth={1.7} className="omni-icon" aria-hidden="true" />

          {isMultiline ? (
            <textarea
              ref={textareaRef}
              className="omni-field"
              rows={Math.min(7, Math.max(3, value.split('\n').length + 1))}
              value={value}
              onChange={(e) => handleChange(e.target.value)}
              onPaste={handlePaste}
              onKeyDown={handleKeyDown}
              placeholder={placeholderText}
              aria-label="Universal post-quantum inspector input"
              spellCheck={false}
            />
          ) : (
            <input
              ref={inputRef}
              type="text"
              className="omni-field"
              value={value}
              onChange={(e) => handleChange(e.target.value)}
              onPaste={handlePaste}
              placeholder={placeholderText}
              aria-label="Universal post-quantum inspector input"
              spellCheck={false}
              autoComplete="off"
            />
          )}

          <div className="omni-controls">
            {intentBadge ? (
              <span className={`intent-pill intent-${intent}`}>
                {intentBadge.local && <Lock size={11} strokeWidth={1.8} />}
                <span>{intentBadge.label}</span>
              </span>
            ) : (
              <kbd className="kbd-hint" aria-hidden="true" title="Press / to focus search">
                /
              </kbd>
            )}

            {value && (
              <button
                type="button"
                className="btn btn-xs btn-ghost omni-clear-btn"
                onClick={() => {
                  setValue('');
                  (textareaRef.current ?? inputRef.current)?.focus();
                }}
                aria-label="Clear input"
              >
                <X size={14} strokeWidth={1.7} />
              </button>
            )}

            <button
              type="submit"
              className="btn btn-primary btn-sm omni-submit-btn"
              disabled={busy}
            >
              <span>{intent === 'paste_crypto' ? 'Inspect' : 'Scan'}</span>
              <ArrowRight size={13} strokeWidth={2} />
            </button>
          </div>
        </div>
      </form>

      {privateKeyBlocked && (
        <div className="privacy-shield-alert" role="alert">
          <div className="privacy-shield-body">
            <ShieldAlert size={18} strokeWidth={1.8} style={{ flexShrink: 0, marginTop: 2 }} />
            <div>
              <div className="privacy-shield-title">
                Private Key Intercepted &amp; Scrubbed Locally — Zero Bytes Transmitted
              </div>
              <p className="privacy-shield-desc">
                Your paste contained a <span className="mono">-----BEGIN … PRIVATE KEY-----</span>{' '}
                header. The input buffer was cleared immediately inside your browser and no network
                request was made. Never paste private keys into web tools — run{' '}
                <span className="mono">npx quantafeed</span> offline to audit local{' '}
                <span className="mono">~/.ssh</span> and repo files safely.
              </p>
            </div>
          </div>
          <button
            type="button"
            className="btn btn-xs btn-ghost"
            onClick={() => setPrivateKeyBlocked(false)}
            aria-label="Dismiss privacy alert"
          >
            <X size={14} strokeWidth={1.6} />
          </button>
        </div>
      )}

      {!compact && (
        <>
          <div className="presets-row">
            <span className="presets-label">Try:</span>
            {CONTRAST_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                className={`preset-chip${preset.highlighted ? ' highlighted' : ''}`}
                title={preset.hint}
                onClick={() => {
                  setValue(preset.value);
                  onSelectPreset(preset);
                }}
              >
                {preset.label}
              </button>
            ))}

            {!isSimple &&
              SAMPLE_PASTES.map((sample) => (
                <button
                  key={sample.label}
                  type="button"
                  className="preset-chip sample"
                  title="Runs 100% locally in your browser — zero network calls"
                  onClick={() => {
                    setValue(sample.value);
                    onSelectPreset(sample);
                  }}
                >
                  <Lock size={11} strokeWidth={1.7} />
                  <span>{sample.label}</span>
                </button>
              ))}
          </div>

          <div className="cli-strip">
            <div className="cli-strip-left">
              <Terminal size={14} strokeWidth={1.7} className="cli-strip-icon" />
              <span className="cli-strip-label">Offline CLI &amp; local repo audit:</span>
              {(['npx quantafeed', 'npx quantafeed --ui'] as const).map((cmd) => (
                <button
                  key={cmd}
                  type="button"
                  className="cli-chip"
                  onClick={() => handleCopyCli(cmd)}
                  title={`Copy "${cmd}"`}
                >
                  <span className="prompt-char">$</span>
                  <span>{cmd}</span>
                  {copiedCmd === cmd ? (
                    <Check size={12} strokeWidth={2} style={{ color: 'var(--status-cnsa2-fg)' }} />
                  ) : (
                    <Copy size={12} strokeWidth={1.6} style={{ color: 'var(--ink-muted)' }} />
                  )}
                </button>
              ))}
            </div>
            <span className="drop-hint">
              <FileUp size={13} strokeWidth={1.65} />
              <span>Drop quantafeed-report.json anywhere</span>
            </span>
          </div>
        </>
      )}
    </section>
  );
}
