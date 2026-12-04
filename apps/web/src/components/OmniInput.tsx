import {
  useEffect,
  useRef,
  useState,
  type ClipboardEvent,
  type FormEvent,
  type KeyboardEvent,
} from 'react';
import {
  Lock,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { detectOmniInputIntent } from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { CONTRAST_PRESETS, PRIVATE_KEY_RE, SAMPLE_PASTES, type PresetItem } from '../lib/samples';

export type OmniIntent = ReturnType<typeof detectOmniInputIntent>;

interface OmniInputProps {
  compact?: boolean;
  embedded?: boolean;
  initialValue?: string;
  busy?: boolean;
  onSubmitInput: (raw: string, intent: OmniIntent) => void;
  onSelectPreset: (preset: PresetItem) => void;
}

const INTENT_DISPLAY: Record<
  Exclude<OmniIntent, 'empty' | 'private_key'>,
  { simpleLabel: string; techLabel: string; local?: boolean }
> = {
  domain: { simpleLabel: 'Website', techLabel: 'DOMAIN' },
  github_user: { simpleLabel: 'GitHub Keys', techLabel: 'GITHUB KEYS' },
  github_repo: { simpleLabel: 'Code Repo', techLabel: 'REPO SCAN' },
  paste_crypto: { simpleLabel: 'Private Check', techLabel: 'LOCAL', local: true },
};

export function OmniInput({
  compact = false,
  embedded = false,
  initialValue = '',
  busy = false,
  onSubmitInput,
  onSelectPreset,
}: OmniInputProps) {
  const { isSimple } = useAudience();
  const [value, setValue] = useState(initialValue);
  const [privateKeyBlocked, setPrivateKeyBlocked] = useState(false);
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

  const demoPreset = CONTRAST_PRESETS.find((p) => p.kind === 'demo_acme');
  const visiblePresets: PresetItem[] = isSimple
    ? [
        ...CONTRAST_PRESETS.filter((p) => ['cloudflare.com', 'stripe.com', 'github.com'].includes(p.value)),
        ...(demoPreset ? [{ ...demoPreset, label: 'acme.example (sample)' }] : []),
      ]
    : [
        ...CONTRAST_PRESETS.filter((p) => ['cloudflare.com', 'github.com', '@torvalds'].includes(p.value)),
        ...(demoPreset ? [{ ...demoPreset, label: 'acme.example (sample)' }] : []),
        ...SAMPLE_PASTES.slice(0, 1),
      ];

  const intentBadge =
    intent !== 'empty' && intent !== 'private_key' ? INTENT_DISPLAY[intent] : null;

  const placeholderText = compact
    ? isSimple
      ? 'Scan another website…'
      : 'domain, @user, owner/repo, or paste key…'
    : isSimple
      ? 'example.com'
      : 'example.com, @torvalds, owner/repo, or paste key…';

  const submitLabel = intent === 'paste_crypto' ? 'Inspect' : 'Scan';

  return (
    <div className={`omni-wrap${compact ? ' is-compact' : ''}${embedded ? ' is-embedded' : ''} no-print`}>
      <form className="omni-form-row" onSubmit={handleSubmit}>
        <div className={`omni-input-shell${isMultiline ? ' multiline' : ''}`}>
          {compact && (
            <Search size={14} strokeWidth={1.7} className="omni-search-icon" aria-hidden="true" />
          )}

          {isMultiline ? (
            <textarea
              ref={textareaRef}
              className="omni-field mono"
              rows={Math.min(6, Math.max(3, value.split('\n').length + 1))}
              value={value}
              onChange={(e) => handleChange(e.target.value)}
              onPaste={handlePaste}
              onKeyDown={handleKeyDown}
              placeholder={placeholderText}
              aria-label="Check any website for quantum safety"
              spellCheck={false}
            />
          ) : (
            <input
              ref={inputRef}
              type="text"
              className="omni-field mono"
              value={value}
              onChange={(e) => handleChange(e.target.value)}
              onPaste={handlePaste}
              placeholder={placeholderText}
              aria-label="Check any website for quantum safety"
              spellCheck={false}
              autoComplete="off"
            />
          )}

          {intentBadge && (
            <span className={`intent-pill intent-${intent}`}>
              {intentBadge.local && <Lock size={10} strokeWidth={1.9} />}
              <span>{isSimple ? intentBadge.simpleLabel : intentBadge.techLabel}</span>
            </span>
          )}

          {value && (
            <button
              type="button"
              className="omni-clear-btn"
              onClick={() => {
                setValue('');
                (textareaRef.current ?? inputRef.current)?.focus();
              }}
              aria-label="Clear input"
            >
              <X size={14} strokeWidth={1.8} />
            </button>
          )}
        </div>

        <button
          type="submit"
          className={`omni-scan-btn${compact ? ' compact' : ''}`}
          disabled={busy}
        >
          {busy ? 'Scanning…' : submitLabel}
        </button>
      </form>

      {privateKeyBlocked && (
        <div className="privacy-shield-alert" role="alert">
          <div className="privacy-shield-body">
            <ShieldAlert size={16} strokeWidth={1.8} style={{ flexShrink: 0, marginTop: 2 }} />
            <div>
              <div className="privacy-shield-title">
                {isSimple
                  ? 'Private key blocked — nothing left your computer'
                  : 'Private Key Intercepted & Scrubbed Locally — Zero Bytes Transmitted'}
              </div>
              <p className="privacy-shield-desc">
                {isSimple ? (
                  <>
                    Cleared immediately inside your browser. To check private keys safely offline,
                    run <span className="mono">npx quantafeed-pqc-scan</span>.
                  </>
                ) : (
                  <>
                    Detected <span className="mono">-----BEGIN … PRIVATE KEY-----</span>. Buffer
                    cleared locally with zero network transmission. Run{' '}
                    <span className="mono">npx quantafeed-pqc-scan</span> offline.
                  </>
                )}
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
        <div className="omni-presets" aria-label="Try examples">
          {visiblePresets.map((preset) => (
            <button
              key={preset.label}
              type="button"
              className={`omni-preset-pill mono${preset.kind === 'paste' ? ' is-local' : ''}`}
              title={preset.hint}
              onClick={() => {
                setValue(preset.value);
                onSelectPreset(preset);
              }}
            >
              {preset.kind === 'paste' && <Lock size={10} strokeWidth={1.8} />}
              <span>{preset.label}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
