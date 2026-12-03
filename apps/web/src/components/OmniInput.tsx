import { useState, type ClipboardEvent, type FormEvent, type KeyboardEvent } from 'react';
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
  paste_crypto: { label: '100% IN-BROWSER INSPECTOR', local: true },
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

  const intent: OmniIntent = value.trim() ? detectOmniInputIntent(value) : 'empty';
  const isMultiline = value.includes('\n') || value.length > 88;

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
    if (!trimmed) return;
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

  return (
    <section className={`hero-section${compact ? ' compact' : ''} no-print`}>
      {!compact && (
        <>
          <h1 className="hero-title">
            {isSimple
              ? 'Your homepage may look quantum-safe. The rest of your company might not be.'
              : "Your CDN is quantum-ready. Your company isn't."}
          </h1>
          <p className="hero-subtitle">
            {isSimple
              ? 'Type any website (your company, bank, or government portal) to see in plain English whether its front door, hidden web addresses, email, and third-party apps use modern quantum-safe encryption.'
              : 'Inspect any website, hidden subdomains, email & DNSSEC, SaaS stack, GitHub profile or repo — or paste a public key, JWT, or WireGuard config 100% locally in your browser.'}
          </p>
        </>
      )}

      <form className="omni-form" onSubmit={handleSubmit}>
        <div className={`omni-box${isMultiline ? ' multiline' : ''}`}>
          <Search size={17} strokeWidth={1.6} className="omni-icon" aria-hidden="true" />

          {isMultiline ? (
            <textarea
              className="omni-field"
              rows={Math.min(7, Math.max(3, value.split('\n').length + 1))}
              value={value}
              onChange={(e) => handleChange(e.target.value)}
              onPaste={handlePaste}
              onKeyDown={handleKeyDown}
              placeholder="Enter domain (stripe.com), @github-user, owner/repo, or paste SSH pubkey / JWT / PEM / wg0.conf…"
              aria-label="Universal post-quantum inspector input"
              spellCheck={false}
            />
          ) : (
            <input
              type="text"
              className="omni-field"
              value={value}
              onChange={(e) => handleChange(e.target.value)}
              onPaste={handlePaste}
              placeholder="yourcompany.com, @torvalds, owner/repo, or paste SSH pubkey / JWT / wg0.conf…"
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
              !compact && (
                <span className="intent-pill">DOMAIN · REPO · KEY PASTE</span>
              )
            )}

            {value && (
              <button
                type="button"
                className="btn btn-xs btn-ghost"
                onClick={() => setValue('')}
                aria-label="Clear input"
              >
                <X size={13} strokeWidth={1.6} />
              </button>
            )}

            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={busy || !value.trim()}
            >
              <span>{intent === 'paste_crypto' ? 'Inspect Locally' : 'Scan'}</span>
              <ArrowRight size={13} strokeWidth={1.8} />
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

            <span className="preset-sep" aria-hidden="true" />

            {SAMPLE_PASTES.map((sample) => (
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
              <Terminal size={14} strokeWidth={1.6} style={{ color: 'var(--ink-muted)' }} />
              <span className="cli-strip-label">Audit local machine &amp; repos offline:</span>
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
                    <Check size={12} strokeWidth={1.8} style={{ color: 'var(--status-cnsa2-fg)' }} />
                  ) : (
                    <Copy size={12} strokeWidth={1.5} style={{ color: 'var(--ink-muted)' }} />
                  )}
                </button>
              ))}
            </div>
            <span className="drop-hint">
              <FileUp size={13} strokeWidth={1.6} />
              <span>Drop quantafeed-report.json anywhere to merge locally</span>
            </span>
          </div>
        </>
      )}
    </section>
  );
}
