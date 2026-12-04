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
  Lock,
  Search,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react';
import { detectOmniInputIntent } from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { CONTRAST_PRESETS, PRIVATE_KEY_RE, SAMPLE_PASTES, type PresetItem } from '../lib/samples';
import { TOP_BENCHMARKS } from '../lib/verdict';
import { copyToClipboard } from '../lib/exporters';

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
  domain: { simpleLabel: 'Website', techLabel: 'DOMAIN AUDIT' },
  github_user: { simpleLabel: 'GitHub Keys', techLabel: 'GITHUB KEYS' },
  github_repo: { simpleLabel: 'Code Repo', techLabel: 'REPO SCAN' },
  paste_crypto: { simpleLabel: 'Private Check', techLabel: 'LOCAL INSPECTOR', local: true },
};

const BENCHMARK_SCORES = new Map(TOP_BENCHMARKS.map((b) => [b.domain, b.score]));

function scoreTone(score: number): 'good' | 'warn' | 'bad' {
  if (score >= 80) return 'good';
  if (score >= 55) return 'warn';
  return 'bad';
}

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
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const [showAllExamples, setShowAllExamples] = useState(false);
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

  // Real benchmark presets first so visitors immediately compare scores & test their own domain.
  const googlePreset: PresetItem = {
    label: 'google.com',
    value: 'google.com',
    kind: 'domain',
    hint: 'Live scan of google.com',
  };
  const demoPreset = CONTRAST_PRESETS.find((p) => p.kind === 'demo_acme');
  const primaryPresets: PresetItem[] = [
    googlePreset,
    ...CONTRAST_PRESETS.filter((p) =>
      ['cloudflare.com', 'stripe.com', 'github.com'].includes(p.value),
    ),
  ];
  const extraPresets: PresetItem[] = [
    ...(demoPreset ? [demoPreset] : []),
    ...CONTRAST_PRESETS.filter(
      (p) => !['cloudflare.com', 'stripe.com', 'github.com', 'acme.example'].includes(p.value),
    ),
    ...(isSimple ? [] : SAMPLE_PASTES),
  ];
  const visiblePresets = showAllExamples ? [...primaryPresets, ...extraPresets] : primaryPresets;

  const intentBadge =
    intent !== 'empty' && intent !== 'private_key' ? INTENT_DISPLAY[intent] : null;

  const placeholderText = isSimple
    ? 'yourcompany.com'
    : 'stripe.com, @torvalds, owner/repo, or paste SSH key / JWT / wg0.conf…';

  const submitLabel =
    intent === 'paste_crypto'
      ? 'Inspect'
      : isSimple && !compact
        ? 'Check free'
        : 'Scan';

  return (
    <section
      className={`hero-section${compact ? ' compact' : ''}${embedded ? ' embedded' : ''} no-print`}
    >
      {!compact && (
        <div className="hero-copy">
          <h1 className="hero-title">
            {isSimple ? (
              <>
                Your homepage passes.
                <br />
                Most of your company doesn&apos;t.
              </>
            ) : (
              <>
                Your CDN passes.
                <br />
                Your infrastructure may not.
              </>
            )}
          </h1>
          <p className="hero-subtitle">
            {isSimple
              ? 'Free 30-second check of your website, hidden pages, email, and apps — with a 1-click fix you can hand to your developer.'
              : 'Live RFC 10024 TLS 1.3 ML-KEM probes across apex, CT subdomains, DNSSEC, DKIM, and SaaS vendors — with copy-paste fixes & AI agent prompts.'}
          </p>
        </div>
      )}

      <form className="omni-form" onSubmit={handleSubmit}>
        <div className={`omni-box${isMultiline ? ' multiline' : ''}`}>
          <Search size={16} strokeWidth={1.7} className="omni-icon" aria-hidden="true" />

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
              aria-label="Check any website for quantum safety"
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
              aria-label="Check any website for quantum safety"
              spellCheck={false}
              autoComplete="off"
            />
          )}

          <div className="omni-controls">
            {intentBadge ? (
              <span className={`intent-pill intent-${intent}`}>
                {intentBadge.local && <Lock size={11} strokeWidth={1.8} />}
                <span>{isSimple ? intentBadge.simpleLabel : intentBadge.techLabel}</span>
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
              <span>{submitLabel}</span>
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
                {isSimple
                  ? 'Private key blocked — nothing left your computer'
                  : 'Private Key Intercepted & Scrubbed Locally — Zero Bytes Transmitted'}
              </div>
              <p className="privacy-shield-desc">
                {isSimple ? (
                  <>
                    We cleared that immediately in your browser so your secret never touches the
                    internet. To check private keys safely offline, run{' '}
                    <span className="mono">npx quantafeed-pqc-scan</span> on your own computer.
                  </>
                ) : (
                  <>
                    Your paste contained a <span className="mono">-----BEGIN … PRIVATE KEY-----</span>{' '}
                    header. The input buffer was cleared immediately inside your browser and no
                    network request was made. Run <span className="mono">npx quantafeed-pqc-scan</span>{' '}
                    offline to audit local <span className="mono">~/.ssh</span> and repo files.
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
        <>
          <div className="presets-row" aria-label="Try live benchmarks">
            {visiblePresets.map((preset) => {
              const score =
                preset.kind === 'demo_acme'
                  ? 55
                  : BENCHMARK_SCORES.get(preset.value);
              return (
                <button
                  key={preset.label}
                  type="button"
                  className={`preset-chip${preset.kind === 'paste' ? ' sample' : ''}`}
                  title={
                    preset.kind === 'paste'
                      ? 'Runs 100% locally in your browser — zero network calls'
                      : preset.hint
                  }
                  onClick={() => {
                    setValue(preset.value);
                    onSelectPreset(preset);
                  }}
                >
                  {preset.kind === 'paste' && <Lock size={11} strokeWidth={1.7} />}
                  <span>{preset.kind === 'demo_acme' ? 'acme.example' : preset.label}</span>
                  {typeof score === 'number' && (
                    <span className="preset-score" data-tone={scoreTone(score)}>
                      {score}
                    </span>
                  )}
                </button>
              );
            })}
            {!isSimple && extraPresets.length > 0 && (
              <button
                type="button"
                className="preset-more"
                aria-expanded={showAllExamples}
                onClick={() => setShowAllExamples((v) => !v)}
              >
                {showAllExamples ? 'Fewer' : `+${extraPresets.length} more`}
              </button>
            )}
          </div>

          {!isSimple && (
            <div className="cli-inline-row">
              <Terminal size={13} strokeWidth={1.7} className="cli-strip-icon" aria-hidden="true" />
              <span className="cli-strip-label">Offline CLI &amp; repo audit:</span>
              <button
                type="button"
                className="cli-chip"
                onClick={() => handleCopyCli('npx quantafeed-pqc-scan')}
                title='Copy "npx quantafeed-pqc-scan" (add --ui to open results in your browser)'
              >
                <span className="prompt-char">$</span>
                <span>npx quantafeed-pqc-scan</span>
                {copiedCmd === 'npx quantafeed-pqc-scan' ? (
                  <Check size={12} strokeWidth={2} style={{ color: 'var(--status-cnsa2-fg)' }} />
                ) : (
                  <Copy size={12} strokeWidth={1.6} style={{ color: 'var(--ink-muted)' }} />
                )}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
