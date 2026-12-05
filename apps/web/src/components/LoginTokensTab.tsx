import { Fragment, useState } from 'react';
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Info } from 'lucide-react';
import {
  estimateJwtTokenHeadroom,
  type IdentityProviderFinding,
  type IdentityTokenAudit,
  type JwkKeyFinding,
  type RemediationDiff,
} from '@quantafeed/core/browser';
import { useAudience } from '../lib/audience';
import { statusLabel, verdictToTone } from '../lib/scan-model';
import { AreaSummaryCard, type SummaryBarRow, type SummaryTone } from './AreaSummaryCard';
import { DiffBlock } from './DiffBlock';

interface LoginTokensTabProps {
  domain: string;
  identity?: IdentityTokenAudit;
  streaming?: boolean;
  onNavigatePath?: (path: string) => void;
}

interface KeyRow {
  id: string;
  provider: IdentityProviderFinding;
  issuerHost: string;
  key: JwkKeyFinding;
  index: number;
  tone: SummaryTone;
  changeTo: string;
  simpleNow: string;
  simpleChangeTo: string;
  remediation?: RemediationDiff;
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

function remediationIdFor(k: JwkKeyFinding): string | null {
  if (k.leaksSecret) return 'identity-jwks-secret-leak';
  if (k.verdict === 'PP_26_4956_EXPOSED') {
    if (k.use === 'enc') return 'identity-classical-encryption';
    return k.kty === 'RSA' ? 'identity-rsa-legacy-signing' : 'identity-ecc256-signing';
  }
  if (k.verdict === 'CNSA_1_INTERIM' && k.use !== 'enc') return 'identity-plan-mldsa';
  return null;
}

function targetFor(k: JwkKeyFinding, tone: SummaryTone): { changeTo: string; simpleChangeTo: string } {
  if (k.leaksSecret) return { changeTo: 'Remove + rotate', simpleChangeTo: 'Take down now' };
  if (tone === 'good' || tone === 'unknown') return { changeTo: '', simpleChangeTo: '' };
  if (k.use === 'enc') return { changeTo: 'P-384 → ML-KEM', simpleChangeTo: 'Quantum-safe' };
  if (tone === 'warn') return { changeTo: 'ML-DSA-87', simpleChangeTo: 'Quantum-safe' };
  return k.kty === 'RSA'
    ? { changeTo: 'RSA-3072+ → ML-DSA', simpleChangeTo: 'Stronger key' }
    : { changeTo: 'ES384 → ML-DSA', simpleChangeTo: 'Stronger key' };
}

function simpleNowFor(k: JwkKeyFinding, tone: SummaryTone): string {
  if (k.leaksSecret) return 'Secret is public';
  if (tone === 'good') return 'Quantum-safe key';
  if (tone === 'warn') return 'Interim key';
  if (tone === 'bad') return 'Older key';
  return 'Unknown key';
}

export function LoginTokensTab({ domain, identity, streaming, onNavigatePath }: LoginTokensTabProps) {
  const { isSimple } = useAudience();
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (!identity) {
    return (
      <div className="qf-card-panel">
        <div className="clean-empty-state">
          {streaming
            ? isSimple
              ? 'Looking for how this site signs people in…'
              : 'Probing /.well-known/openid-configuration and oauth-authorization-server on the domain and login subdomains…'
            : isSimple
              ? 'The login check did not run for this report.'
              : 'No login-token audit in this report (it may predate the check, or the scan ended first).'}
        </div>
      </div>
    );
  }

  if (identity.providers.length === 0) {
    return (
      <div className="area-page-stack">
        <div className="qf-card-panel">
          <div className="clean-empty-state">
            {isSimple
              ? `We didn't find a public sign-in setup for ${domain}. That's normal for sites without a login, or ones that use a sign-in service on a different domain.`
              : identity.summary}
          </div>
        </div>
        {!isSimple && identity.urlsChecked.length > 0 && (
          <div className="port25-notice subtle">
            <Info size={14} strokeWidth={1.7} style={{ flexShrink: 0, marginTop: 2 }} />
            <span className="mono" style={{ fontSize: 11.5 }}>
              Checked {identity.urlsChecked.length} URLs: {identity.urlsChecked.join(' · ')}
            </span>
          </div>
        )}
      </div>
    );
  }

  const remById = new Map(identity.remediations.map((r) => [r.id, r]));
  const rows: KeyRow[] = identity.providers.flatMap((provider) =>
    provider.keys.map((key, index) => {
      const tone: SummaryTone = key.leaksSecret ? 'bad' : verdictToTone(key.verdict);
      const remId = remediationIdFor(key);
      return {
        id: `${provider.configUrl}#${index}:${key.kid ?? ""}`,
        provider,
        issuerHost: hostOf(provider.issuer),
        key,
        index,
        tone,
        simpleNow: simpleNowFor(key, tone),
        ...targetFor(key, tone),
        remediation: remId ? remById.get(remId) : undefined,
      };
    }),
  );
  const providersWithoutKeys = identity.providers.filter((p) => p.keys.length === 0);

  const toneOrder: Record<SummaryTone, number> = { bad: 0, warn: 1, unknown: 2, good: 3 };
  const sortedRows = [...rows].sort((a, b) => toneOrder[a.tone] - toneOrder[b.tone]);
  const count = (t: SummaryTone) => rows.filter((r) => r.tone === t).length;
  const total = Math.max(1, rows.length);
  const bars: SummaryBarRow[] = (
    [
      ['bad', isSimple ? 'Needs upgrade' : 'Outdated'],
      ['warn', isSimple ? 'Halfway' : 'Stopgap'],
      ['good', isSimple ? 'Future-proof' : 'Safe'],
      ['unknown', 'Not checked'],
    ] as const
  )
    .filter(([t]) => count(t) > 0)
    .map(([t, label]) => ({ key: t, label, pct: Math.round((count(t) / total) * 100), tone: t }));

  // Estimate ML-DSA token size headroom assuming a typical OIDC ID/access token (~520 B header+payload)
  const firstSigKey = rows.find((r) => r.key.use !== 'enc')?.key;
  const currentSigChars =
    firstSigKey?.kty === 'RSA'
      ? Math.ceil(((firstSigKey.keyBits ?? 2048) / 8) * (4 / 3))
      : firstSigKey?.alg?.includes('384')
        ? 128
        : 86;
  const estimatedHeadroom = estimateJwtTokenHeadroom(
    64,
    460,
    currentSigChars,
    firstSigKey?.alg ?? firstSigKey?.algorithm,
  );

  return (
    <div className="area-page-stack">
      <AreaSummaryCard
        leftTitle={isSimple ? 'Login keys needing upgrade' : 'Outdated signing keys'}
        leftSubtitle={
          isSimple
            ? 'Keys that a future quantum computer could copy to fake a login.'
            : 'Published JWKS keys a quantum attacker could use to forge tokens.'
        }
        metricNum={count('bad')}
        metricTotal={rows.length}
        iconKind="lock"
        unitTones={sortedRows.map((r) => r.tone)}
        rightTitle="Keys by status"
        rightSubtitle={`${identity.providers.length} sign-in ${identity.providers.length === 1 ? 'provider' : 'providers'} found.`}
        bars={bars}
      />

      <section className="qf-compat-card" aria-label="Post-quantum token size headroom">
        <div className="qf-compat-head">
          <div>
            <h2 className="qf-compat-title">
              {isSimple
                ? 'Will quantum-safe login tokens break browser cookies or headers?'
                : 'Token size headroom: ML-DSA JWTs vs 4 KB cookie & 8 KB HTTP header limits'}
            </h2>
            <p className="qf-compat-sub">
              {isSimple
                ? 'Quantum-safe signatures add ~3.2–6.2 KB per login token. Store tokens server-side (opaque session cookie) or split cookies before switching to ML-DSA.'
                : `Estimated for a typical ~525 B OIDC header+payload (${firstSigKey?.alg ?? firstSigKey?.algorithm ?? 'classical'} ≈ ${estimatedHeadroom.currentBytes} B today). Paste a real JWT in the JWT Inspector for exact byte headroom.`}
            </p>
          </div>
          {onNavigatePath && (
            <button
              type="button"
              className="qf-pill-btn sm no-print"
              onClick={() => onNavigatePath('/guides/pqc-size-limits-what-breaks')}
            >
              Size limits guide →
            </button>
          )}
        </div>

        <div className="qf-proj-grid">
          {estimatedHeadroom.projections.map((p) => (
            <div
              key={p.algorithm}
              className={`qf-proj-chip ${p.exceedsHeaderLimit ? 'is-bad' : p.exceedsCookieLimit ? 'is-over' : 'is-ok'}`}
            >
              <span className="qf-proj-alg mono">{p.algorithm}</span>
              <span className="qf-proj-bytes mono tabular">~{p.totalBytes.toLocaleString()} B</span>
              <span className="qf-proj-status">
                {p.exceedsHeaderLimit ? (
                  <>
                    <AlertTriangle size={10} strokeWidth={2.2} style={{ marginRight: 3, verticalAlign: 'middle' }} />
                    Over 8 KB header
                  </>
                ) : p.exceedsCookieLimit ? (
                  <>
                    <AlertTriangle size={10} strokeWidth={2.2} style={{ marginRight: 3, verticalAlign: 'middle' }} />
                    Over 4 KB cookie
                  </>
                ) : (
                  <>
                    <CheckCircle2 size={10} strokeWidth={2.2} style={{ marginRight: 3, verticalAlign: 'middle' }} />
                    Fits cookie &amp; header
                  </>
                )}
              </span>
            </div>
          ))}
        </div>
      </section>

      <section className="qf-table-card" aria-label="Login signing keys">
        <div className="qf-table-card-head">
          <h2 className="qf-table-card-title">{isSimple ? 'Login keys' : 'JWKS keys'}</h2>
        </div>

        <div className="table-scroll">
          <table className="qf-clean-table">
            <thead>
              <tr>
                <th>{isSimple ? 'Key' : 'Issuer · kid'}</th>
                <th>Now</th>
                <th>{isSimple ? 'Upgrade to' : 'Change to'}</th>
                <th>{isSimple ? 'Used for' : 'Use'}</th>
                <th>Status</th>
                <th className="col-chevron" aria-label="Details" />
              </tr>
            </thead>
            <tbody>
              {sortedRows.map((row) => {
                const isOpen = expandedId === row.id;
                const k = row.key;
                const toggle = () => setExpandedId(isOpen ? null : row.id);
                return (
                  <Fragment key={row.id}>
                    <tr className={`qf-data-row${isOpen ? ' is-open' : ''}`} onClick={toggle}>
                      <td>
                        <div className="cell-primary-stack">
                          <span className={`cell-strong${isSimple ? '' : ' mono'}`}>
                            {isSimple
                              ? row.provider.thirdParty
                                ? 'Login key (sign-in service)'
                                : 'Login key'
                              : row.issuerHost}
                          </span>
                          <span className="cell-sub mono">
                            {isSimple ? row.issuerHost : (k.kid ?? `key ${row.index + 1}`)}
                          </span>
                        </div>
                      </td>
                      <td>
                        <span className={`cell-algo tone-${row.tone}${isSimple ? '' : ' mono'}`}>
                          {isSimple ? row.simpleNow : k.alg && k.alg !== k.algorithm ? `${k.algorithm} · ${k.alg}` : k.algorithm}
                        </span>
                      </td>
                      <td>
                        {(isSimple ? row.simpleChangeTo : row.changeTo) ? (
                          <span className={`cell-algo tone-good${isSimple ? '' : ' mono'}`}>
                            {isSimple ? row.simpleChangeTo : row.changeTo}
                          </span>
                        ) : (
                          <span className="cell-muted">—</span>
                        )}
                      </td>
                      <td className="cell-muted">
                        {k.use === 'enc'
                          ? isSimple ? 'Encrypting' : 'enc'
                          : k.use === 'sig'
                            ? isSimple ? 'Signing logins' : 'sig'
                            : '—'}
                      </td>
                      <td>
                        <span className={`qf-status-pill is-${row.tone}`}>
                          {k.leaksSecret ? (isSimple ? 'Fix now' : 'Leaked') : statusLabel(row.tone, isSimple)}
                        </span>
                      </td>
                      <td className="col-chevron">
                        <button
                          type="button"
                          className="row-chevron-btn"
                          aria-expanded={isOpen}
                          aria-label={`${isOpen ? 'Collapse' : 'Expand'} key details`}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggle();
                          }}
                        >
                          {isOpen ? <ChevronDown size={14} strokeWidth={1.8} /> : <ChevronRight size={14} strokeWidth={1.8} />}
                        </button>
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="wire-proof-row">
                        <td colSpan={6}>
                          <div className="wire-proof-drawer">
                            <p style={{ fontSize: 13, color: 'var(--ink-secondary)' }}>{k.note}</p>
                            <div className="group-chip-list">
                              <span className="group-chip mono">issuer {row.provider.issuer}</span>
                              {row.provider.jwksUri && (
                                <span className="group-chip mono">jwks_uri {row.provider.jwksUri}</span>
                              )}
                              {row.provider.signingAlgs.length > 0 && (
                                <span className="group-chip mono">
                                  advertised {row.provider.signingAlgs.join(', ')}
                                </span>
                              )}
                              {row.provider.thirdParty && (
                                <span className="group-chip">Hosted outside {domain}</span>
                              )}
                            </div>
                            {row.remediation && <DiffBlock item={row.remediation} domain={domain} />}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {providersWithoutKeys.map((p) => (
        <div className="port25-notice subtle" key={p.configUrl}>
          <Info size={14} strokeWidth={1.7} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{p.summary}</span>
        </div>
      ))}

      <div className="port25-notice subtle">
        <Info size={14} strokeWidth={1.7} style={{ flexShrink: 0, marginTop: 2 }} />
        <span>
          {isSimple
            ? 'When you log in, the site gives your browser a signed pass. If a quantum computer could copy the signing key, someone could make fake passes and log in as anyone. These are the keys the site publishes for checking those passes.'
            : 'Keys are read from each issuer’s public JWKS (found via /.well-known/openid-configuration or oauth-authorization-server). Deriving a signing key lets an attacker forge ID and access tokens for any user, however the TLS session was protected.'}
        </span>
      </div>
    </div>
  );
}
