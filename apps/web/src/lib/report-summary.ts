import type {
  EmailDnsAudit,
  IdentityTokenAudit,
  LocalAndRepoAudit,
  PqcVerdict,
  SaasVendorFinding,
  TlsEndpointResult,
} from '@quantafeed/core/browser';
import { isPqcProtected } from './verdict';

/**
 * One counting rule for the whole report:
 * - "Main website" is the apex host only.
 * - "Other web addresses" are the discovered subdomains only (never the apex).
 * - "Apps you use" are third-party vendors, reported separately from your own hosts.
 * - "Logins" are the keys that sign login tokens, found through public OIDC / OAuth metadata.
 * Every sentence and row on the report is derived from these numbers, so they can't disagree.
 */

export type AreaKey = 'website' | 'addresses' | 'email' | 'login' | 'apps' | 'local';
export type AreaTab = 'tls' | 'email' | 'login' | 'saas' | 'local';
export type AreaTone = 'good' | 'warn' | 'bad' | 'unknown' | 'pending';

export interface AreaRow {
  key: AreaKey;
  tab: AreaTab;
  label: string;
  status: string;
  detail: string;
  tone: AreaTone;
}

export interface CountBreakdown {
  total: number;
  safe: number;
  stopgap: number;
  outdated: number;
  unchecked: number;
}

export function countVerdicts(verdicts: PqcVerdict[]): CountBreakdown {
  return {
    total: verdicts.length,
    safe: verdicts.filter(isPqcProtected).length,
    stopgap: verdicts.filter((v) => v === 'CNSA_1_INTERIM').length,
    outdated: verdicts.filter((v) => v === 'PP_26_4956_EXPOSED').length,
    unchecked: verdicts.filter((v) => v === 'INCONCLUSIVE').length,
  };
}

function toneForVerdict(verdict: PqcVerdict): AreaTone {
  if (isPqcProtected(verdict)) return 'good';
  if (verdict === 'CNSA_1_INTERIM') return 'warn';
  if (verdict === 'PP_26_4956_EXPOSED') return 'bad';
  return 'unknown';
}

/** `auth.acme.example` -> `auth` when it belongs to `domain`. */
function shortHost(host: string, domain: string): string {
  const suffix = `.${domain}`;
  return host.endsWith(suffix) ? host.slice(0, -suffix.length) : host;
}

function listNames(names: string[], max = 3): string {
  if (names.length <= max) return names.join(', ');
  return `${names.slice(0, max).join(', ')} and ${names.length - max} more`;
}

function countStatus(c: CountBreakdown, noun: string): { status: string; tone: AreaTone } {
  if (c.outdated > 0) return { status: `${c.outdated} of ${c.total} outdated`, tone: 'bad' };
  if (c.stopgap > 0) return { status: `${c.stopgap} of ${c.total} on a stopgap`, tone: 'warn' };
  if (c.safe === c.total) return { status: `All ${c.total} protected`, tone: 'good' };
  return { status: `${c.unchecked} of ${c.total} ${noun} couldn't be checked`, tone: 'unknown' };
}

/** Plain-language reason the main website could not be measured. */
export function explainApexProblem(apex: TlsEndpointResult, domain: string): { short: string; long: string } {
  switch (apex.errorCode) {
    case 'dns_failed':
      return {
        short: "This address doesn't exist or has no website",
        long: `We couldn't find ${domain} on the internet. Check the spelling, or try the company's main website address.`,
      };
    case 'ssrf_blocked':
      return {
        short: 'Private or internal address',
        long: `${domain} points to a private or internal network, so it can't be checked from here. Run \`npx quantafeed-pqc-scan\` inside your network instead.`,
      };
    case 'refused':
      return {
        short: 'Refused the secure connection',
        long: `${domain} refused a secure (HTTPS) connection, so there was nothing to grade.`,
      };
    case 'middlebox_drop':
      return {
        short: 'Large quantum-safe handshake was dropped',
        long: 'Something on the network path dropped the larger quantum-safe handshake while a classic one got through. Re-scan from another network to confirm.',
      };
    case 'timeout':
      return {
        short: "Didn't answer in time",
        long: "The main website didn't answer in time, so we can't grade it yet. This usually clears up on a re-scan; a network that blocks direct connections can also cause it.",
      };
    default:
      return {
        short: "Couldn't complete the secure connection",
        long: "We couldn't complete a secure connection to the main website, so we can't grade it yet. Try a re-scan.",
      };
  }
}

export interface ReportSummaryInput {
  domain: string;
  streaming: boolean;
  isSimple: boolean;
  apex?: TlsEndpointResult;
  subdomains: TlsEndpointResult[];
  emailDns?: EmailDnsAudit;
  saasVendors: SaasVendorFinding[];
  identity?: IdentityTokenAudit;
  localAudit: LocalAndRepoAudit | null;
}

/** One tile in the door map: the homepage (front door) or an address behind it. */
export interface DoorTile {
  key: string;
  label: string;
  /** Full sentence for tooltips and screen readers. */
  title: string;
  tone: AreaTone;
}

/** One segment in a strip: one thing that was checked (a DKIM key, a vendor, a finding). */
export interface StripSegment {
  key: string;
  /** Short tile label, e.g. "DNSSEC" or a vendor name. */
  short: string;
  title: string;
  tone: AreaTone;
}

export interface StripRow {
  key: 'email' | 'login' | 'apps' | 'local';
  tab: AreaTab;
  label: string;
  segments: StripSegment[];
  count: string;
  tone: AreaTone;
  /** Shown when there is nothing to draw yet. */
  empty?: string;
}

export interface ReportSummary {
  headline: string;
  front: DoorTile;
  rooms: DoorTile[];
  strips: StripRow[];
  areas: AreaRow[];
  addresses: CountBreakdown;
  apps: CountBreakdown;
  anythingOutdated: boolean;
  /** False when the main website could not be reached: no grade should be shown. */
  apexMeasured: boolean;
  /** Set when the main website couldn't be measured. */
  apexProblem: { short: string; long: string } | null;
}

export function buildReportSummary(input: ReportSummaryInput): ReportSummary {
  const { domain, streaming, isSimple, apex, subdomains, emailDns, saasVendors, identity, localAudit } = input;
  const addresses = countVerdicts(subdomains.map((s) => s.verdict));
  const apps = countVerdicts(saasVendors.map((v) => v.verdict));
  const areas: AreaRow[] = [];

  // Main website
  if (!apex) {
    areas.push({
      key: 'website',
      tab: 'tls',
      label: 'Main website',
      status: streaming ? 'Checking…' : 'Not checked',
      detail: domain,
      tone: streaming ? 'pending' : 'unknown',
    });
  } else {
    const tone = toneForVerdict(apex.verdict);
    const group = apex.wire?.negotiatedGroup?.name;
    const status =
      tone === 'good'
        ? 'Protected'
        : tone === 'warn'
          ? 'Stopgap encryption'
          : tone === 'bad'
            ? 'Outdated encryption'
            : "Couldn't check";
    const detail =
      tone === 'unknown'
        ? isSimple
          ? explainApexProblem(apex, domain).short
          : apex.error ?? 'The connection did not complete.'
        : isSimple
          ? apex.cdnProvider
            ? `${apex.host}, served through ${apex.cdnProvider}`
            : apex.host
          : `${apex.host} · ${group ?? apex.wire?.negotiatedVersion ?? 'no key exchange'}`;
    areas.push({ key: 'website', tab: 'tls', label: 'Main website', status, detail, tone });
  }

  // Other web addresses (subdomains only)
  if (addresses.total === 0) {
    areas.push({
      key: 'addresses',
      tab: 'tls',
      label: 'Other web addresses',
      status: streaming ? 'Looking for them…' : 'None found',
      detail: isSimple ? 'Addresses like api, login, or mail' : 'Certificate Transparency + common prefixes',
      tone: streaming ? 'pending' : 'unknown',
    });
  } else {
    const { status, tone } = countStatus(addresses, 'addresses');
    const outdatedNames = subdomains
      .filter((s) => s.verdict === 'PP_26_4956_EXPOSED')
      .map((s) => shortHost(s.host, domain));
    areas.push({
      key: 'addresses',
      tab: 'tls',
      label: 'Other web addresses',
      status,
      detail:
        outdatedNames.length > 0
          ? `Needs an upgrade: ${listNames(outdatedNames)}`
          : `${addresses.total} checked${streaming ? ' so far' : ''}`,
      tone,
    });
  }

  // Email
  if (!emailDns) {
    areas.push({
      key: 'email',
      tab: 'email',
      label: 'Email',
      status: streaming ? 'Checking…' : 'Not checked',
      detail: isSimple ? 'Email security and domain signing' : 'DNSSEC, DKIM, MTA-STS, DANE',
      tone: streaming ? 'pending' : 'unknown',
    });
  } else {
    const tone = toneForVerdict(emailDns.verdict);
    const issues = emailDns.remediations.length;
    areas.push({
      key: 'email',
      tab: 'email',
      label: 'Email',
      status:
        tone === 'good'
          ? 'Protected'
          : tone === 'unknown'
            ? 'Partly checked'
            : issues > 0
              ? `${issues} thing${issues === 1 ? '' : 's'} to fix`
              : tone === 'warn'
                ? 'Stopgap encryption'
                : 'Outdated encryption',
      detail: isSimple
        ? emailDns.dnssec.enabled
          ? 'Your domain is signed (DNSSEC)'
          : 'Your domain is not signed (no DNSSEC)'
        : `DNSSEC ${emailDns.dnssec.enabled ? 'on' : 'off'} · MTA-STS ${emailDns.mtaSts.mode ?? 'none'} · ${emailDns.dkim.length} DKIM`,
      tone,
    });
  }

  // Logins (only once a sign-in provider was found: no provider is not a problem)
  const loginKeys = identity ? identity.providers.flatMap((p) => p.keys.map((k) => ({ p, k }))) : [];
  const ownLoginKeys = loginKeys.filter(({ p }) => !p.thirdParty);
  if (identity && identity.providers.length > 0) {
    const counts = countVerdicts(loginKeys.map(({ k }) => k.verdict));
    const leaked = loginKeys.some(({ k }) => k.leaksSecret);
    const { status, tone } = leaked
      ? { status: 'Secret key published', tone: 'bad' as AreaTone }
      : counts.total === 0
        ? { status: "Couldn't read the keys", tone: 'unknown' as AreaTone }
        : countStatus(counts, 'keys');
    areas.push({
      key: 'login',
      tab: 'login',
      label: 'Logins',
      status,
      detail: isSimple
        ? 'The keys that sign people in'
        : `${identity.providers.length} issuer${identity.providers.length === 1 ? '' : 's'} · ${counts.total} JWKS key${counts.total === 1 ? '' : 's'}`,
      // Keys held by a managed identity provider are their servers, not yours.
      tone: tone === 'bad' && !leaked && ownLoginKeys.length === 0 ? 'warn' : tone,
    });
  }

  // Third-party apps
  if (apps.total === 0) {
    areas.push({
      key: 'apps',
      tab: 'saas',
      label: 'Apps you use',
      status: streaming ? 'Looking for them…' : 'None detected',
      detail: 'Spotted from your public DNS records',
      tone: streaming ? 'pending' : 'unknown',
    });
  } else {
    const { status, tone } = countStatus(apps, 'apps');
    const outdatedNames = saasVendors
      .filter((v) => v.verdict === 'PP_26_4956_EXPOSED')
      .map((v) => v.name);
    areas.push({
      key: 'apps',
      tab: 'saas',
      label: 'Apps you use',
      status,
      detail:
        outdatedNames.length > 0
          ? `${listNames(outdatedNames)} (their servers, not yours)`
          : `${apps.total} detected from your DNS`,
      // A vendor's lag is worth knowing about but is not your own outage.
      tone: tone === 'bad' ? 'warn' : tone,
    });
  }

  // Laptop & code (only once attached)
  if (localAudit) {
    const cryptoFindings = localAudit.codeFindings.filter((f) => f.category !== 'compatibility');
    const compatCount = localAudit.codeFindings.length - cryptoFindings.length;
    const n = cryptoFindings.length;
    const tone = n === 0 ? 'good' : toneForVerdict(localAudit.verdict);
    areas.push({
      key: 'local',
      tab: 'local',
      label: 'Laptop and code',
      status: n === 0 ? 'Nothing to fix' : `${n} thing${n === 1 ? '' : 's'} to fix`,
      detail: `${localAudit.filesScanned} files, ${localAudit.sshKeys.length} SSH keys checked${compatCount > 0 ? ` · ${compatCount} upgrade watch-out${compatCount === 1 ? '' : 's'}` : ''}`,
      tone: tone === 'unknown' && n > 0 ? 'warn' : tone,
    });
  }

  // ---- Door map: the homepage and every address behind it ----
  const statusWord = (tone: AreaTone) =>
    tone === 'good'
      ? 'quantum-safe'
      : tone === 'warn'
        ? 'stopgap encryption'
        : tone === 'bad'
          ? 'outdated encryption'
          : tone === 'pending'
            ? 'checking…'
            : "couldn't be checked";

  const frontTone: AreaTone = apex ? toneForVerdict(apex.verdict) : streaming ? 'pending' : 'unknown';
  const front: DoorTile = {
    key: 'front',
    label: domain,
    title: `${domain} (homepage): ${statusWord(frontTone)}`,
    tone: frontTone,
  };
  const rooms: DoorTile[] = subdomains.map((s) => {
    const tone = toneForVerdict(s.verdict);
    return { key: s.host, label: shortHost(s.host, domain), title: `${s.host}: ${statusWord(tone)}`, tone };
  });

  // ---- Strips: one segment per thing checked ----
  const strips: StripRow[] = [];
  if (emailDns) {
    const seg: StripSegment[] = [
      {
        key: 'dnssec',
        short: isSimple ? 'Domain lock' : 'DNSSEC',
        title: emailDns.dnssec.enabled
          ? isSimple
            ? `Domain lookup protection: on (${statusWord(toneForVerdict(emailDns.dnssec.verdict))})`
            : `Domain signing (DNSSEC): on, ${statusWord(toneForVerdict(emailDns.dnssec.verdict))}`
          : isSimple
            ? 'Domain lookup protection: off'
            : 'Domain signing (DNSSEC): off',
        tone: emailDns.dnssec.enabled ? toneForVerdict(emailDns.dnssec.verdict) : 'bad',
      },
      {
        key: 'mta-sts',
        short: isSimple ? 'Mail delivery' : 'MTA-STS',
        title: emailDns.mtaSts.hasRecord
          ? isSimple
            ? `Private mail delivery: ${emailDns.mtaSts.mode ?? 'set up'} (${statusWord(toneForVerdict(emailDns.mtaSts.verdict))})`
            : `Secure mail delivery (MTA-STS): ${emailDns.mtaSts.mode ?? 'set up'}, ${statusWord(toneForVerdict(emailDns.mtaSts.verdict))}`
          : isSimple
            ? 'Private mail delivery: not set up'
            : 'Secure mail delivery (MTA-STS): not set up',
        tone: emailDns.mtaSts.hasRecord ? toneForVerdict(emailDns.mtaSts.verdict) : 'bad',
      },
      ...emailDns.dkim.map((d) => ({
        key: `dkim-${d.selector}`,
        short: `Key ${d.selector}`,
        title: `Email signing key "${d.selector}"${d.keyBits ? ` (${d.keyBits}-bit)` : ''}: ${statusWord(toneForVerdict(d.verdict))}`,
        tone: toneForVerdict(d.verdict),
      })),
    ];
    const issues = emailDns.remediations.length;
    strips.push({
      key: 'email',
      tab: 'email',
      label: 'Email',
      segments: seg,
      count: issues === 0 ? 'All good' : `${issues} to fix`,
      tone: issues === 0 ? 'good' : seg.some((x) => x.tone === 'bad') ? 'bad' : 'warn',
    });
  } else {
    strips.push({
      key: 'email',
      tab: 'email',
      label: 'Email',
      segments: [],
      count: streaming ? 'Checking…' : '—',
      tone: streaming ? 'pending' : 'unknown',
      empty: streaming ? 'Checking…' : 'Not checked',
    });
  }

  {
    const outdated = loginKeys.filter(({ k }) => k.verdict === 'PP_26_4956_EXPOSED').length;
    const leaked = loginKeys.some(({ k }) => k.leaksSecret);
    const providers = identity?.providers.length ?? 0;
    strips.push({
      key: 'login',
      tab: 'login',
      label: 'Logins',
      segments: loginKeys.map(({ p, k }, i) => {
        const tone = k.leaksSecret ? 'bad' : toneForVerdict(k.verdict);
        let host = p.issuer;
        try {
          host = new URL(p.issuer).hostname;
        } catch {
          // keep the raw issuer
        }
        return {
          key: `${p.configUrl}:${i}:${k.kid ?? ""}`,
          short: k.alg ?? k.algorithm,
          title: `Login key${k.kid ? ` "${k.kid}"` : ''} on ${host} (${k.algorithm})${k.leaksSecret ? ': secret key material is public' : `: ${statusWord(tone)}`}`,
          tone,
        };
      }),
      count: !identity
        ? streaming
          ? 'Checking…'
          : '—'
        : providers === 0
          ? 'None found'
          : leaked
            ? 'Secret leaked'
            : loginKeys.length === 0
              ? "Couldn't read"
              : outdated > 0
                ? `${outdated} of ${loginKeys.length} outdated`
                : `${loginKeys.length} of ${loginKeys.length} OK`,
      tone: !identity
        ? streaming
          ? 'pending'
          : 'unknown'
        : leaked
          ? 'bad'
          : outdated > 0
            ? ownLoginKeys.some(({ k }) => k.verdict === 'PP_26_4956_EXPOSED')
              ? 'bad'
              : 'warn'
            : loginKeys.some(({ k }) => k.verdict === 'CNSA_1_INTERIM')
              ? 'warn'
              : loginKeys.length > 0
                ? 'good'
                : 'unknown',
      empty: !identity
        ? streaming
          ? 'Checking…'
          : 'Not checked'
        : providers === 0
          ? 'No public sign-in setup found'
          : loginKeys.length === 0
            ? "Couldn't read the published keys"
            : undefined,
    });
  }

  strips.push({
    key: 'apps',
    tab: 'saas',
    label: 'Apps you use',
    segments: saasVendors.map((v) => {
      const tone = toneForVerdict(v.verdict);
      return { key: v.name, short: v.name, title: `${v.name} (${v.operationalHost}): ${statusWord(tone)}`, tone };
    }),
    count:
      apps.total === 0
        ? streaming
          ? 'Checking…'
          : 'None found'
        : apps.outdated > 0
          ? `${apps.outdated} of ${apps.total} lag`
          : `${apps.safe} of ${apps.total} safe`,
    // A vendor lagging is worth knowing, but it is their server, not yours.
    tone: apps.outdated > 0 ? 'warn' : apps.total > 0 ? 'good' : streaming ? 'pending' : 'unknown',
    empty: apps.total === 0 ? (streaming ? 'Looking for them…' : 'None found in your DNS') : undefined,
  });

  if (localAudit) {
    const findings = localAudit.codeFindings.filter((f) => f.category !== 'compatibility');
    strips.push({
      key: 'local',
      tab: 'local',
      label: 'Laptop and code',
      segments: findings.slice(0, 24).map((f, i) => ({
        key: `${f.file}:${f.line}:${i}`,
        short: f.file.split('/').pop() ?? f.file,
        title: `${f.algorithm} in ${f.file}:${f.line}`,
        tone: toneForVerdict(f.verdict) === 'unknown' ? 'warn' : toneForVerdict(f.verdict),
      })),
      count: findings.length === 0 ? 'All good' : `${findings.length} to fix`,
      tone: findings.length === 0 ? 'good' : 'bad',
      empty: findings.length === 0 ? 'Nothing outdated found' : undefined,
    });
  }

  const website = areas[0]!;
  const others =
    addresses.outdated > 0
      ? `${addresses.outdated} of your ${addresses.total} other web address${addresses.total === 1 ? '' : 'es'}`
      : null;

  const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);
  let headline: string;
  if (!apex) {
    headline = streaming ? `Checking ${domain}…` : `Couldn't reach ${domain}.`;
  } else if (website.tone === 'good') {
    headline =
      addresses.outdated > 0
        ? `Homepage safe. ${addresses.outdated} ${plural(addresses.outdated, 'address', 'addresses')} behind it ${plural(addresses.outdated, "isn't", "aren't")}.`
        : addresses.stopgap > 0
          ? `Homepage safe. ${addresses.stopgap} ${plural(addresses.stopgap, 'address uses', 'addresses use')} a stopgap.`
          : addresses.total > 0
            ? 'Every address we checked is quantum-safe.'
            : 'Homepage is quantum-safe.';
  } else if (website.tone === 'bad') {
    headline =
      addresses.outdated > 0
        ? `Homepage and ${addresses.outdated} more ${plural(addresses.outdated, 'address use', 'addresses use')} old encryption.`
        : 'Homepage uses old encryption.';
  } else if (website.tone === 'warn') {
    headline = 'Homepage uses a stopgap, not quantum-safe yet.';
  } else if (apex.errorCode === 'dns_failed' && addresses.total === 0) {
    headline = `We couldn't find ${domain}.`;
  } else {
    headline =
      addresses.outdated > 0
        ? `Couldn't check the homepage. ${addresses.outdated} other ${plural(addresses.outdated, 'address is', 'addresses are')} outdated.`
        : "Couldn't check the homepage.";
  }

  const anythingOutdated = areas.some((a) => a.tone === 'bad' || a.tone === 'warn');
  const apexMeasured = Boolean(apex && apex.verdict !== 'INCONCLUSIVE');
  const apexProblem = apex && !apexMeasured ? explainApexProblem(apex, domain) : null;
  return { headline, front, rooms, strips, areas, addresses, apps, anythingOutdated, apexMeasured, apexProblem };
}
