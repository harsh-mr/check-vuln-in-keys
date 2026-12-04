import type {
  EmailDnsAudit,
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
 * Every sentence and row on the report is derived from these numbers, so they can't disagree.
 */

export type AreaKey = 'website' | 'addresses' | 'email' | 'apps' | 'local';
export type AreaTab = 'tls' | 'email' | 'saas' | 'local';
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
        long: `${domain} points to a private or internal network, so it can't be checked from here. Run \`npx quantafeed\` inside your network instead.`,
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
  localAudit: LocalAndRepoAudit | null;
}

export interface ReportSummary {
  headline: string;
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
  const { domain, streaming, isSimple, apex, subdomains, emailDns, saasVendors, localAudit } = input;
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
    const n = localAudit.codeFindings.length;
    const tone = n === 0 ? 'good' : toneForVerdict(localAudit.verdict);
    areas.push({
      key: 'local',
      tab: 'local',
      label: 'Laptop and code',
      status: n === 0 ? 'Nothing to fix' : `${n} thing${n === 1 ? '' : 's'} to fix`,
      detail: `${localAudit.filesScanned} files, ${localAudit.sshKeys.length} SSH keys checked`,
      tone: tone === 'unknown' && n > 0 ? 'warn' : tone,
    });
  }

  const website = areas[0]!;
  const others =
    addresses.outdated > 0
      ? `${addresses.outdated} of your ${addresses.total} other web address${addresses.total === 1 ? '' : 'es'}`
      : null;

  let headline: string;
  if (!apex) {
    headline = streaming ? `Checking ${domain}…` : `We couldn't reach ${domain}.`;
  } else if (website.tone === 'good') {
    headline = others
      ? `Your main website is quantum-safe, but ${others} ${addresses.outdated === 1 ? "isn't" : "aren't"}.`
      : addresses.stopgap > 0
        ? `Your main website is quantum-safe; ${addresses.stopgap} other address${addresses.stopgap === 1 ? ' uses' : 'es use'} a temporary stopgap.`
        : addresses.total > 0
          ? `${domain} is quantum-safe on every web address we checked.`
          : `${domain}'s main website is quantum-safe.`;
  } else if (website.tone === 'bad') {
    headline = others
      ? `${domain}'s main website and ${others} use encryption that isn't quantum-safe.`
      : `${domain}'s main website uses encryption that isn't quantum-safe yet.`;
  } else if (website.tone === 'warn') {
    headline = `${domain} uses stronger classic encryption as a stopgap, but not quantum-safe encryption yet.`;
  } else if (apex.errorCode === 'dns_failed' && addresses.total === 0) {
    headline = `We couldn't find ${domain}.`;
  } else {
    headline = others
      ? `We couldn't check ${domain}'s main website, and ${others} ${addresses.outdated === 1 ? 'is' : 'are'} outdated.`
      : `We couldn't check ${domain}'s main website.`;
  }

  const anythingOutdated = areas.some((a) => a.tone === 'bad' || a.tone === 'warn');
  const apexMeasured = Boolean(apex && apex.verdict !== 'INCONCLUSIVE');
  const apexProblem = apex && !apexMeasured ? explainApexProblem(apex, domain) : null;
  return { headline, areas, addresses, apps, anythingOutdated, apexMeasured, apexProblem };
}
