import type {
  EmailDnsAudit,
  IdentityTokenAudit,
  LocalAndRepoAudit,
  PqcVerdict,
  RemediationDiff,
  SaasVendorFinding,
  TlsEndpointResult,
} from '@quantafeed/core/browser';
import { classifySimpleFinding, groupSimpleRemediations } from '../components/DiffBlock';
import { isPqcProtected, type QuantumScoreResult } from './verdict';
import type { SummaryTone } from '../components/AreaSummaryCard';
import type { ScanTab } from '../components/Sidebar';

export function verdictToTone(verdict: PqcVerdict): SummaryTone {
  if (isPqcProtected(verdict)) return 'good';
  if (verdict === 'CNSA_1_INTERIM') return 'warn';
  if (verdict === 'PP_26_4956_EXPOSED') return 'bad';
  return 'unknown';
}

export function statusLabel(tone: SummaryTone, isSimple: boolean): string {
  if (tone === 'good') return isSimple ? 'Safe' : 'Safe';
  if (tone === 'warn') return isSimple ? 'Halfway' : 'Stopgap';
  if (tone === 'bad') return isSimple ? 'Upgrade' : 'Outdated';
  return 'Not checked';
}

export function friendlyHostName(host: string, domain: string): string {
  const cleanHost = host.toLowerCase();
  const cleanDomain = domain.toLowerCase();
  if (cleanHost === cleanDomain) return 'Main website';
  const prefix = cleanHost.endsWith(`.${cleanDomain}`)
    ? cleanHost.slice(0, -(cleanDomain.length + 1))
    : cleanHost.split('.')[0] ?? cleanHost;

  const map: Record<string, string> = {
    www: 'Web pages',
    api: 'Customer app',
    auth: 'Login page',
    login: 'Login page',
    sso: 'Sign-in page',
    id: 'Account login',
    vpn: 'Team access',
    mail: 'Company email',
    webmail: 'Webmail',
    smtp: 'Mail server',
    docs: 'Help docs',
    blog: 'Blog',
    status: 'Status page',
    app: 'Web app',
    portal: 'Customer portal',
    admin: 'Admin portal',
    shop: 'Online store',
    store: 'Online store',
    pay: 'Payments',
    checkout: 'Checkout',
    cdn: 'Media delivery',
    static: 'Media files',
    dev: 'Dev server',
    staging: 'Staging site',
  };
  return map[prefix] ?? `${prefix} page`;
}

export interface ConstellationNode {
  id: string;
  cluster: 'website' | 'email' | 'login' | 'apps' | 'code';
  tab: ScanTab;
  label: string;
  simpleLabel: string;
  techMeta: string;
  simpleMeta: string;
  tone: SummaryTone;
}

export interface EmailCheckRow {
  id: string;
  record: string;
  simpleLabel: string;
  now: string;
  simpleNow: string;
  changeTo: string;
  simpleChangeTo: string;
  type: 'DKIM' | 'DNSSEC' | 'MTA-STS' | 'DANE' | 'MX';
  tone: SummaryTone;
  verdict: PqcVerdict;
  detail: string;
}

export function buildEmailCheckRows(emailDns?: EmailDnsAudit): EmailCheckRow[] {
  if (!emailDns) return [];
  const rows: EmailCheckRow[] = [];

  for (const dk of emailDns.dkim) {
    const tone = verdictToTone(dk.verdict);
    const keyDesc = dk.keyBits ? `${dk.keyType}-${dk.keyBits}` : dk.keyType;
    const needsRotate = tone === 'bad';
    const targetAlg =
      dk.keyBits && dk.keyBits >= 2048
        ? 'RSA-3072+'
        : needsRotate
          ? 'RSA-2048+'
          : tone === 'warn'
            ? 'ML-DSA (staged)'
            : '';
    rows.push({
      id: `dkim-${dk.recordName}`,
      record: dk.recordName.replace(`.${emailDns.domain}`, ''),
      simpleLabel: `Email key (${dk.selector})`,
      now: keyDesc,
      simpleNow: tone === 'good' ? 'Strong key' : tone === 'warn' ? 'Interim key' : 'Weak key',
      changeTo: targetAlg,
      simpleChangeTo: needsRotate ? 'Stronger key' : '',
      type: 'DKIM',
      tone,
      verdict: dk.verdict,
      detail: dk.note,
    });
  }

  // DNSSEC
  const dnssecTone: SummaryTone = emailDns.dnssec.enabled
    ? verdictToTone(emailDns.dnssec.verdict)
    : 'bad';
  const primaryAlg = emailDns.dnssec.algorithms[0];
  rows.push({
    id: 'dnssec',
    record: emailDns.domain,
    simpleLabel: 'Domain lookup lock',
    now: emailDns.dnssec.enabled
      ? primaryAlg?.name?.replace(/^ECDSA Curve /, 'ECDSA ') ?? 'Signed'
      : 'unsigned',
    simpleNow: emailDns.dnssec.enabled
      ? dnssecTone === 'good'
        ? 'Protected'
        : dnssecTone === 'warn'
          ? 'Halfway'
          : 'Older lock'
      : 'Turned off',
    changeTo:
      dnssecTone === 'good'
        ? ''
        : emailDns.dnssec.enabled
          ? 'ECDSA P-384'
          : 'Enable DNSSEC',
    simpleChangeTo: dnssecTone === 'good' ? '' : emailDns.dnssec.enabled ? 'Stronger lock' : 'Turn on',
    type: 'DNSSEC',
    tone: dnssecTone,
    verdict: emailDns.dnssec.enabled ? emailDns.dnssec.verdict : 'PP_26_4956_EXPOSED',
    detail: emailDns.dnssec.summary,
  });

  // MTA-STS
  const mtaMode = emailDns.mtaSts.hasRecord ? emailDns.mtaSts.mode ?? 'present' : 'no record';
  const mtaTone: SummaryTone = !emailDns.mtaSts.hasRecord
    ? 'bad'
    : mtaMode === 'enforce'
      ? 'good'
      : 'warn';
  rows.push({
    id: 'mta-sts',
    record: '_mta-sts',
    simpleLabel: 'Private mail delivery',
    now: mtaMode,
    simpleNow: mtaMode === 'enforce' ? 'Enforced' : mtaMode === 'testing' ? 'Testing only' : 'Not set up',
    changeTo: mtaMode === 'enforce' ? '' : 'enforce',
    simpleChangeTo: mtaMode === 'enforce' ? '' : 'Turn on enforce',
    type: 'MTA-STS',
    tone: mtaTone,
    verdict: emailDns.mtaSts.verdict,
    detail: emailDns.mtaSts.summary,
  });

  // DANE / TLSA
  const daneTone: SummaryTone = emailDns.dane.hasTlsa
    ? verdictToTone(emailDns.dane.verdict)
    : 'unknown';
  const mxHostShort = emailDns.mxHosts[0]?.exchange
    ? `_25._tcp.${emailDns.mxHosts[0].exchange.split('.')[0]}`
    : '_25._tcp.mail';
  rows.push({
    id: 'dane',
    record: mxHostShort,
    simpleLabel: 'Mail server verification',
    now: emailDns.dane.hasTlsa
      ? emailDns.dane.records[0]
        ? `TLSA ${emailDns.dane.records[0].usage} ${emailDns.dane.records[0].selector} ${emailDns.dane.records[0].matchingType}`
        : 'TLSA present'
      : 'no record',
    simpleNow: emailDns.dane.hasTlsa ? 'Active' : 'Not set up',
    changeTo: emailDns.dane.hasTlsa ? '' : 'TLSA 3 1 1',
    simpleChangeTo: emailDns.dane.hasTlsa ? '' : 'Optional',
    type: 'DANE',
    tone: daneTone,
    verdict: emailDns.dane.verdict,
    detail: emailDns.dane.summary,
  });

  return rows;
}

export interface ScanModel {
  nodes: ConstellationNode[];
  counts: {
    outdated: number;
    stopgap: number;
    safe: number;
    unchecked: number;
    total: number;
  };
  areaStats: {
    website: { exposed: number; total: number; pct: number };
    email: { exposed: number; total: number; pct: number };
    login: { exposed: number; total: number; pct: number };
    apps: { exposed: number; total: number; pct: number };
    code: { exposed: number; total: number; pct: number };
  };
  emailRows: EmailCheckRow[];
}

export function buildScanModel(params: {
  domain: string;
  apex?: TlsEndpointResult;
  subdomains: TlsEndpointResult[];
  emailDns?: EmailDnsAudit;
  saasVendors: SaasVendorFinding[];
  identity?: IdentityTokenAudit;
  localAudit: LocalAndRepoAudit | null;
}): ScanModel {
  const { domain, apex, subdomains, emailDns, saasVendors, identity, localAudit } = params;
  const nodes: ConstellationNode[] = [];

  const endpoints = [...(apex ? [apex] : []), ...subdomains];
  for (const ep of endpoints) {
    const tone = verdictToTone(ep.verdict);
    const groupName = ep.wire?.negotiatedGroup?.name ?? (ep.errorCode ? ep.errorCode : 'unverified');
    nodes.push({
      id: `web-${ep.host}`,
      cluster: 'website',
      tab: 'tls',
      label: ep.host,
      simpleLabel: friendlyHostName(ep.host, domain),
      techMeta: `${groupName} · ${statusLabel(tone, false).toLowerCase()}`,
      simpleMeta: statusLabel(tone, true),
      tone,
    });
  }

  const emailRows = buildEmailCheckRows(emailDns);
  for (const row of emailRows) {
    nodes.push({
      id: `email-${row.id}`,
      cluster: 'email',
      tab: 'email',
      label: `${row.type} · ${row.record}`,
      simpleLabel: row.simpleLabel,
      techMeta: `${row.now} · ${statusLabel(row.tone, false).toLowerCase()}`,
      simpleMeta: row.simpleNow,
      tone: row.tone,
    });
  }

  for (const p of identity?.providers ?? []) {
    let issuerHost = p.issuer;
    try {
      issuerHost = new URL(p.issuer).hostname;
    } catch {
      // keep the raw issuer
    }
    p.keys.forEach((k, i) => {
      const tone: SummaryTone = k.leaksSecret ? 'bad' : verdictToTone(k.verdict);
      nodes.push({
        id: `login-${p.configUrl}-${i}-${k.kid ?? ""}`,
        cluster: 'login',
        tab: 'login',
        label: `${issuerHost} · ${k.kid ?? `key ${i + 1}`}`,
        simpleLabel: p.thirdParty ? `Login key (${issuerHost})` : 'Login key',
        techMeta: `${k.alg ?? k.algorithm} · ${k.leaksSecret ? 'secret leaked' : statusLabel(tone, false).toLowerCase()}`,
        simpleMeta: k.leaksSecret ? 'Secret is public' : statusLabel(tone, true),
        tone,
      });
    });
  }

  for (const v of saasVendors) {
    const tone = verdictToTone(v.verdict);
    const grp = v.tlsResult.wire?.negotiatedGroup?.name ?? 'unverified';
    nodes.push({
      id: `app-${v.id}`,
      cluster: 'apps',
      tab: 'saas',
      label: v.name,
      simpleLabel: v.name,
      techMeta: `${grp} · ${statusLabel(tone, false).toLowerCase()}`,
      simpleMeta: `${v.category} · ${statusLabel(tone, true)}`,
      tone,
    });
  }

  if (localAudit) {
    for (const cf of localAudit.codeFindings) {
      const isCompat = cf.category === 'compatibility';
      const tone: SummaryTone = isCompat ? 'warn' : verdictToTone(cf.verdict);
      const shortFile = cf.file.split('/').slice(-1)[0] ?? cf.file;
      nodes.push({
        id: `code-${cf.id}-${cf.line}`,
        cluster: 'code',
        tab: 'local',
        label: `${shortFile}:${cf.line}`,
        simpleLabel: `${shortFile}`,
        techMeta: isCompat
          ? `${cf.algorithm} · upgrade risk`
          : `${cf.algorithm} · ${statusLabel(tone, false).toLowerCase()}`,
        simpleMeta: isCompat ? 'Watch out' : statusLabel(tone, true),
        tone,
      });
    }
    for (const k of localAudit.sshKeys) {
      const tone = k.source === 'private_unread' ? 'unknown' : verdictToTone(k.verdict);
      nodes.push({
        id: `ssh-${k.file}`,
        cluster: 'code',
        tab: 'local',
        label: k.file,
        simpleLabel: 'SSH key',
        techMeta: `${k.keyType} · ${statusLabel(tone, false).toLowerCase()}`,
        simpleMeta: k.source === 'private_unread' ? 'Private (not read)' : statusLabel(tone, true),
        tone,
      });
    }
  }

  const countBy = (arr: ConstellationNode[]) => {
    const exposed = arr.filter((n) => n.tone === 'bad').length;
    const total = arr.length;
    return {
      exposed,
      total,
      pct: total > 0 ? Math.round((exposed / total) * 100) : 0,
    };
  };

  const webNodes = nodes.filter((n) => n.cluster === 'website');
  const emailNodes = nodes.filter((n) => n.cluster === 'email');
  const loginNodes = nodes.filter((n) => n.cluster === 'login');
  const appNodes = nodes.filter((n) => n.cluster === 'apps');
  const codeNodes = nodes.filter((n) => n.cluster === 'code');

  return {
    nodes,
    counts: {
      outdated: nodes.filter((n) => n.tone === 'bad').length,
      stopgap: nodes.filter((n) => n.tone === 'warn').length,
      safe: nodes.filter((n) => n.tone === 'good').length,
      unchecked: nodes.filter((n) => n.tone === 'unknown').length,
      total: nodes.length,
    },
    areaStats: {
      website: countBy(webNodes),
      email: countBy(emailNodes),
      login: countBy(loginNodes),
      apps: countBy(appNodes),
      code: countBy(codeNodes),
    },
    emailRows,
  };
}

export interface FixChecklistItem {
  id: string;
  area: 'Website' | 'Email' | 'Logins' | 'Code' | 'Apps';
  areaBadge: string;
  target: string;
  simpleTitle: string;
  simpleTargets: string[];
  now: string;
  changeTo: string;
  simpleNow: string;
  simpleChangeTo: string;
  points: number;
  /**
   * True for fixes outside the quantum score (login tokens today). They show 0
   * points but are not optional: the plan labels them by urgency instead.
   */
  unscored?: boolean;
  minutes: number;
  tone: SummaryTone;
  patchText: string;
  summary: string;
  /** Operational caveat ("Watch out for:") attached to this upgrade step. */
  watchOutFor?: string;
  items: RemediationDiff[];
}

function extractCleanHost(text: string): string | null {
  const matches = text.matchAll(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/gi);
  for (const m of matches) {
    const c = m[1]!;
    if (/^\d+(?:\.\d+)+$/.test(c)) continue;
    if (/\.(ts|js|py|go|rs|conf|cfg|tf|yaml|yml|json|md|pem|pub|sh|sql|prisma|h|c)$/i.test(c)) continue;
    return c;
  }
  return null;
}

function simpleTransitionFor(groupKey: string, tone: SummaryTone): { now: string; changeTo: string } {
  switch (groupKey) {
    case 'mta_sts':
      return { now: 'Not enforced', changeTo: 'Enforce private mail' };
    case 'dnssec':
      return { now: 'Older domain lock', changeTo: 'Stronger lock' };
    case 'dkim_weak':
      return { now: 'Older email key', changeTo: 'Stronger key' };
    case 'tls12_fallback':
      return { now: 'Old fallback on', changeTo: 'Modern only' };
    case 'vpn_psk':
      return { now: 'Single lock', changeTo: 'Add backup key' };
    case 'jwt_signing':
      return { now: 'Older session lock', changeTo: 'Stronger lock' };
    case 'login_secret_leak':
      return { now: 'Secret key public', changeTo: 'Take down + replace' };
    case 'login_signing':
      return { now: 'Older login key', changeTo: 'Stronger key' };
    case 'login_encryption':
      return { now: 'Older token lock', changeTo: 'Stronger lock' };
    case 'login_plan':
      return { now: 'Interim login key', changeTo: 'Quantum-safe later' };
    case 'cert_staged':
      return { now: 'Safe today', changeTo: 'Future rollout' };
    case 'cnsa2_optional':
      return { now: 'Already safe', changeTo: 'Optional upgrade' };
    default:
      return tone === 'bad'
        ? { now: 'Older lock', changeTo: 'Quantum-safe' }
        : tone === 'warn'
          ? { now: 'Halfway lock', changeTo: 'Quantum-safe' }
          : { now: 'Optional', changeTo: 'Plan later' };
  }
}

function inferAreaAndTransition(item: RemediationDiff, domain: string): {
  area: FixChecklistItem['area'];
  areaBadge: string;
  target: string;
  now: string;
  changeTo: string;
  minutes: number;
} {
  const hay = `${item.title} ${item.summary} ${item.stack}`.toLowerCase();
  const host = extractCleanHost(item.title) ?? extractCleanHost(item.summary);
  if (item.id.startsWith('compat-')) {
    return {
      area: 'Code',
      areaBadge: 'Code · Compatibility',
      target: item.stack,
      now: 'Size / ABI cap',
      changeTo: 'Widen before PQC',
      minutes: 15,
    };
  }
  if (item.id.startsWith('identity-')) {
    const jwksHost = item.summary.match(/`https:\/\/([^/`]+)/)?.[1] ?? domain;
    const byId: Record<string, { now: string; changeTo: string; minutes: number }> = {
      'identity-jwks-secret-leak': { now: 'Secret in JWKS', changeTo: 'Public keys only', minutes: 15 },
      'identity-ecc256-signing': { now: 'ES256 / EdDSA', changeTo: 'ES384 → ML-DSA', minutes: 30 },
      'identity-rsa-legacy-signing': { now: 'RSA-2048', changeTo: 'RSA-3072+ (PS384)', minutes: 30 },
      'identity-classical-encryption': { now: 'RSA-OAEP / ECDH-ES', changeTo: 'P-384 → ML-KEM', minutes: 30 },
      'identity-plan-mldsa': { now: 'P-384 / RSA-3072+', changeTo: 'ML-DSA-87', minutes: 20 },
    };
    const t = byId[item.id] ?? { now: 'Classical keys', changeTo: 'ML-DSA', minutes: 30 };
    return { area: 'Logins', areaBadge: 'Logins · JWKS', target: jwksHost, ...t };
  }
  const fileMatch = item.title.match(/([a-zA-Z0-9_./~-]+\.(?:conf|tf|ts|js|py|go|rs|cfg|yaml|yml|json|sh|sql|prisma|h|c)(?::\d+)?)/);
  const sshMatch = item.title.match(/(~\/\.ssh\/[a-zA-Z0-9_.-]+)/);

  if (/dkim/.test(hay)) {
    const sel = item.title.match(/selector\s+"?([a-z0-9_-]+)"?/i)?.[1] ?? item.summary.match(/([a-z0-9_-]+)\._domainkey/i)?.[1] ?? 's1';
    return {
      area: 'Email',
      areaBadge: 'Email · DKIM',
      target: `${sel}._domainkey`,
      now: /1024/.test(hay) ? 'RSA-1024' : /broken|malformed|truncat/.test(hay) ? 'Malformed TXT' : 'RSA-2048',
      changeTo: /3072/.test(hay) ? 'RSA-3072' : 'RSA-2048+',
      minutes: 5,
    };
  }
  if (/dnssec/.test(hay)) {
    return {
      area: 'Email',
      areaBadge: 'Email · DNSSEC',
      target: `${domain} DNSSEC`,
      now: /256|alg 13|p-256/.test(hay) ? 'ECDSA P-256' : 'Unsigned',
      changeTo: /256|alg 13|p-256/.test(hay) ? 'ECDSA P-384' : 'DNSSEC P-384',
      minutes: 15,
    };
  }
  if (/mta-sts/.test(hay)) {
    return {
      area: 'Email',
      areaBadge: 'Email · MTA-STS',
      target: `_mta-sts.${domain}`,
      now: /testing/.test(hay) ? 'testing' : 'no policy',
      changeTo: 'enforce',
      minutes: 10,
    };
  }
  if (/wireguard|wg0|presharedkey/.test(hay)) {
    return {
      area: 'Code',
      areaBadge: 'Code',
      target: fileMatch?.[1] ?? 'wg0.conf',
      now: 'no PSK',
      changeTo: 'PresharedKey',
      minutes: 5,
    };
  }
  if (/jwt|es256|rs256/.test(hay)) {
    return {
      area: 'Code',
      areaBadge: 'Code',
      target: fileMatch?.[1] ?? 'jwt config',
      now: /es256/.test(hay) ? 'ES256' : 'RS256',
      changeTo: 'ES384',
      minutes: 25,
    };
  }
  if (/ssh|kexalgorithms|curve25519/.test(hay)) {
    return {
      area: 'Code',
      areaBadge: 'Code',
      target: sshMatch?.[1] ?? '~/.ssh/config',
      now: 'curve25519',
      changeTo: 'mlkem768x25519',
      minutes: 5,
    };
  }
  if (/terraform|aws|alb|elb/.test(hay)) {
    return {
      area: fileMatch ? 'Code' : 'Website',
      areaBadge: fileMatch ? 'Code' : 'Website',
      target: fileMatch?.[1] ?? host ?? 'AWS ALB / Terraform',
      now: 'ALB 2016-08',
      changeTo: 'ALB PQ 2025-09',
      minutes: 5,
    };
  }
  if (fileMatch) {
    return {
      area: 'Code',
      areaBadge: 'Code',
      target: fileMatch[1]!,
      now: /prime256|p-256|secp256/.test(hay) ? 'prime256v1' : 'classical',
      changeTo: 'X25519MLKEM768',
      minutes: 10,
    };
  }
  if (/tls 1\.2/.test(hay)) {
    return {
      area: 'Website',
      areaBadge: 'Website',
      target: host ?? domain,
      now: 'TLS 1.2 allowed',
      changeTo: 'TLS 1.3 + ML-KEM',
      minutes: 10,
    };
  }
  if (/webpki|leaf certificate/.test(hay)) {
    return {
      area: 'Website',
      areaBadge: 'Website',
      target: host ?? domain,
      now: 'ECDSA P-256 cert',
      changeTo: 'ML-DSA (staged)',
      minutes: 5,
    };
  }
  return {
    area: 'Website',
    areaBadge: 'Website',
    target: host ?? item.stack,
    now: /secp256|p-256/.test(hay) ? 'secp256r1' : /x25519/.test(hay) ? 'X25519' : 'Classical TLS',
    changeTo: 'X25519MLKEM768',
    minutes: 10,
  };
}

/** Login-token and compatibility fixes are not part of the quantum score (yet), so they earn no points. */
function isUnscored(item: RemediationDiff): boolean {
  return item.id.startsWith('identity-') || item.id.startsWith('compat-');
}

export function buildFixChecklist(
  remediations: RemediationDiff[],
  domain: string,
  score: QuantumScoreResult,
  isSimple: boolean,
): FixChecklistItem[] {
  const maxHeadroom = Math.max(0, Math.min(40, 95 - score.score));

  if (isSimple) {
    const groups = groupSimpleRemediations(remediations, domain);
    const actionable = groups.filter(
      (g) => g.meta.priority.tone !== 'unknown' && g.meta.priority.tone !== 'good' && !isUnscored(g.items[0]!),
    );
    const totalWeight = actionable.reduce(
      (acc, g) => acc + (g.meta.priority.tone === 'bad' ? 3 : 1.5),
      0,
    );

    return groups.map((g) => {
      const primary = g.items[0]!;
      const inferred = inferAreaAndTransition(primary, domain);
      const unscored = isUnscored(primary);
      const isOptional = g.meta.priority.tone === 'unknown' || g.meta.priority.tone === 'good';
      const weight = g.meta.priority.tone === 'bad' ? 3 : 1.5;
      const pts =
        unscored || isOptional || totalWeight === 0 || maxHeadroom === 0
          ? 0
          : Math.max(1, Math.round((weight / totalWeight) * maxHeadroom));
      const title =
        g.items.length > 1 ? g.meta.pluralTitle(g.items.length) : g.meta.title;
      const trans = simpleTransitionFor(g.key, g.meta.priority.tone);
      const watchOutFor = primary.watchOutFor ?? g.items.find((x) => x.watchOutFor)?.watchOutFor;
      return {
        id: g.key,
        area: inferred.area,
        areaBadge: inferred.areaBadge,
        target: inferred.target,
        simpleTitle: title,
        simpleTargets: g.targets,
        now: inferred.now,
        changeTo: inferred.changeTo,
        simpleNow: trans.now,
        simpleChangeTo: trans.changeTo,
        points: pts,
        ...(unscored ? { unscored } : {}),
        minutes: Math.min(30, inferred.minutes + Math.max(0, g.items.length - 1) * 2),
        tone: g.meta.priority.tone,
        patchText: primary.after ?? primary.command ?? primary.summary,
        summary: g.meta.summary,
        ...(watchOutFor ? { watchOutFor } : {}),
        items: g.items,
      };
    });
  }

  // Technical mode: keep discrete findings sorted by priority, compute honest proportional point gains
  const raw = remediations.map((item) => {
    const inferred = inferAreaAndTransition(item, domain);
    const meta = classifySimpleFinding(item, domain);
    const unscored = isUnscored(item);
    const isOptional = item.severity === 'info' || item.verdict === 'RFC_10024_HYBRID';
    const weight =
      isOptional || unscored
        ? 0
        : item.severity === 'critical'
          ? 4
          : item.severity === 'high'
            ? 3
            : item.severity === 'medium'
              ? 1.5
              : 0.5;
    return { item, inferred, meta, isOptional, unscored, weight };
  });

  const totalWeight = raw.reduce((s, r) => s + r.weight, 0);

  return raw.map(({ item, inferred, meta, isOptional, unscored, weight }) => {
    const pts =
      unscored || isOptional || totalWeight === 0 || maxHeadroom === 0
        ? 0
        : Math.max(1, Math.round((weight / totalWeight) * maxHeadroom));
    return {
      id: item.id,
      area: inferred.area,
      areaBadge: inferred.areaBadge,
      target: inferred.target,
      simpleTitle: meta.title,
      simpleTargets: meta.target ? [meta.target] : [],
      now: inferred.now,
      changeTo: inferred.changeTo,
      simpleNow: 'Older lock',
      simpleChangeTo: 'Quantum-safe',
      points: pts,
      ...(unscored ? { unscored } : {}),
      minutes: inferred.minutes,
      tone: meta.priority.tone,
      patchText: item.after ?? item.command ?? item.summary,
      summary: item.summary,
      ...(item.watchOutFor ? { watchOutFor: item.watchOutFor } : {}),
      items: [item],
    };
  });
}

export function letterGradeFromScore(score: number): 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 92) return 'A+';
  if (score >= 82) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 35) return 'D';
  return 'F';
}

export function gradeToneFromScore(score: number): 'good' | 'warn' | 'bad' {
  if (score >= 80) return 'good';
  if (score >= 55) return 'warn';
  return 'bad';
}

export function formatMinutes(totalMin: number): string {
  if (totalMin <= 0) return '0 min';
  if (totalMin < 60) return `${totalMin} min`;
  return `${(totalMin / 60).toFixed(1)} h`;
}
