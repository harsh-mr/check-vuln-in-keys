import crypto from 'node:crypto';
import type {
  CbomComponent,
  CbomDocument,
  CutoverCheckItem,
  CutoverStatus,
  ExposureReport,
  GithubUserKeysResult,
  LocalAndRepoAudit,
  PqcVerdict,
  RemediationDiff,
  RepoBaselineComparison,
  RepoFixApplyResult,
  RepoFixPlan,
  ScanProofDiff,
  SshProbeResult,
  TlsEndpointResult,
} from '@quantafeed/core';
import {
  formatSeverity,
  formatVerdict,
  padVisible,
  renderBox,
  renderBoxTable,
  style,
  verdictShortLabel,
  visibleLength,
} from './ansi.js';
import type { FailOnThreshold } from './args.js';

export const CLI_VERSION = '0.2.0';

export function renderPrivacyBanner(): string {
  const line = `quantafeed v${CLI_VERSION} · Offline by default · Zero telemetry · Private keys are NEVER read`;
  return renderBox([style.bold(line)], 78);
}

export function verdictBreachesThreshold(
  verdict: PqcVerdict,
  threshold: FailOnThreshold,
): boolean {
  if (threshold === 'exposed') {
    return verdict === 'PP_26_4956_EXPOSED';
  }
  return verdict === 'PP_26_4956_EXPOSED' || verdict === 'CNSA_1_INTERIM';
}

function renderRemediations(remediations: RemediationDiff[], maxItems = 10): string {
  if (remediations.length === 0) {
    return style.green('  ✓ No priority remediations required.');
  }

  const deduped: RemediationDiff[] = [];
  const seen = new Set<string>();
  for (const r of remediations) {
    const key = `${r.id}:${r.title}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(r);
  }

  const shown = deduped.slice(0, maxItems);
  const blocks: string[] = [];

  shown.forEach((rem, idx) => {
    const lines: string[] = [];
    lines.push(
      `  ${style.bold(`${idx + 1}. ${rem.title}`)}  ${formatSeverity(rem.severity)}  ${style.dim(`[${rem.stack}]`)}`,
    );
    lines.push(`     ${rem.summary}`);
    lines.push(
      `     ${style.dim('NSA Clause:')} ${style.cyan(rem.nsaClause)}  ${style.dim('· Clock:')} ${rem.clock}`,
    );

    if (rem.before || rem.after) {
      if (rem.before) {
        for (const l of rem.before.split('\n')) {
          lines.push(`     ${style.red(`- ${l}`)}`);
        }
      }
      if (rem.after) {
        for (const l of rem.after.split('\n')) {
          lines.push(`     ${style.green(`+ ${l}`)}`);
        }
      }
    }

    if (rem.command) {
      lines.push(`     ${style.dim('$')} ${style.boldCyan(rem.command)}`);
    }

    if (rem.watchOutFor) {
      lines.push(`     ${style.yellow('Watch out for:')} ${rem.watchOutFor}`);
    }

    blocks.push(lines.join('\n'));
  });

  if (deduped.length > shown.length) {
    blocks.push(
      style.dim(`  … and ${deduped.length - shown.length} more findings (use --json to inspect all)`),
    );
  }

  return blocks.join('\n\n');
}

function formatHardwareStatus(status: 'ready' | 'limited' | 'unavailable' | 'permission_denied'): string {
  switch (status) {
    case 'ready':
      return style.green('READY');
    case 'limited':
      return style.yellow('LIMITED');
    case 'permission_denied':
      return style.dim('NO ACCESS');
    case 'unavailable':
    default:
      return style.dim('NOT FOUND');
  }
}

export function renderLocalAudit(audit: LocalAndRepoAudit, includePrivacyBanner = true): string {
  const sections: string[] = [];

  if (includePrivacyBanner) {
    sections.push(renderPrivacyBanner());
  }

  sections.push(
    [
      `${style.bold('Target:')} ${audit.targetLabel}   ${style.bold('Source:')} ${audit.source}   ${style.bold('Files Scanned:')} ${audit.filesScanned}`,
      `${style.bold('Overall Verdict:')} ${formatVerdict(audit.verdict)}`,
      style.dim(audit.privacyGuarantee),
    ].join('\n'),
  );

  // 1. Local Toolchain PQC Support
  if (audit.tools.length > 0) {
    sections.push(style.bold('1. Local Toolchain PQC Support'));
    const rows = audit.tools.map((t) => [
      style.bold(t.tool),
      t.installed ? style.green('yes') : style.dim('no'),
      t.version ?? style.dim('—'),
      t.minPqcVersion,
      formatVerdict(t.verdict),
      t.tlsBackend ? `${t.tlsBackend} · ${t.note}` : t.note,
    ]);
    sections.push(
      renderBoxTable(
        [
          { header: 'Tool', maxWidth: 12 },
          { header: 'Inst', maxWidth: 5 },
          { header: 'Version', maxWidth: 14 },
          { header: 'Min PQC', maxWidth: 12 },
          { header: 'Verdict', maxWidth: 18 },
          { header: 'Details', maxWidth: 42 },
        ],
        rows,
      ),
    );
  }

  // 1b. Hardware & Platform Compatibility (Non-Blocking)
  if (audit.hardware && audit.hardware.length > 0) {
    sections.push(style.bold('Hardware & Platform Capabilities (Non-Blocking)'));
    const hwRows = audit.hardware.map((h) => [
      style.bold(h.label),
      formatHardwareStatus(h.status),
      h.firmware ?? (h.model ? h.model.slice(0, 14) : style.dim('—')),
      h.supportedAlgorithms.length > 0 ? h.supportedAlgorithms.slice(0, 5).join(', ') : style.dim('—'),
      h.watchOutFor ? `${h.summary} Watch out: ${h.watchOutFor}` : h.summary,
    ]);
    sections.push(
      renderBoxTable(
        [
          { header: 'Hardware', maxWidth: 22 },
          { header: 'Status', maxWidth: 11 },
          { header: 'FW / Model', maxWidth: 14 },
          { header: 'Algorithms', maxWidth: 26 },
          { header: 'Details', maxWidth: 44 },
        ],
        hwRows,
      ),
    );
  }

  // 2. ~/.ssh Public Keys & Config
  sections.push(style.bold(`2. ~/.ssh Public Keys & Config (${audit.sshKeys.length})`));
  if (audit.sshKeys.length === 0) {
    sections.push(style.dim('  (no ~/.ssh public keys or SSH config found)'));
  } else {
    const rows = audit.sshKeys.map((k) => [
      k.file,
      k.source,
      k.keyType,
      k.bits ? String(k.bits) : style.dim('—'),
      formatVerdict(k.verdict),
      k.note,
    ]);
    sections.push(
      renderBoxTable(
        [
          { header: 'File', maxWidth: 22 },
          { header: 'Source', maxWidth: 14 },
          { header: 'Key Type', maxWidth: 20 },
          { header: 'Bits', maxWidth: 6, align: 'right' },
          { header: 'Verdict', maxWidth: 18 },
          { header: 'Note', maxWidth: 38 },
        ],
        rows,
      ),
    );
  }

  // 3. Codebase & Infra Findings
  const compatCount = audit.codeFindings.filter((f) => f.category === 'compatibility').length;
  const cryptoCount = audit.codeFindings.length - compatCount;
  sections.push(
    style.bold(
      `3. Codebase & Infra Findings (${cryptoCount} crypto${compatCount > 0 ? `, ${compatCount} upgrade-risk advisories` : ''})`,
    ),
  );
  if (audit.codeFindings.length === 0) {
    sections.push(style.green('  ✓ No exposed classical cryptography or legacy TLS configs detected.'));
  } else {
    const rows = audit.codeFindings.slice(0, 40).map((f) => [
      `${f.file}:${f.line}`,
      f.category === 'compatibility' ? style.yellow('compat') : f.category,
      f.algorithm,
      f.category === 'compatibility' ? style.yellow('ADVISORY') : formatSeverity(f.severity),
      f.category === 'compatibility' ? style.yellow('UPGRADE RISK') : formatVerdict(f.verdict),
      f.message,
    ]);
    sections.push(
      renderBoxTable(
        [
          { header: 'Location', maxWidth: 28 },
          { header: 'Category', maxWidth: 13 },
          { header: 'Algorithm', maxWidth: 16 },
          { header: 'Sev', maxWidth: 9 },
          { header: 'Verdict', maxWidth: 18 },
          { header: 'Finding', maxWidth: 38 },
        ],
        rows,
      ),
    );
    if (audit.codeFindings.length > 40) {
      sections.push(
        style.dim(`  … showing first 40 of ${audit.codeFindings.length} code findings (use --json for full output)`),
      );
    }
  }

  // 4. Priority Copy-Paste Fixes
  const remediations: RemediationDiff[] = [];
  for (const f of audit.codeFindings) {
    if (f.remediation) remediations.push(f.remediation);
  }
  for (const k of audit.sshKeys) {
    if (k.remediation) remediations.push(k.remediation);
  }
  for (const t of audit.tools) {
    if (t.installed && t.verdict === 'PP_26_4956_EXPOSED' && t.upgradeCommand) {
      remediations.push({
        id: `tool-upgrade-${t.tool}`,
        title: `Upgrade ${t.tool} to >= ${t.minPqcVersion}`,
        stack: t.tool,
        severity: 'medium',
        verdict: t.verdict,
        clock: 'cnsa2_2027',
        summary: `${t.tool} ${t.version ?? ''} lacks RFC 10024 / ML-KEM post-quantum support (${t.note}).`,
        nsaClause: 'NSA PP-26-4956 Action 2 — Upgrade cryptographic libraries & toolchains',
        command: t.upgradeCommand,
        watchOutFor:
          t.tool === 'openssl'
            ? 'Upgrading system OpenSSL can break dynamically linked binaries; prefer side-by-side OpenSSL 3.5+ or upgraded OS/container base images.'
            : `Verify existing scripts/configs against ${t.tool} >= ${t.minPqcVersion} in staging before rolling out to production hosts.`,
      });
    }
  }

  sections.push(style.bold('4. Priority Copy-Paste Fixes'));
  sections.push(renderRemediations(remediations));

  return sections.join('\n\n');
}

function formatEndpointGroup(ep: TlsEndpointResult): string {
  const g = ep.wire?.negotiatedGroup;
  if (g) return `${g.name} (${g.hex})`;
  if (ep.errorCode) return style.dim(ep.errorCode);
  return style.dim('—');
}

function formatEndpointCert(ep: TlsEndpointResult): string {
  const leaf = ep.cert?.leaf;
  if (!leaf) return style.dim('—');
  if (leaf.curve) return `${leaf.keyAlgorithm} ${leaf.curve}`;
  return `${leaf.keyAlgorithm}-${leaf.keyBits}`;
}

function wrapPlainWords(text: string, maxWidth: number): string[] {
  const words = text.trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) return [''];
  const lines: string[] = [];
  let current = '';
  for (const word of words) {
    if (!current) {
      current = word;
    } else if (current.length + 1 + word.length <= maxWidth) {
      current = `${current} ${word}`;
    } else {
      lines.push(current);
      current = word;
    }
  }
  if (current) lines.push(current);
  return lines;
}

export function renderCdnIllusionBanner(report: ExposureReport): string {
  const ci = report.cdnIllusion;
  const colWidth = 37;

  const leftLines = [
    style.dim('FRONT DOOR / EDGE SURFACE'),
    formatVerdict(ci.edgeVerdict),
    ci.edgeLabel,
    ci.cdnDetected ? `CDN: ${style.bold(ci.cdnDetected)}` : 'CDN: Direct / Origin',
  ];

  const rightLines = [
    style.dim('FULL COMPANY SURFACE'),
    formatVerdict(ci.surfaceVerdict),
    ci.surfaceLabel,
    `Endpoints: ${ci.pqcEndpoints}/${ci.totalEndpoints} PQC · Vendors: ${ci.pqcVendors}/${ci.totalVendors} PQC`,
  ];

  const divider = style.dim(' │ ');
  const top = style.dim(`┌${'─'.repeat(colWidth + 2)}┬${'─'.repeat(colWidth + 2)}┐`);
  const mid = style.dim(`├${'─'.repeat(colWidth + 2)}┴${'─'.repeat(colWidth + 2)}┤`);
  const bot = style.dim(`└${'─'.repeat(colWidth * 2 + 5)}┘`);
  const fullInner = colWidth * 2 + 3;

  const splitRows: string[] = [];
  for (let i = 0; i < Math.max(leftLines.length, rightLines.length); i += 1) {
    const left = padVisible(leftLines[i] ?? '', colWidth);
    const right = padVisible(rightLines[i] ?? '', colWidth);
    splitRows.push(`${style.dim('│')} ${left}${divider}${right} ${style.dim('│')}`);
  }

  const badge = ci.hasIllusion
    ? style.bgRed(' CDN ILLUSION DETECTED ')
    : ci.surfaceVerdict === 'CNSA_2_READY' || ci.surfaceVerdict === 'RFC_10024_HYBRID'
      ? style.bgGreen(' SURFACE ALIGNED ')
      : style.bgYellow(' EXPOSURE DETECTED ');

  const countdown = `${report.cnsa2DaysRemaining}d until Jan 1, 2027 CNSA 2.0 deadline`;
  const footer1 = `${badge}  ${style.bold(report.domain)}  ${style.dim(`(${report.mode} · ${report.durationMs}ms)`)}`;
  const headlineRows = wrapPlainWords(ci.headline, fullInner).map(
    (line) => `${style.dim('│')} ${padVisible(style.bold(line), fullInner)} ${style.dim('│')}`,
  );
  const footer3 = `${style.dim('NSA PP-26-4956 ·')} ${style.yellow(countdown)}`;

  return [
    top,
    ...splitRows,
    mid,
    `${style.dim('│')} ${padVisible(footer1, fullInner)} ${style.dim('│')}`,
    ...headlineRows,
    `${style.dim('│')} ${padVisible(footer3, fullInner)} ${style.dim('│')}`,
    bot,
  ].join('\n');
}

export function renderDomainReport(report: ExposureReport): string {
  const sections: string[] = [];

  sections.push(renderCdnIllusionBanner(report));

  const s = report.stats;
  sections.push(
    [
      style.bold('Surface Summary:'),
      `Checked ${style.bold(String(s.totalChecked))}`,
      `${style.green(`CNSA 2.0: ${s.cnsa2Ready}`)}`,
      `${style.cyan(`Hybrid: ${s.hybridReady}`)}`,
      `${style.yellow(`Interim: ${s.interim}`)}`,
      `${style.red(`Exposed: ${s.exposed}`)}`,
      `${style.gray(`Inconclusive: ${s.inconclusive}`)}`,
    ].join('  ·  '),
  );

  // 1. TLS & Subdomains Table
  const endpoints: TlsEndpointResult[] = [report.apex, ...report.subdomains];
  sections.push(style.bold(`1. TLS & Subdomains (${endpoints.length})`));
  sections.push(
    renderBoxTable(
      [
        { header: 'Host', maxWidth: 28 },
        { header: 'Role', maxWidth: 10 },
        { header: 'Verdict', maxWidth: 18 },
        { header: 'Negotiated Group', maxWidth: 26 },
        { header: 'Cert Key', maxWidth: 16 },
        { header: 'Latency', maxWidth: 8, align: 'right' },
      ],
      endpoints.map((ep) => [
        ep.cdnProvider ? `${ep.host} (${ep.cdnProvider})` : ep.host,
        ep.role,
        formatVerdict(ep.verdict),
        formatEndpointGroup(ep),
        formatEndpointCert(ep),
        ep.wire ? `${ep.wire.latencyMs}ms` : style.dim('—'),
      ]),
    ),
  );

  // 1b. TLS Size & Middlebox Compatibility Readout (when available)
  const apexBudget = report.apex.cert?.sizeBudget;
  const middleboxDrops = endpoints.filter((ep) => ep.wire?.middleboxDropDetected);
  if (apexBudget || middleboxDrops.length > 0) {
    const tlsCompatLines: string[] = [];
    if (apexBudget) {
      const iw10Status = apexBudget.fitsIw10WithMlkem
        ? style.green('fits IW10')
        : style.yellow('exceeds IW10');
      tlsCompatLines.push(
        `  ${style.dim('TLS first-burst budget:')} ${apexBudget.chainWireBytes.toLocaleString()} B cert chain (${apexBudget.wireCertCount} wire cert${apexBudget.wireCertCount === 1 ? '' : 's'}) · ~${apexBudget.withMlkemFirstFlightBytes.toLocaleString()} / ${apexBudget.iw10BudgetBytes.toLocaleString()} B with ML-KEM (${iw10Status}) · ~${apexBudget.projectedMldsa65FirstFlightBytes.toLocaleString()} B with ML-DSA-65`,
      );
    }
    if (middleboxDrops.length > 0) {
      tlsCompatLines.push(
        `  ${style.yellow('ML-KEM middlebox alert:')} ${middleboxDrops.map((e) => e.host).join(', ')} dropped or stalled on the ~1.5 KB hybrid ML-KEM ClientHello.`,
      );
    } else if (report.apex.wire?.clientHelloBytes) {
      tlsCompatLines.push(
        `  ${style.dim('ML-KEM middlebox check:')} ${style.green('clean')} (${report.apex.wire.clientHelloBytes.toLocaleString()} B hybrid ClientHello accepted${report.apex.wire.hrrTriggered ? ' via HRR' : ''})`,
      );
    }
    sections.push(tlsCompatLines.join('\n'));
  }

  // 2. Email & DNSSEC Summary
  const e = report.emailDns;
  sections.push(style.bold('2. Email Transport & DNSSEC Summary'));
  const dnssecAlgs =
    e.dnssec.algorithms.length > 0
      ? e.dnssec.algorithms.map((a) => `${a.name} (#${a.id})`).join(', ')
      : e.dnssec.enabled
        ? 'enabled'
        : 'not signed';
  const dnsSizeDetail = e.dnssec.sizeCheck
    ? (() => {
        const sc = e.dnssec.sizeCheck!;
        const bytesPart =
          sc.dnskeyResponseBytes !== undefined
            ? `${sc.dnskeyResponseBytes}/${sc.udpLimitBytes} B DNSKEY`
            : `limit ${sc.udpLimitBytes} B`;
        const tcpPart =
          sc.tcpFallbackStatus === 'open'
            ? 'TCP/53 OK'
            : sc.tcpFallbackStatus === 'refused'
              ? 'TCP/53 REFUSED'
              : sc.tcpFallbackStatus === 'blocked_or_timeout'
                ? 'TCP/53 blocked/timeout'
                : 'TCP/53 skipped';
        const rsa4096 = sc.projections.find((p) => p.algorithm.includes('4096'));
        const projPart = rsa4096 ? ` · RSA-4096 ≈ ${rsa4096.estimatedBytes} B` : '';
        return `${bytesPart} · ${tcpPart}${projPart}`;
      })()
    : null;
  const dkimSummary =
    e.dkim.length > 0
      ? e.dkim
          .map((d) => {
            const base = `${d.selector}: ${d.keyType}${d.keyBits ? `-${d.keyBits}` : ''}`;
            if (d.reassemblyValid === false) return `${base} [BROKEN TXT]`;
            if (d.chunkCount && d.chunkCount > 1) return `${base} (${d.chunkCount} TXT chunks OK)`;
            return base;
          })
          .join(', ')
      : 'none discovered';
  const mxSummary =
    e.mxHosts.length > 0
      ? e.mxHosts
          .map((m) => `${m.exchange} (${m.port25Status})`)
          .join(', ')
      : 'no MX records';

  sections.push(
    renderBoxTable(
      [
        { header: 'Control', maxWidth: 16 },
        { header: 'Verdict', maxWidth: 18 },
        { header: 'Details', maxWidth: 64 },
      ],
      [
        ['Overall Email', formatVerdict(e.verdict), e.summary],
        [
          'DNSSEC',
          formatVerdict(e.dnssec.verdict),
          `AD=${e.dnssec.authenticatedData ? 'yes' : 'no'} · ${dnssecAlgs}`,
        ],
        ...(dnsSizeDetail
          ? [
              [
                'DNS Size / TCP',
                e.dnssec.sizeCheck?.exceedsUdpLimit || e.dnssec.sizeCheck?.tcpFallbackStatus === 'refused'
                  ? style.yellow('WATCH OUT')
                  : style.green('HEADROOM OK'),
                dnsSizeDetail,
              ],
            ]
          : []),
        [
          'MTA-STS',
          formatVerdict(e.mtaSts.verdict),
          e.mtaSts.hasRecord
            ? `mode=${e.mtaSts.mode ?? 'unknown'} · ${e.mtaSts.summary}`
            : e.mtaSts.summary,
        ],
        [
          'DANE / TLSA',
          formatVerdict(e.dane.verdict),
          e.dane.hasTlsa ? `${e.dane.records.length} TLSA record(s)` : e.dane.summary,
        ],
        ['DKIM Keys', style.dim('inventory'), dkimSummary],
        [
          'MX / STARTTLS',
          style.dim(e.port25Status),
          `${mxSummary} · SPF=${e.spfRecord ? 'yes' : 'no'} · DMARC=${e.dmarcRecord ? 'yes' : 'no'}`,
        ],
      ],
    ),
  );

  // 3. SaaS Vendors Table
  sections.push(style.bold(`3. SaaS Vendors (${report.saasVendors.length})`));
  if (report.saasVendors.length === 0) {
    sections.push(style.dim('  No SaaS vendors fingerprinted from public DNS records.'));
  } else {
    sections.push(
      renderBoxTable(
        [
          { header: 'Vendor', maxWidth: 18 },
          { header: 'Category', maxWidth: 14 },
          { header: 'Operational Endpoint', maxWidth: 28 },
          { header: 'Verdict', maxWidth: 18 },
          { header: 'Negotiated Group', maxWidth: 24 },
        ],
        report.saasVendors.map((v) => [
          style.bold(v.name),
          v.category,
          v.operationalHost,
          formatVerdict(v.verdict),
          formatEndpointGroup(v.tlsResult),
        ]),
      ),
    );
  }

  // 4. Login Token Signing (OIDC / OAuth JWKS)
  const identity = report.identity;
  if (identity) {
    sections.push(style.bold(`4. Login Token Signing (${identity.providers.length} provider${identity.providers.length === 1 ? '' : 's'})`));
    const keyRows = identity.providers.flatMap((p) =>
      p.keys.map((k) => [
        p.thirdParty ? `${p.issuer} (3rd party)` : p.issuer,
        k.kid ?? style.dim('—'),
        k.leaksSecret ? style.boldRed(`${k.algorithm} · SECRET LEAKED`) : k.algorithm,
        k.use,
        formatVerdict(k.verdict),
      ]),
    );
    if (keyRows.length === 0) {
      sections.push(style.dim(`  ${identity.summary}`));
    } else {
      sections.push(
        renderBoxTable(
          [
            { header: 'Issuer', maxWidth: 30 },
            { header: 'Key ID', maxWidth: 18 },
            { header: 'Key', maxWidth: 24 },
            { header: 'Use', maxWidth: 7 },
            { header: 'Verdict', maxWidth: 18 },
          ],
          keyRows,
        ),
      );
      sections.push(style.dim(`  ${identity.summary}`));
    }
  }

  // 5. Priority Fixes
  sections.push(style.bold(`${identity ? '5' : '4'}. Priority Copy-Paste Fixes`));
  sections.push(renderRemediations(report.priorityRemediations));

  if (report.apex.wire?.opensslReproCmd) {
    sections.push(
      `${style.dim('Verify live with OpenSSL:')} ${style.cyan(report.apex.wire.opensslReproCmd)}`,
    );
  }

  return sections.join('\n\n');
}

export function renderSshProbe(result: SshProbeResult): string {
  const lines: string[] = [];
  lines.push(
    renderBox(
      [
        `${style.bold('SSH PQC KEXINIT Probe')}  ·  ${result.host}:${result.port}`,
        `Verdict: ${formatVerdict(result.verdict)}`,
        result.banner ? `Banner:  ${style.cyan(result.banner)}` : style.dim('Banner:  (none)'),
        result.preferredKex
          ? `Preferred KEX: ${style.bold(result.preferredKex)}`
          : style.dim('Preferred KEX: (none)'),
      ],
      76,
    ),
  );

  lines.push(
    renderBoxTable(
      [
        { header: 'Capability', maxWidth: 36 },
        { header: 'Status', maxWidth: 16 },
        { header: 'Notes', maxWidth: 46 },
      ],
      [
        [
          'ML-KEM Hybrid KEX (mlkem768x25519)',
          result.supportsMlkemKex ? style.boldGreen('SUPPORTED') : style.boldRed('MISSING'),
          'OpenSSH 10.0+ default post-quantum KEX',
        ],
        [
          'sntrup761x25519 Hybrid KEX',
          result.supportsSntrupKex ? style.yellow('SUPPORTED') : style.dim('missing'),
          'OpenSSH 9.x interim PQ KEX (non-NIST)',
        ],
        [
          'ML-DSA Host Key (ssh-mldsa*)',
          result.supportsMldsaHostKey ? style.boldGreen('SUPPORTED') : style.dim('not advertised'),
          'OpenSSH 10.6 hybrid ML-DSA authentication',
        ],
      ],
    ),
  );

  if (result.kexAlgorithms.length > 0) {
    lines.push(`${style.bold('Advertised KEX Algorithms:')}\n  ${result.kexAlgorithms.join(', ')}`);
  }
  if (result.hostKeyAlgorithms.length > 0) {
    lines.push(
      `${style.bold('Advertised Host Key Algorithms:')}\n  ${result.hostKeyAlgorithms.join(', ')}`,
    );
  }
  if (result.error) {
    lines.push(`${style.boldRed('Error:')} ${result.error}`);
  } else {
    lines.push(`${style.bold('Summary:')} ${result.summary}`);
  }

  if (result.remediations.length > 0) {
    lines.push(style.bold('Priority Fixes'));
    lines.push(renderRemediations(result.remediations));
  }

  return lines.join('\n\n');
}

export function renderGithubUserKeys(result: GithubUserKeysResult): string {
  const sections: string[] = [];

  sections.push(
    renderBox(
      [
        `${style.bold(`GitHub SSH Key Audit: @${result.username}`)}`,
        `Keys URL: ${style.cyan(result.keysUrl)}`,
        `Verdict:  ${formatVerdict(result.verdict)}  ·  ${result.keys.length} key(s)`,
        ...wrapPlainWords(result.summary, 76),
      ],
      76,
    ),
  );

  sections.push(
    renderBoxTable(
      [
        { header: '#', maxWidth: 4, align: 'right' },
        { header: 'Key Type', maxWidth: 24 },
        { header: 'Bits', maxWidth: 6, align: 'right' },
        { header: 'Verdict', maxWidth: 18 },
        { header: 'Note', maxWidth: 44 },
      ],
      result.keys.map((k, idx) => [
        String(idx + 1),
        k.keyType,
        k.bits ? String(k.bits) : style.dim('—'),
        formatVerdict(k.verdict),
        k.note,
      ]),
    ),
  );

  const remediations = result.keys
    .map((k) => k.remediation)
    .filter((r): r is RemediationDiff => Boolean(r));
  if (remediations.length > 0) {
    sections.push(style.bold('Upgrade Guidance'));
    sections.push(renderRemediations(remediations));
  }

  return sections.join('\n\n');
}

export function formatSyncPrivacyManifest(
  audit: LocalAndRepoAudit,
  code: string,
  serverUrl: string,
): {
  summaryLine: string;
  fullPrompt: string;
  publicKeyCount: number;
  containsPrivateKeyMaterial: boolean;
} {
  const publicKeyCount = audit.sshKeys.filter((k) => k.source !== 'private_unread').length;
  const unreadPrivateCount = audit.sshKeys.filter((k) => k.source === 'private_unread').length;
  // Actually inspect the exact bytes that would be uploaded instead of asserting it.
  const containsPrivateKeyMaterial = payloadContainsPrivateKeyMaterial(audit);

  const summaryLine = `${audit.tools.length} tools · ${publicKeyCount} public keys · ${audit.codeFindings.length} code findings · ${containsPrivateKeyMaterial ? 'PRIVATE KEY MATERIAL DETECTED' : '0 private keys'}`;
  const lines = [
    style.bold('Pre-Upload Privacy Manifest'),
    `Destination: ${style.cyan(`${serverUrl}/api/sync/${code}`)} (ephemeral 30-min RAM TTL · zero disk persistence)`,
    `Payload:     ${style.bold(summaryLine)}`,
    style.dim(
      'Code findings include the file path, line number and a short (<=140 char) source snippet.',
    ),
    unreadPrivateCount > 0
      ? style.dim(
          `Note: ${unreadPrivateCount} private key file(s) were NEVER read; only filename inventory metadata is included.`,
        )
      : null,
    containsPrivateKeyMaterial
      ? style.boldRed('Blocked: the payload contains a private key header; upload is refused.')
      : style.dim('Checked: no private key headers found in the serialized payload.'),
  ].filter((line): line is string => line !== null);

  const promptLine = `${summaryLine} · Push metadata to session ${code}? [y/N] `;
  return {
    summaryLine,
    fullPrompt: `${renderBox(lines, 76)}\n${promptLine}`,
    publicKeyCount,
    containsPrivateKeyMaterial,
  };
}

const PRIVATE_KEY_MARKER_RE = /-----BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY-----/i;

/** True when the JSON that `--sync` would upload contains any private key header. */
export function payloadContainsPrivateKeyMaterial(audit: LocalAndRepoAudit): boolean {
  return PRIVATE_KEY_MARKER_RE.test(JSON.stringify(audit));
}

/**
 * Generates a valid CycloneDX 1.6 CBOM document directly from a Layer 2 LocalAndRepoAudit
 * when `--cbom` is invoked on a local/repo scan.
 */
export function buildLocalCbom(audit: LocalAndRepoAudit): CbomDocument {
  const components: CbomComponent[] = [];

  audit.tools.forEach((tool, idx) => {
    if (!tool.installed) return;
    components.push({
      type: 'application',
      'bom-ref': `local-tool-${idx}-${tool.tool}`,
      name: tool.tool,
      version: tool.version ?? 'unknown',
      description: tool.note,
      properties: [
        { name: 'quantafeed:verdict', value: tool.verdict },
        { name: 'quantafeed:minPqcVersion', value: tool.minPqcVersion },
        ...(tool.tlsBackend ? [{ name: 'quantafeed:tlsBackend', value: tool.tlsBackend }] : []),
      ],
    });
  });

  (audit.hardware ?? []).forEach((hw, idx) => {
    if (!hw.detected) return;
    components.push({
      type: 'device',
      'bom-ref': `local-hw-${idx}-${hw.component}`,
      name: hw.label,
      version: hw.firmware,
      description: hw.summary,
      properties: [
        { name: 'quantafeed:hardware-kind', value: hw.component },
        { name: 'quantafeed:status', value: hw.status },
        { name: 'quantafeed:supports-pqc', value: String(hw.supportsPqc) },
        ...(hw.supportedAlgorithms.length > 0
          ? [{ name: 'quantafeed:algorithms', value: hw.supportedAlgorithms.join(', ') }]
          : []),
      ],
    });
  });

  audit.sshKeys.forEach((key, idx) => {
    if (key.source === 'private_unread') return;
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `ssh-key-${idx}`,
      name: `${key.keyType} (${key.file})`,
      description: key.note,
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'public-key',
          state: 'active',
          size: key.bits,
          format: 'OpenSSH',
        },
      },
      properties: [
        { name: 'quantafeed:verdict', value: key.verdict },
        { name: 'quantafeed:source', value: key.source },
      ],
    });
  });

  audit.codeFindings.forEach((finding, idx) => {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `code-finding-${idx}-${finding.id}`,
      name: `${finding.algorithm} (${finding.file}:${finding.line})`,
      description: finding.message,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: finding.category === 'jwt' ? 'signature' : 'other',
          parameterSetIdentifier: finding.algorithm,
        },
      },
      properties: [
        { name: 'quantafeed:verdict', value: finding.verdict },
        { name: 'quantafeed:severity', value: finding.severity },
        { name: 'quantafeed:category', value: finding.category },
        { name: 'quantafeed:clock', value: finding.clock },
      ],
    });
  });

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: audit.scannedAt,
      tools: {
        components: [
          {
            type: 'application',
            name: 'quantafeed',
            version: CLI_VERSION,
            description: 'Post-Quantum Cryptography & NSA PP-26-4956 full-stack exposure scanner',
          },
        ],
      },
      component: {
        type: 'application',
        name: audit.targetLabel,
        'bom-ref': 'target-local-audit',
        description: `Layer 2 ${audit.source} audit (${verdictShortLabel(audit.verdict)})`,
      },
      properties: [
        { name: 'quantafeed:verdict', value: audit.verdict },
        { name: 'quantafeed:filesScanned', value: String(audit.filesScanned) },
      ],
    },
    components,
  };
}

export function formatStreamProgressLine(prefix: string, detail: string): string {
  const paddedPrefix = padVisible(style.cyan(prefix), Math.max(10, visibleLength(prefix)));
  return `  ${style.dim('›')} ${paddedPrefix} ${detail}`;
}

function cliVerdictWeight(v: PqcVerdict): number {
  switch (v) {
    case 'CNSA_2_READY':
      return 1;
    case 'RFC_10024_HYBRID':
      return 0.92;
    case 'CNSA_1_INTERIM':
      return 0.55;
    case 'PP_26_4956_EXPOSED':
      return 0.15;
    default:
      return 0.5;
  }
}

export function computeCliDomainScore(report: ExposureReport): { score: number; grade: string } {
  const frontDoorPts = Math.round(cliVerdictWeight(report.apex.verdict) * 40);
  const defSubs = report.subdomains.filter((s) => s.verdict !== 'INCONCLUSIVE');
  const subPts =
    defSubs.length > 0
      ? Math.round(
          (defSubs.reduce((sum, s) => sum + cliVerdictWeight(s.verdict), 0) / defSubs.length) * 35,
        )
      : Math.round(cliVerdictWeight(report.apex.verdict) * 35);
  const wire = report.apex.wire;
  const tls13Ok = Boolean(wire && /1\.3/.test(wire.negotiatedVersion) && !wire.middleboxDropDetected);
  const transportPts = wire
    ? (tls13Ok ? 9 : 3) + (!wire.tls12Supported ? 3 : 0) + (report.apex.cert?.valid ? 3 : 2)
    : 0;
  const emailPts = Math.round(cliVerdictWeight(report.emailDns.verdict) * 10);
  const score = Math.max(0, Math.min(100, frontDoorPts + subPts + transportPts + emailPts));
  const grade =
    score >= 95
      ? 'A+'
      : score >= 88
        ? 'A'
        : score >= 78
          ? 'B'
          : score >= 65
            ? 'C'
            : score >= 50
              ? 'D'
              : 'F';
  return { score, grade };
}

export function renderCutoverResult(
  title: string,
  status: CutoverStatus,
  summary: string,
  checks: CutoverCheckItem[],
): string {
  const badge =
    status === 'safe_to_switch'
      ? style.boldGreen('SAFE TO SWITCH')
      : status === 'warning'
        ? style.boldYellow('READY WITH WARNINGS')
        : style.boldRed('BLOCKED — DO NOT CUT OVER');

  const lines: string[] = [
    renderBox([style.bold(title), `Status: ${badge}`, summary], 84),
    '',
  ];

  const rows = checks.map((c) => [
    c.label,
    c.status === 'pass'
      ? style.boldGreen('PASS')
      : c.status === 'warn'
        ? style.boldYellow('WARN')
        : style.boldRed('FAIL'),
    c.detail,
  ]);
  lines.push(
    renderBoxTable(
      [
        { header: 'Check', maxWidth: 32 },
        { header: 'Result', maxWidth: 8 },
        { header: 'Detail', maxWidth: 56 },
      ],
      rows,
    ),
  );
  return lines.join('\n');
}

export function renderProofDiff(diff: ScanProofDiff): string {
  const deltaStr = diff.scoreDelta > 0 ? `+${diff.scoreDelta}` : `${diff.scoreDelta}`;
  const badge =
    diff.outcome === 'improved'
      ? style.boldGreen(`IMPROVED (${deltaStr} pts)`)
      : diff.outcome === 'regressed'
        ? style.boldRed(`REGRESSED (${deltaStr} pts)`)
        : style.dim('UNCHANGED (0 pts)');

  const lines: string[] = [
    renderBox(
      [
        style.bold(`Before → After Verification Proof — ${diff.domain}`),
        `Score: ${diff.beforeScore}/100 (${diff.beforeGrade}) → ${diff.afterScore}/100 (${diff.afterGrade})  ·  ${badge}`,
        diff.summary,
      ],
      84,
    ),
    '',
  ];

  if (diff.improved.length > 0) {
    lines.push(style.boldGreen(`Verified Upgrades (${diff.improved.length})`));
    lines.push(
      renderBoxTable(
        [
          { header: 'Area', maxWidth: 12 },
          { header: 'Target', maxWidth: 28 },
          { header: 'Before', maxWidth: 22 },
          { header: 'After', maxWidth: 24 },
        ],
        diff.improved.map((i) => [i.area, i.target, i.before, style.green(i.after)]),
      ),
    );
    lines.push('');
  }

  if (diff.regressed.length > 0) {
    lines.push(style.boldRed(`Regressions Detected (${diff.regressed.length})`));
    lines.push(
      renderBoxTable(
        [
          { header: 'Area', maxWidth: 12 },
          { header: 'Target', maxWidth: 28 },
          { header: 'Before', maxWidth: 22 },
          { header: 'After', maxWidth: 24 },
        ],
        diff.regressed.map((r) => [r.area, r.target, r.before, style.red(r.after)]),
      ),
    );
    lines.push('');
  }

  if (diff.safetyChecks.length > 0) {
    lines.push(style.bold('Post-Upgrade Safety Checks'));
    lines.push(
      renderBoxTable(
        [
          { header: 'Check', maxWidth: 32 },
          { header: 'Status', maxWidth: 8 },
          { header: 'Detail', maxWidth: 52 },
        ],
        diff.safetyChecks.map((s) => [
          s.label,
          s.status === 'pass'
            ? style.boldGreen('PASS')
            : s.status === 'warn'
              ? style.boldYellow('WARN')
              : style.boldRed('FAIL'),
          s.detail,
        ]),
      ),
    );
  }

  return lines.join('\n');
}

export function renderRepoFixPlan(
  plan: RepoFixPlan,
  applied?: RepoFixApplyResult,
): string {
  const modeLabel = applied
    ? style.boldGreen(`APPLIED (${applied.appliedEdits} edit(s) across ${applied.appliedFiles.length} file(s))`)
    : style.boldCyan(`DRY RUN (${plan.readyCount} ready · ${plan.heldCount} held · ${plan.coordinatedSkippedCount} coordinated · ${plan.manualCount} manual)`);

  const lines: string[] = [
    renderBox(
      [
        style.bold(`QuantaFeed Dependency-Aware Auto-Fixer — ${plan.targetLabel}`),
        `Mode: ${modeLabel}`,
        plan.environment.hasLegacyOpensslBase
          ? style.yellow(
              `Dependency guard active: detected legacy OpenSSL < 3.5 Dockerfile base (${plan.environment.dockerBaseImages
                .filter((d) => d.supportsOpenssl35 === false)
                .map((d) => `${d.file}: ${d.image}`)
                .slice(0, 2)
                .join(', ')})`,
            )
          : 'Environment check: no conflicting legacy OpenSSL < 3.5 Dockerfiles detected.',
      ],
      88,
    ),
    '',
  ];

  if (plan.edits.length === 0) {
    lines.push(style.green('✓ No actionable crypto or compatibility edits found in this repository.'));
    return lines.join('\n');
  }

  const rows = plan.edits.map((e) => {
    const statusLabel =
      e.status === 'ready'
        ? applied
          ? style.boldGreen('APPLIED')
          : style.boldGreen('READY')
        : e.status === 'held_dependency'
          ? style.boldYellow('HELD')
          : e.status === 'skipped_coordination'
            ? style.cyan('COORD')
            : style.dim('MANUAL');
    return [
      `${e.file}:${e.line}`,
      statusLabel,
      e.title,
      e.reason ?? e.watchOutFor ?? 'Safe single-line patch',
    ];
  });

  lines.push(
    renderBoxTable(
      [
        { header: 'Location', maxWidth: 28 },
        { header: 'Status', maxWidth: 8 },
        { header: 'Fix', maxWidth: 30 },
        { header: 'Safety / Watch out for', maxWidth: 44 },
      ],
      rows,
    ),
  );

  if (!applied && plan.unifiedDiff) {
    lines.push('');
    lines.push(style.bold('Unified Diff Preview (`--apply` to write, or `--out fix.patch` for `git apply`):'));
    for (const diffLine of plan.unifiedDiff.split('\n')) {
      if (diffLine.startsWith('+++') || diffLine.startsWith('---')) {
        lines.push(style.bold(diffLine));
      } else if (diffLine.startsWith('@@')) {
        lines.push(style.cyan(diffLine));
      } else if (diffLine.startsWith('+')) {
        lines.push(style.green(diffLine));
      } else if (diffLine.startsWith('-')) {
        lines.push(style.red(diffLine));
      } else {
        lines.push(style.dim(diffLine));
      }
    }
  }

  if (applied && applied.verificationHints.length > 0) {
    lines.push('');
    lines.push(style.bold('Next — Verify Locally Before Committing:'));
    for (const hint of applied.verificationHints) {
      lines.push(`  • ${hint}`);
    }
  }

  return lines.join('\n');
}

export function renderRepoBaselineComparison(comp: RepoBaselineComparison): string {
  const badge = comp.passesCiGate
    ? style.boldGreen('PASSED (0 new regressions)')
    : style.boldRed(`FAILED (+${comp.newBlockingFindings.length} new regression(s))`);

  const lines: string[] = [
    renderBox(
      [
        style.bold('QuantaFeed CI Repo Baseline Gate'),
        `Status: ${badge}`,
        comp.summary,
      ],
      84,
    ),
    '',
  ];

  if (comp.newBlockingFindings.length > 0) {
    lines.push(style.boldRed(`New Blocking Regressions (${comp.newBlockingFindings.length})`));
    lines.push(
      renderBoxTable(
        [
          { header: 'Location', maxWidth: 28 },
          { header: 'Algorithm', maxWidth: 22 },
          { header: 'Finding', maxWidth: 46 },
        ],
        comp.newBlockingFindings.map((f) => [`${f.file}:${f.line}`, f.algorithm, f.message]),
      ),
    );
    lines.push('');
  }

  if (comp.newCompatibilityFindings.length > 0) {
    lines.push(
      style.boldYellow(`New Upgrade-Risk Advisories (Non-Blocking: ${comp.newCompatibilityFindings.length})`),
    );
    lines.push(
      renderBoxTable(
        [
          { header: 'Location', maxWidth: 28 },
          { header: 'Risk', maxWidth: 22 },
          { header: 'Detail', maxWidth: 46 },
        ],
        comp.newCompatibilityFindings.map((f) => [`${f.file}:${f.line}`, f.algorithm, f.message]),
      ),
    );
    lines.push('');
  }

  if (comp.resolvedEntries.length > 0) {
    lines.push(
      style.boldGreen(`Resolved Legacy Baseline Debt (-${comp.resolvedEntries.length} item(s)):`),
    );
    for (const r of comp.resolvedEntries.slice(0, 10)) {
      lines.push(`  ✓ ${r.file} (${r.algorithm})`);
    }
  }

  return lines.join('\n');
}


