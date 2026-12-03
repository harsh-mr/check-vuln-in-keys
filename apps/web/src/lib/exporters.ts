import type {
  CbomComponent,
  CbomDocument,
  ExposureReport,
  LocalAndRepoAudit,
  TlsEndpointResult,
} from '@quantafeed/core/browser';
import { VERDICT_META, isPqcProtected } from './verdict';

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

export function downloadJson(filename: string, payload: unknown): void {
  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function buildBadgeMarkdown(domain: string, origin: string): string {
  const safe = encodeURIComponent(domain);
  return `[![quantafeed PQC Status](${origin}/badge/${safe}.svg)](${origin}/?domain=${safe})`;
}

export function buildBadgeHtml(domain: string, origin: string): string {
  const safe = encodeURIComponent(domain);
  return `<a href="${origin}/?domain=${safe}"><img src="${origin}/badge/${safe}.svg" alt="quantafeed PQC status for ${domain}" /></a>`;
}

export function buildSlackSummary(
  report: ExposureReport,
  localAudit?: LocalAndRepoAudit | null,
): string {
  const edgeMeta = VERDICT_META[report.cdnIllusion.edgeVerdict];
  const surfMeta = VERDICT_META[report.cdnIllusion.surfaceVerdict];
  const allSubs = [report.apex, ...report.subdomains];
  const pqcSubs = allSubs.filter((e) => isPqcProtected(e.verdict)).length;
  const pqcVendors = report.saasVendors.filter((v) => isPqcProtected(v.verdict)).length;

  const lines: string[] = [
    `*quantafeed Post-Quantum Audit — \`${report.domain}\`* (NSA PP-26-4956 · ${report.cnsa2DaysRemaining}d to CNSA 2.0 Jan 2027)`,
    `• *Front Door / Edge:* ${edgeMeta.label}${report.apex.wire?.negotiatedGroup ? ` (\`${report.apex.wire.negotiatedGroup.name}\` ${report.apex.wire.negotiatedGroup.hex})` : ''}${report.cdnIllusion.cdnDetected ? ` via ${report.cdnIllusion.cdnDetected}` : ''}`,
    `• *Full Company Surface:* ${surfMeta.label}${report.cdnIllusion.hasIllusion ? ' — *CDN Illusion Detected*' : ''}`,
    `• *Endpoints:* ${pqcSubs}/${allSubs.length} quantum-safe (${report.cdnIllusion.exposedEndpoints} exposed)`,
    `• *Email & DNSSEC:* ${VERDICT_META[report.emailDns.verdict].label} (DNSSEC ${report.emailDns.dnssec.enabled ? 'enabled' : 'disabled'}, MTA-STS ${report.emailDns.mtaSts.mode ?? 'missing'})`,
    `• *SaaS Vendors:* ${pqcVendors}/${report.saasVendors.length} quantum-safe (${report.cdnIllusion.exposedVendors} exposed)`,
  ];

  const mergedLocal = localAudit ?? report.localAudit;
  if (mergedLocal) {
    lines.push(
      `• *Local & Repo (Layer 2):* ${VERDICT_META[mergedLocal.verdict].label} (${mergedLocal.tools.length} tools · ${mergedLocal.sshKeys.length} SSH keys · ${mergedLocal.codeFindings.length} code findings)`,
    );
  }

  if (report.priorityRemediations.length > 0) {
    lines.push('', '*Fix First:*');
    for (const rem of report.priorityRemediations.slice(0, 3)) {
      lines.push(`1. [${rem.stack}] ${rem.title} — _${rem.nsaClause}_`);
    }
  }

  return lines.join('\n');
}

function endpointToCbomComponents(ep: TlsEndpointResult, idx: number): CbomComponent[] {
  const comps: CbomComponent[] = [];
  const baseRef = `tls-${ep.role}-${idx}-${ep.host.replace(/[^a-zA-Z0-9.-]/g, '_')}`;

  comps.push({
    type: 'cryptographic-asset',
    'bom-ref': baseRef,
    name: `${ep.host}:${ep.port}`,
    description: ep.summary,
    cryptoProperties: {
      assetType: 'protocol',
      protocolProperties: {
        type: 'tls',
        version: ep.wire?.negotiatedVersion ?? 'unknown',
        cipherSuites: ep.wire?.negotiatedCipher
          ? [{ name: ep.wire.negotiatedCipher }]
          : undefined,
      },
    },
    properties: [
      { name: 'quantafeed:role', value: ep.role },
      { name: 'quantafeed:verdict', value: ep.verdict },
      ...(ep.wire?.negotiatedGroup
        ? [
            { name: 'quantafeed:tls:group', value: ep.wire.negotiatedGroup.name },
            { name: 'quantafeed:tls:groupHex', value: ep.wire.negotiatedGroup.hex },
          ]
        : []),
      ...(ep.cdnProvider ? [{ name: 'quantafeed:cdn', value: ep.cdnProvider }] : []),
    ],
  });

  if (ep.wire?.negotiatedGroup) {
    const g = ep.wire.negotiatedGroup;
    comps.push({
      type: 'cryptographic-asset',
      'bom-ref': `${baseRef}-kex`,
      name: g.name,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: g.pqc ? 'kem' : 'key-agree',
          parameterSetIdentifier: g.hex,
          nistQuantumSecurityLevel:
            g.category === 'cnsa2_pure' || g.category === 'cnsa2_hybrid'
              ? 5
              : g.pqc
                ? 3
                : 0,
        },
      },
    });
  }

  if (ep.cert?.leaf) {
    const leaf = ep.cert.leaf;
    comps.push({
      type: 'cryptographic-asset',
      'bom-ref': `${baseRef}-cert`,
      name: `X.509 Leaf (${ep.host})`,
      cryptoProperties: {
        assetType: 'certificate',
        certificateProperties: {
          subjectName: leaf.subject,
          issuerName: leaf.issuer,
          notValidBefore: leaf.validFrom,
          notValidAfter: leaf.validTo,
        },
      },
      properties: [
        { name: 'quantafeed:cert:keyAlgorithm', value: leaf.keyAlgorithm },
        { name: 'quantafeed:cert:keyBits', value: String(leaf.keyBits) },
        { name: 'quantafeed:cert:signatureAlgorithm', value: leaf.signatureAlgorithm },
        { name: 'quantafeed:verdict', value: leaf.verdict },
      ],
    });
  }

  return comps;
}

/**
 * Generates a valid CycloneDX 1.6 Cryptography Bill of Materials (CBOM)
 * 100% locally in the browser, including any merged Layer 2 findings.
 */
export function buildCycloneDxCbom(
  report: ExposureReport,
  localAudit?: LocalAndRepoAudit | null,
): CbomDocument {
  const components: CbomComponent[] = [];
  const allEndpoints = [report.apex, ...report.subdomains];
  allEndpoints.forEach((ep, i) => {
    components.push(...endpointToCbomComponents(ep, i));
  });

  report.saasVendors.forEach((vendor, i) => {
    components.push({
      type: 'service',
      'bom-ref': `saas-${vendor.id}-${i}`,
      name: `${vendor.name} (${vendor.operationalHost})`,
      description: `Detected via ${vendor.detectedVia.join(', ')}`,
      properties: [
        { name: 'quantafeed:category', value: vendor.category },
        { name: 'quantafeed:verdict', value: vendor.verdict },
        ...(vendor.tlsResult.wire?.negotiatedGroup
          ? [{ name: 'quantafeed:tls:group', value: vendor.tlsResult.wire.negotiatedGroup.name }]
          : []),
      ],
    });
  });

  report.emailDns.dkim.forEach((dk, i) => {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `dkim-${dk.selector}-${i}`,
      name: `DKIM ${dk.recordName}`,
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'public-key',
          state: 'active',
          size: dk.keyBits,
          format: 'DNS-TXT-SPKI',
        },
      },
      properties: [
        { name: 'quantafeed:keyType', value: dk.keyType },
        { name: 'quantafeed:verdict', value: dk.verdict },
      ],
    });
  });

  const mergedLocal = localAudit ?? report.localAudit;
  if (mergedLocal) {
    mergedLocal.sshKeys.forEach((k, i) => {
      components.push({
        type: 'cryptographic-asset',
        'bom-ref': `ssh-key-${i}`,
        name: `${k.file} (${k.keyType})`,
        cryptoProperties: {
          assetType: 'related-crypto-material',
          relatedCryptoMaterialProperties: {
            type: 'public-key',
            state: 'active',
            size: k.bits,
            format: 'OpenSSH',
          },
        },
        properties: [
          { name: 'quantafeed:source', value: k.source },
          { name: 'quantafeed:verdict', value: k.verdict },
        ],
      });
    });

    mergedLocal.codeFindings.forEach((cf, i) => {
      components.push({
        type: 'file',
        'bom-ref': `code-finding-${i}`,
        name: `${cf.file}:${cf.line}`,
        description: cf.message,
        properties: [
          { name: 'quantafeed:category', value: cf.category },
          { name: 'quantafeed:algorithm', value: cf.algorithm },
          { name: 'quantafeed:verdict', value: cf.verdict },
          { name: 'quantafeed:clock', value: cf.clock },
        ],
      });
    });
  }

  const serialUuid =
    typeof crypto !== 'undefined' && 'randomUUID' in crypto
      ? crypto.randomUUID()
      : `${Date.now().toString(16)}-4000-8000-000000000000`;

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'quantafeed',
            version: '0.1.0',
            description: 'Post-Quantum Cryptography & NSA PP-26-4956 Exposure Scanner',
          },
        ],
      },
      component: {
        type: 'organization',
        name: report.domain,
        'bom-ref': `org-${report.domain}`,
        description: report.cdnIllusion.headline,
      },
      properties: [
        { name: 'quantafeed:advisory', value: 'NSA PP-26-4956 (2026-12-02)' },
        { name: 'quantafeed:overallVerdict', value: report.overallVerdict },
        { name: 'quantafeed:edgeVerdict', value: report.cdnIllusion.edgeVerdict },
        { name: 'quantafeed:surfaceVerdict', value: report.cdnIllusion.surfaceVerdict },
      ],
    },
    components,
  };
}
