/**
 * CycloneDX v1.6 Cryptography Bill of Materials (CBOM) exporter.
 *
 * Transforms an ExposureReport (edge TLS, subdomains, X.509 certificates,
 * DNSSEC, DKIM, MX STARTTLS, SaaS operational endpoints, and optional local/repo
 * audit findings) into a valid CycloneDX 1.6 CBOM JSON document.
 */

import * as crypto from 'node:crypto';
import type {
  CbomAlgorithmProperties,
  CbomComponent,
  CbomDocument,
  CertInfo,
  ExposureReport,
  NamedGroupInfo,
  TlsEndpointResult,
} from '../types.js';

function slug(input: string): string {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

function getGroupAlgorithmProfile(group: NamedGroupInfo): {
  primitive: CbomAlgorithmProperties['primitive'];
  parameterSetIdentifier: string;
  curve?: string;
  classicalSecurityLevel: number;
  nistQuantumSecurityLevel: number;
  oid?: string;
} {
  switch (group.name) {
    case 'MLKEM1024':
      return {
        primitive: 'kem',
        parameterSetIdentifier: 'ML-KEM-1024',
        classicalSecurityLevel: 256,
        nistQuantumSecurityLevel: 5,
        oid: '2.16.840.1.101.3.4.4.3',
      };
    case 'SecP384r1MLKEM1024':
      return {
        primitive: 'kem',
        parameterSetIdentifier: 'SecP384r1MLKEM1024',
        curve: 'secp384r1',
        classicalSecurityLevel: 256,
        nistQuantumSecurityLevel: 5,
      };
    case 'X25519MLKEM768':
      return {
        primitive: 'kem',
        parameterSetIdentifier: 'X25519MLKEM768',
        curve: 'curve25519',
        classicalSecurityLevel: 192,
        nistQuantumSecurityLevel: 3,
      };
    case 'SecP256r1MLKEM768':
      return {
        primitive: 'kem',
        parameterSetIdentifier: 'SecP256r1MLKEM768',
        curve: 'secp256r1',
        classicalSecurityLevel: 192,
        nistQuantumSecurityLevel: 3,
      };
    case 'MLKEM768':
      return {
        primitive: 'kem',
        parameterSetIdentifier: 'ML-KEM-768',
        classicalSecurityLevel: 192,
        nistQuantumSecurityLevel: 3,
        oid: '2.16.840.1.101.3.4.4.2',
      };
    case 'X25519Kyber768Draft00':
      return {
        primitive: 'kem',
        parameterSetIdentifier: 'X25519Kyber768Draft00',
        curve: 'curve25519',
        classicalSecurityLevel: 192,
        nistQuantumSecurityLevel: 3,
      };
    case 'secp384r1':
      return {
        primitive: 'key-agree',
        parameterSetIdentifier: 'secp384r1',
        curve: 'secp384r1',
        classicalSecurityLevel: 192,
        nistQuantumSecurityLevel: 0,
        oid: '1.3.132.0.34',
      };
    case 'secp521r1':
      return {
        primitive: 'key-agree',
        parameterSetIdentifier: 'secp521r1',
        curve: 'secp521r1',
        classicalSecurityLevel: 256,
        nistQuantumSecurityLevel: 0,
        oid: '1.3.132.0.35',
      };
    case 'X25519':
      return {
        primitive: 'key-agree',
        parameterSetIdentifier: 'X25519',
        curve: 'curve25519',
        classicalSecurityLevel: 128,
        nistQuantumSecurityLevel: 0,
        oid: '1.3.101.110',
      };
    case 'secp256r1':
      return {
        primitive: 'key-agree',
        parameterSetIdentifier: 'secp256r1',
        curve: 'secp256r1',
        classicalSecurityLevel: 128,
        nistQuantumSecurityLevel: 0,
        oid: '1.2.840.10045.3.1.7',
      };
    default:
      return {
        primitive: group.pqc ? 'kem' : 'key-agree',
        parameterSetIdentifier: group.name,
        classicalSecurityLevel: group.pqc ? 192 : 128,
        nistQuantumSecurityLevel: group.pqc ? 3 : 0,
      };
  }
}

function certQuantumSecurityLevel(cert: CertInfo): number {
  const alg = cert.keyAlgorithm.toUpperCase();
  if (alg.includes('ML-DSA-87')) return 5;
  if (alg.includes('ML-DSA-65')) return 3;
  if (alg.includes('ML-DSA-44') || alg.includes('ML-DSA') || alg.includes('SLH-DSA')) return 2;
  return 0;
}

function addComponentUnique(
  components: CbomComponent[],
  seenRefs: Set<string>,
  component: CbomComponent,
): string {
  let ref = component['bom-ref'];
  if (seenRefs.has(ref)) {
    let i = 2;
    while (seenRefs.has(`${ref}-${i}`)) i++;
    ref = `${ref}-${i}`;
    component = { ...component, 'bom-ref': ref };
  }
  seenRefs.add(ref);
  components.push(component);
  return ref;
}

function appendTlsEndpointComponents(
  components: CbomComponent[],
  seenRefs: Set<string>,
  endpoint: TlsEndpointResult,
  prefix: string,
): string {
  const hostSlug = slug(`${prefix}-${endpoint.host}-${endpoint.port}`);
  const cryptoRefs: string[] = [];

  // 1. Negotiated KEM / Key Agreement algorithm
  const negotiatedGroup = endpoint.wire?.negotiatedGroup;
  if (negotiatedGroup) {
    const profile = getGroupAlgorithmProfile(negotiatedGroup);
    const algRef = addComponentUnique(components, seenRefs, {
      type: 'cryptographic-asset',
      'bom-ref': `alg:kex:${hostSlug}:${slug(negotiatedGroup.name)}`,
      name: negotiatedGroup.name,
      description: `TLS key exchange group negotiated by ${endpoint.host}:${endpoint.port} (${negotiatedGroup.hex})`,
      cryptoProperties: {
        assetType: 'algorithm',
        oid: profile.oid,
        algorithmProperties: {
          primitive: profile.primitive,
          parameterSetIdentifier: profile.parameterSetIdentifier,
          curve: profile.curve,
          classicalSecurityLevel: profile.classicalSecurityLevel,
          nistQuantumSecurityLevel: profile.nistQuantumSecurityLevel,
        },
      },
      properties: [
        { name: 'quantafeed:iana-codepoint', value: negotiatedGroup.hex },
        { name: 'quantafeed:group-category', value: negotiatedGroup.category },
        { name: 'quantafeed:pqc', value: String(negotiatedGroup.pqc) },
        { name: 'quantafeed:verdict', value: endpoint.verdict },
      ],
    });
    cryptoRefs.push(algRef);
  }

  // 2. X.509 Leaf Certificate & Subject Public Key
  const leaf = endpoint.cert?.leaf;
  if (leaf) {
    const pubKeyRef = addComponentUnique(components, seenRefs, {
      type: 'cryptographic-asset',
      'bom-ref': `key:spki:${hostSlug}`,
      name: `${leaf.keyAlgorithm}${leaf.keyBits ? `-${leaf.keyBits}` : ''} (${endpoint.host})`,
      description: `X.509 leaf SubjectPublicKeyInfo for ${endpoint.host}`,
      cryptoProperties: {
        assetType: 'related-crypto-material',
        oid: leaf.spkiOid,
        relatedCryptoMaterialProperties: {
          type: 'public-key',
          state: 'active',
          size: leaf.keyBits || undefined,
          format: 'X.509-SPKI',
        },
      },
      properties: [
        { name: 'quantafeed:key-algorithm', value: leaf.keyAlgorithm },
        ...(leaf.curve ? [{ name: 'quantafeed:curve', value: leaf.curve }] : []),
        { name: 'quantafeed:nist-quantum-level', value: String(certQuantumSecurityLevel(leaf)) },
        { name: 'quantafeed:verdict', value: leaf.verdict },
      ],
    });

    const certRef = addComponentUnique(components, seenRefs, {
      type: 'cryptographic-asset',
      'bom-ref': `cert:x509:${hostSlug}`,
      name: `X.509 Certificate (${leaf.subject || endpoint.host})`,
      description: `TLS leaf certificate issued by ${leaf.issuer}`,
      cryptoProperties: {
        assetType: 'certificate',
        oid: leaf.signatureOid,
        certificateProperties: {
          subjectName: leaf.subject,
          issuerName: leaf.issuer,
          notValidBefore: leaf.validFrom,
          notValidAfter: leaf.validTo,
          subjectPublicKeyRef: pubKeyRef,
        },
      },
      properties: [
        { name: 'quantafeed:signature-algorithm', value: leaf.signatureAlgorithm },
        { name: 'quantafeed:chain-valid', value: String(endpoint.cert?.valid ?? false) },
        ...(endpoint.cert?.sizeBudget
          ? [
              {
                name: 'quantafeed:cert-chain-wire-bytes',
                value: String(endpoint.cert.sizeBudget.chainWireBytes),
              },
              {
                name: 'quantafeed:tls-first-flight-mlkem-bytes',
                value: String(endpoint.cert.sizeBudget.withMlkemFirstFlightBytes),
              },
              {
                name: 'quantafeed:tls-fits-iw10-mlkem',
                value: String(endpoint.cert.sizeBudget.fitsIw10WithMlkem),
              },
            ]
          : []),
        { name: 'quantafeed:verdict', value: leaf.verdict },
      ],
    });
    cryptoRefs.push(certRef);
  }

  // 3. TLS Protocol asset
  const protocolRef = addComponentUnique(components, seenRefs, {
    type: 'cryptographic-asset',
    'bom-ref': `proto:tls:${hostSlug}`,
    name: `TLS Endpoint ${endpoint.host}:${endpoint.port}`,
    version: endpoint.wire?.negotiatedVersion,
    description: endpoint.summary,
    cryptoProperties: {
      assetType: 'protocol',
      protocolProperties: {
        type: 'tls',
        version: endpoint.wire?.negotiatedVersion,
        cipherSuites: endpoint.wire?.negotiatedCipher
          ? [
              {
                name: endpoint.wire.negotiatedCipher,
                algorithms: negotiatedGroup ? [negotiatedGroup.name] : undefined,
              },
            ]
          : undefined,
        cryptoRefArray: cryptoRefs.length > 0 ? cryptoRefs : undefined,
      },
    },
    properties: [
      { name: 'quantafeed:role', value: endpoint.role },
      { name: 'quantafeed:verdict', value: endpoint.verdict },
      { name: 'quantafeed:severity', value: endpoint.severity },
      ...(endpoint.cdnProvider ? [{ name: 'quantafeed:cdn-provider', value: endpoint.cdnProvider }] : []),
      ...(endpoint.wire
        ? [
            { name: 'quantafeed:tls12-supported', value: String(endpoint.wire.tls12Supported) },
            { name: 'quantafeed:hrr-triggered', value: String(endpoint.wire.hrrTriggered) },
            {
              name: 'quantafeed:middlebox-drop-detected',
              value: String(endpoint.wire.middleboxDropDetected),
            },
            ...(endpoint.wire.clientHelloBytes !== undefined
              ? [
                  {
                    name: 'quantafeed:clienthello-bytes',
                    value: String(endpoint.wire.clientHelloBytes),
                  },
                ]
              : []),
          ]
        : []),
    ],
  });

  return protocolRef;
}

/**
 * Generates a CycloneDX v1.6 Cryptography Bill of Materials (CBOM) JSON document
 * from a complete quantafeed ExposureReport.
 */
export function generateCbom(report: ExposureReport): CbomDocument {
  const components: CbomComponent[] = [];
  const seenRefs = new Set<string>();

  // 1. Apex + Subdomain TLS endpoints
  appendTlsEndpointComponents(components, seenRefs, report.apex, 'apex');
  for (const sub of report.subdomains) {
    appendTlsEndpointComponents(components, seenRefs, sub, 'sub');
  }

  // 2. DNSSEC algorithms & protocol
  const dnssecRefs: string[] = [];
  for (const alg of report.emailDns.dnssec.algorithms) {
    const isEcc = alg.name.includes('ECDSA') || alg.name.includes('ED');
    const curve =
      alg.id === 13
        ? 'secp256r1'
        : alg.id === 14
          ? 'secp384r1'
          : alg.id === 15
            ? 'ed25519'
            : alg.id === 16
              ? 'ed448'
              : undefined;
    const algRef = addComponentUnique(components, seenRefs, {
      type: 'cryptographic-asset',
      'bom-ref': `alg:dnssec:${slug(report.domain)}:${alg.id}:${alg.keyTag ?? 'key'}`,
      name: `DNSSEC ${alg.name}`,
      description: alg.note,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: alg.name,
          curve: isEcc ? curve : undefined,
          classicalSecurityLevel: alg.id === 14 || alg.id === 16 ? 192 : 128,
          nistQuantumSecurityLevel: 0,
        },
      },
      properties: [
        { name: 'quantafeed:dnssec-algorithm-id', value: String(alg.id) },
        ...(alg.keyTag !== undefined ? [{ name: 'quantafeed:dnssec-key-tag', value: String(alg.keyTag) }] : []),
        { name: 'quantafeed:verdict', value: alg.verdict },
      ],
    });
    dnssecRefs.push(algRef);
  }

  addComponentUnique(components, seenRefs, {
    type: 'cryptographic-asset',
    'bom-ref': `proto:dnssec:${slug(report.domain)}`,
    name: `DNSSEC (${report.domain})`,
    description: report.emailDns.dnssec.summary,
    cryptoProperties: {
      assetType: 'protocol',
      protocolProperties: {
        type: 'dnssec',
        cryptoRefArray: dnssecRefs.length > 0 ? dnssecRefs : undefined,
      },
    },
    properties: [
      { name: 'quantafeed:enabled', value: String(report.emailDns.dnssec.enabled) },
      { name: 'quantafeed:authenticated-data', value: String(report.emailDns.dnssec.authenticatedData) },
      ...(report.emailDns.dnssec.sizeCheck
        ? [
            ...(report.emailDns.dnssec.sizeCheck.dnskeyResponseBytes !== undefined
              ? [
                  {
                    name: 'quantafeed:dnskey-wire-bytes',
                    value: String(report.emailDns.dnssec.sizeCheck.dnskeyResponseBytes),
                  },
                ]
              : []),
            {
              name: 'quantafeed:dns-udp-limit-bytes',
              value: String(report.emailDns.dnssec.sizeCheck.udpLimitBytes),
            },
            {
              name: 'quantafeed:dns-tcp-status',
              value: report.emailDns.dnssec.sizeCheck.tcpFallbackStatus,
            },
          ]
        : []),
      { name: 'quantafeed:verdict', value: report.emailDns.dnssec.verdict },
    ],
  });

  // 3. DKIM public keys
  for (const dkim of report.emailDns.dkim) {
    addComponentUnique(components, seenRefs, {
      type: 'cryptographic-asset',
      'bom-ref': `key:dkim:${slug(report.domain)}:${slug(dkim.selector)}`,
      name: `DKIM ${dkim.selector} (${dkim.keyType}${dkim.keyBits ? `-${dkim.keyBits}` : ''})`,
      description: dkim.note,
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'public-key',
          id: dkim.recordName,
          state: 'active',
          size: dkim.keyBits,
          format: 'DNS-TXT-SPKI',
        },
      },
      properties: [
        { name: 'quantafeed:dkim-selector', value: dkim.selector },
        { name: 'quantafeed:dkim-record', value: dkim.recordName },
        { name: 'quantafeed:key-type', value: dkim.keyType },
        ...(dkim.chunkCount !== undefined
          ? [{ name: 'quantafeed:dkim-chunk-count', value: String(dkim.chunkCount) }]
          : []),
        ...(dkim.reassemblyValid !== undefined
          ? [{ name: 'quantafeed:dkim-reassembly-valid', value: String(dkim.reassemblyValid) }]
          : []),
        { name: 'quantafeed:nist-quantum-level', value: '0' },
        { name: 'quantafeed:verdict', value: dkim.verdict },
      ],
    });
  }

  // 4. MX STARTTLS endpoints (when probed successfully)
  for (const mx of report.emailDns.mxHosts) {
    if (mx.tlsResult) {
      appendTlsEndpointComponents(components, seenRefs, mx.tlsResult, 'mx');
    } else {
      addComponentUnique(components, seenRefs, {
        type: 'cryptographic-asset',
        'bom-ref': `proto:smtp:${slug(mx.exchange)}`,
        name: `SMTP MX ${mx.exchange}`,
        description: mx.summary,
        cryptoProperties: {
          assetType: 'protocol',
          protocolProperties: {
            type: 'smtp',
          },
        },
        properties: [
          { name: 'quantafeed:mx-priority', value: String(mx.priority) },
          { name: 'quantafeed:port25-status', value: mx.port25Status },
          { name: 'quantafeed:verdict', value: mx.verdict },
        ],
      });
    }
  }

  // 5. SaaS vendor operational endpoints
  for (const vendor of report.saasVendors) {
    const tlsRef = appendTlsEndpointComponents(
      components,
      seenRefs,
      vendor.tlsResult,
      `saas-${vendor.id}`,
    );
    addComponentUnique(components, seenRefs, {
      type: 'service',
      'bom-ref': `service:saas:${slug(vendor.id)}`,
      name: vendor.name,
      description: `${vendor.category} SaaS vendor operational endpoint (${vendor.operationalHost})`,
      properties: [
        { name: 'quantafeed:operational-host', value: vendor.operationalHost },
        { name: 'quantafeed:category', value: vendor.category },
        { name: 'quantafeed:detected-via', value: vendor.detectedVia.join(', ') },
        { name: 'quantafeed:tls-ref', value: tlsRef },
        { name: 'quantafeed:verdict', value: vendor.verdict },
      ],
    });
  }

  // 6. Login-token signing keys published in OIDC / OAuth JWKS
  for (const provider of report.identity?.providers ?? []) {
    provider.keys.forEach((key, i) => {
      addComponentUnique(components, seenRefs, {
        type: 'cryptographic-asset',
        'bom-ref': `key:jwks:${slug(provider.jwksUri ?? provider.issuer)}:${slug(key.kid ?? String(i))}`,
        name: `JWKS ${key.kid ?? `key-${i + 1}`} (${key.algorithm})`,
        description: key.note,
        cryptoProperties: {
          assetType: 'related-crypto-material',
          relatedCryptoMaterialProperties: {
            type: key.leaksSecret ? 'private-key' : 'public-key',
            ...(key.kid ? { id: key.kid } : {}),
            state: key.leaksSecret ? 'compromised' : 'active',
            ...(key.keyBits ? { size: key.keyBits } : {}),
            format: 'JWK',
          },
        },
        properties: [
          { name: 'quantafeed:issuer', value: provider.issuer },
          ...(provider.jwksUri ? [{ name: 'quantafeed:jwks-uri', value: provider.jwksUri }] : []),
          { name: 'quantafeed:kty', value: key.kty },
          ...(key.alg ? [{ name: 'quantafeed:alg', value: key.alg }] : []),
          { name: 'quantafeed:use', value: key.use },
          { name: 'quantafeed:verdict', value: key.verdict },
        ],
      });
    });
  }

  // 7. Attached Local Machine & Repo Audit (SSH keys, hardware capabilities & code findings)
  if (report.localAudit) {
    for (const hw of report.localAudit.hardware ?? []) {
      if (!hw.detected) continue;
      addComponentUnique(components, seenRefs, {
        type: 'device',
        'bom-ref': `hw:${slug(hw.component)}:${slug(hw.label)}`,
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
    }

    for (const sshKey of report.localAudit.sshKeys) {
      if (sshKey.source === 'private_unread') continue;
      const isPqc = sshKey.verdict === 'CNSA_2_READY' || sshKey.verdict === 'RFC_10024_HYBRID';
      addComponentUnique(components, seenRefs, {
        type: 'cryptographic-asset',
        'bom-ref': `key:ssh:${slug(sshKey.file)}:${slug(sshKey.fingerprint ?? sshKey.keyType)}`,
        name: `SSH Key ${sshKey.keyType}${sshKey.bits ? `-${sshKey.bits}` : ''}`,
        description: sshKey.note,
        cryptoProperties: {
          assetType: 'related-crypto-material',
          relatedCryptoMaterialProperties: {
            type: 'public-key',
            id: sshKey.fingerprint,
            state: 'active',
            size: sshKey.bits,
            format: 'OpenSSH',
          },
        },
        properties: [
          { name: 'quantafeed:file', value: sshKey.file },
          { name: 'quantafeed:source', value: sshKey.source },
          { name: 'quantafeed:nist-quantum-level', value: isPqc ? '2' : '0' },
          { name: 'quantafeed:verdict', value: sshKey.verdict },
        ],
      });
    }

    for (const finding of report.localAudit.codeFindings) {
      const isPqc = finding.verdict === 'CNSA_2_READY' || finding.verdict === 'RFC_10024_HYBRID';
      addComponentUnique(components, seenRefs, {
        type: 'cryptographic-asset',
        'bom-ref': `code:${slug(finding.id)}:${slug(finding.file)}:${finding.line}`,
        name: `${finding.algorithm} (${finding.file}:${finding.line})`,
        description: finding.message,
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive:
              finding.category === 'jwt'
                ? 'signature'
                : finding.category === 'wireguard'
                  ? 'key-agree'
                  : 'other',
            parameterSetIdentifier: finding.algorithm,
            nistQuantumSecurityLevel: isPqc ? 3 : 0,
          },
        },
        properties: [
          { name: 'quantafeed:file', value: finding.file },
          { name: 'quantafeed:line', value: String(finding.line) },
          { name: 'quantafeed:category', value: finding.category },
          { name: 'quantafeed:threat-clock', value: finding.clock },
          { name: 'quantafeed:verdict', value: finding.verdict },
        ],
      });
    }
  }

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: report.scannedAt,
      tools: {
        components: [
          {
            type: 'application',
            name: 'quantafeed',
            version: '0.1.0',
            description:
              'NSA PP-26-4956 & IETF RFC 10024 Post-Quantum Cryptography Exposure Auditor',
          },
        ],
      },
      component: {
        type: 'application',
        name: report.domain,
        'bom-ref': `target:${slug(report.domain)}`,
        description: `Cryptographic attack surface inventory for ${report.domain}`,
      },
      properties: [
        { name: 'quantafeed:report-id', value: report.id },
        { name: 'quantafeed:overall-verdict', value: report.overallVerdict },
        { name: 'quantafeed:mode', value: report.mode },
        { name: 'quantafeed:cnsa2-days-remaining', value: String(report.cnsa2DaysRemaining) },
        { name: 'quantafeed:cdn-illusion', value: String(report.cdnIllusion.hasIllusion) },
        ...(report.cdnIllusion.cdnDetected
          ? [{ name: 'quantafeed:cdn-provider', value: report.cdnIllusion.cdnDetected }]
          : []),
        { name: 'quantafeed:headline', value: report.cdnIllusion.headline },
      ],
    },
    components,
  };
}
