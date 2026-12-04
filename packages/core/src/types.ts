/**
 * @quantafeed/core — Frozen Shared Type Contract
 *
 * All Wave 2 workers (`core-probes`, `core-discovery`, `core-scanners`,
 * `cli-and-server`, `web-and-extension`) build directly against these types.
 * Zero Node.js built-in imports are permitted in this file so it remains
 * 100% browser- and edge-safe.
 */

// ---------------------------------------------------------------------------
// Core Classification & Grading Primitives
// ---------------------------------------------------------------------------

/**
 * Cryptographic readiness verdict aligned with NSA PP-26-4956 (Dec 2, 2026),
 * CNSA 2.0 / 1.0, and IETF RFC 10024 hybrid post-quantum TLS 1.3 key exchange.
 */
export type PqcVerdict =
  | 'CNSA_2_READY'
  | 'RFC_10024_HYBRID'
  | 'CNSA_1_INTERIM'
  | 'PP_26_4956_EXPOSED'
  | 'INCONCLUSIVE';

export type ExposureSeverity = 'critical' | 'high' | 'medium' | 'info' | 'pass';

/**
 * Urgency horizon for remediating a cryptographic finding:
 * - `immediate_ecc256`: 256-bit ECC / weak classical flagged by PP-26-4956
 * - `hndl_kex`: Harvest-Now-Decrypt-Later key exchange exposure
 * - `cnsa2_2027`: CNSA 2.0 January 2027 transition target
 * - `pki_staged`: Public WebPKI / CA ecosystem awaiting ML-DSA root adoption
 * - `none`: Already compliant / informational only
 */
export type ThreatClock =
  | 'immediate_ecc256'
  | 'hndl_kex'
  | 'cnsa2_2027'
  | 'pki_staged'
  | 'none';

export type NamedGroupCategory =
  | 'cnsa2_pure'
  | 'cnsa2_hybrid'
  | 'rfc10024_hybrid'
  | 'deprecated_draft'
  | 'cnsa1_interim'
  | 'ecc256_flagged'
  | 'weak_dh'
  | 'unknown';

export interface NamedGroupInfo {
  /** IANA TLS Supported Group numeric codepoint (e.g. 0x11ec = 4588). */
  id: number;
  /** Canonical lowercase 0x-prefixed hex codepoint (e.g. "0x11ec"). */
  hex: string;
  /** Standard IANA / RFC name (e.g. "X25519MLKEM768", "MLKEM1024", "secp384r1"). */
  name: string;
  category: NamedGroupCategory;
  /** True when the group incorporates a post-quantum KEM (hybrid or pure). */
  pqc: boolean;
}

export interface RemediationDiff {
  id: string;
  title: string;
  stack: string;
  severity: ExposureSeverity;
  verdict: PqcVerdict;
  clock: ThreatClock;
  summary: string;
  nsaClause: string;
  before?: string;
  after?: string;
  command?: string;
  docsUrl?: string;
}

// ---------------------------------------------------------------------------
// TLS 1.3 Wire Trace, X.509 Certificates & SSH Probes
// ---------------------------------------------------------------------------

export interface CertInfo {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  keyAlgorithm: string;
  keyBits: number;
  curve?: string;
  signatureAlgorithm: string;
  signatureOid?: string;
  spkiOid?: string;
  isSelfSigned?: boolean;
  verdict: PqcVerdict;
  note: string;
}

export interface CertChainInfo {
  leaf: CertInfo;
  chain: CertInfo[];
  valid: boolean;
  error?: string;
}

export interface TlsWireTrace {
  targetHost: string;
  resolvedIp: string;
  port: number;
  offeredGroups: string[];
  negotiatedVersion: string;
  negotiatedGroup?: NamedGroupInfo;
  negotiatedCipher?: string;
  supportedPqcGroups: NamedGroupInfo[];
  supportedClassicalGroups: NamedGroupInfo[];
  tls12Supported: boolean;
  tls12WeakCiphers?: string[];
  hrrTriggered: boolean;
  middleboxDropDetected: boolean;
  latencyMs: number;
  opensslReproCmd: string;
}

export type TlsEndpointRole = 'apex' | 'subdomain' | 'vendor' | 'mx';

export type TlsErrorCode =
  | 'timeout'
  | 'middlebox_drop'
  | 'dns_failed'
  | 'refused'
  | 'ssrf_blocked'
  | 'tls_error';

export interface TlsEndpointResult {
  host: string;
  port: number;
  role: TlsEndpointRole;
  verdict: PqcVerdict;
  severity: ExposureSeverity;
  cdnProvider?: string;
  wire?: TlsWireTrace;
  cert?: CertChainInfo;
  error?: string;
  errorCode?: TlsErrorCode;
  summary: string;
  remediations: RemediationDiff[];
}

export interface SshProbeResult {
  host: string;
  port: number;
  banner?: string;
  kexAlgorithms: string[];
  hostKeyAlgorithms: string[];
  preferredKex?: string;
  supportsMlkemKex: boolean;
  supportsSntrupKex: boolean;
  supportsMldsaHostKey: boolean;
  verdict: PqcVerdict;
  summary: string;
  error?: string;
  remediations: RemediationDiff[];
}

// ---------------------------------------------------------------------------
// Email Transport Security & DNSSEC Audit
// ---------------------------------------------------------------------------

export type Port25Status = 'open' | 'egress_blocked' | 'timeout' | 'skipped';

export interface DnssecAlgorithmInfo {
  id: number;
  name: string;
  keyTag?: number;
  flags?: number;
  verdict: PqcVerdict;
  note: string;
}

export interface DnssecInfo {
  enabled: boolean;
  authenticatedData: boolean;
  algorithms: DnssecAlgorithmInfo[];
  verdict: PqcVerdict;
  summary: string;
  error?: string;
}

export interface MtaStsInfo {
  hasRecord: boolean;
  record?: string;
  policyFetched: boolean;
  mode?: 'enforce' | 'testing' | 'none';
  maxAge?: number;
  mxPatterns?: string[];
  verdict: PqcVerdict;
  summary: string;
}

export interface DaneTlsaRecord {
  mxHost: string;
  usage: number;
  selector: number;
  matchingType: number;
  raw: string;
}

export interface DaneInfo {
  hasTlsa: boolean;
  records: DaneTlsaRecord[];
  verdict: PqcVerdict;
  summary: string;
}

export interface DkimRecordInfo {
  selector: string;
  recordName: string;
  keyType: string;
  keyBits?: number;
  rawKeyPrefix?: string;
  verdict: PqcVerdict;
  note: string;
}

export interface MxHostResult {
  exchange: string;
  priority: number;
  provider?: string;
  port25Status: Port25Status;
  starttlsSupported?: boolean;
  tlsResult?: TlsEndpointResult;
  verdict: PqcVerdict;
  summary: string;
}

export interface EmailDnsAudit {
  domain: string;
  dnssec: DnssecInfo;
  mtaSts: MtaStsInfo;
  dane: DaneInfo;
  spfRecord?: string;
  dmarcRecord?: string;
  dkim: DkimRecordInfo[];
  mxHosts: MxHostResult[];
  port25Status: Port25Status;
  verdict: PqcVerdict;
  summary: string;
  remediations: RemediationDiff[];
}

// ---------------------------------------------------------------------------
// Login Token Signing (OpenID Connect / OAuth JWKS)
// ---------------------------------------------------------------------------

/** What a published JWK is used for: signing login tokens, or encrypting to the server. */
export type JwkKeyUse = 'sig' | 'enc' | 'unknown';

/**
 * One public key from an identity provider's JWKS. Never carries key material:
 * only the algorithm, size and grading.
 */
export interface JwkKeyFinding {
  kid?: string;
  /** JWK `kty` as published (RSA, EC, OKP, AKP, oct, ...). */
  kty: string;
  /** JWK `alg` as published, when present (e.g. RS256, ES256, ML-DSA-65). */
  alg?: string;
  use: JwkKeyUse;
  /** Human-readable key description, e.g. "RSA-2048", "ECDSA P-256", "ML-DSA-65". */
  algorithm: string;
  keyBits?: number;
  curve?: string;
  verdict: PqcVerdict;
  severity: ExposureSeverity;
  note: string;
  /** True when the public JWKS leaks secret material (private RSA/EC params or a symmetric `k`). */
  leaksSecret?: boolean;
}

/** One OpenID Connect / OAuth 2.0 authorization server discovered for the domain. */
export interface IdentityProviderFinding {
  /** `issuer` from the discovery document. */
  issuer: string;
  /** The discovery document URL that answered. */
  configUrl: string;
  /** True when the issuer is hosted outside the scanned domain (e.g. a managed identity provider). */
  thirdParty: boolean;
  jwksUri?: string;
  /** `id_token_signing_alg_values_supported` (OIDC) or token signing algs advertised. */
  signingAlgs: string[];
  keys: JwkKeyFinding[];
  verdict: PqcVerdict;
  summary: string;
  error?: string;
}

/** Audit of how a domain's login tokens (JWTs) are signed. */
export interface IdentityTokenAudit {
  domain: string;
  /** Discovery URLs tried. */
  urlsChecked: string[];
  providers: IdentityProviderFinding[];
  verdict: PqcVerdict;
  summary: string;
  remediations: RemediationDiff[];
}

// ---------------------------------------------------------------------------
// SaaS Stack Discovery & CDN Illusion Analytics
// ---------------------------------------------------------------------------

export interface SaasVendorFinding {
  id: string;
  name: string;
  category: string;
  detectedVia: string[];
  operationalHost: string;
  tlsResult: TlsEndpointResult;
  verdict: PqcVerdict;
  vendorInquiryDraft: string;
}

export interface CdnIllusionSummary {
  hasIllusion: boolean;
  cdnDetected?: string;
  edgeVerdict: PqcVerdict;
  edgeLabel: string;
  surfaceVerdict: PqcVerdict;
  surfaceLabel: string;
  totalEndpoints: number;
  pqcEndpoints: number;
  exposedEndpoints: number;
  totalVendors: number;
  pqcVendors: number;
  exposedVendors: number;
  headline: string;
}

// ---------------------------------------------------------------------------
// Local Machine, SSH Key, Repo & Paste Scanners
// ---------------------------------------------------------------------------

export interface LocalToolFinding {
  tool: string;
  installed: boolean;
  version?: string;
  tlsBackend?: string;
  minPqcVersion: string;
  verdict: PqcVerdict;
  note: string;
  upgradeCommand?: string;
}

export type SshKeySource =
  | 'local_pub'
  | 'local_config'
  | 'private_unread'
  | 'github_keys'
  | 'paste';

export interface SshKeyFinding {
  file: string;
  source: SshKeySource;
  keyType: string;
  bits?: number;
  comment?: string;
  fingerprint?: string;
  verdict: PqcVerdict;
  note: string;
  remediation?: RemediationDiff;
}

export type CodeFindingCategory =
  | 'nginx'
  | 'caddy'
  | 'haproxy'
  | 'envoy'
  | 'terraform'
  | 'kubernetes'
  | 'jwt'
  | 'wireguard'
  | 'tls_lib'
  | 'pairing_crypto'
  | 'pem_key'
  | 'docker'
  | 'ssh_config';

export interface CodeFinding {
  id: string;
  file: string;
  line: number;
  category: CodeFindingCategory;
  algorithm: string;
  snippet: string;
  verdict: PqcVerdict;
  severity: ExposureSeverity;
  clock: ThreatClock;
  message: string;
  remediation: RemediationDiff;
}

export interface LocalAndRepoAudit {
  scannedAt: string;
  targetLabel: string;
  source: 'cli_local' | 'github_repo' | 'uploaded_json';
  privacyGuarantee: string;
  tools: LocalToolFinding[];
  sshKeys: SshKeyFinding[];
  codeFindings: CodeFinding[];
  filesScanned: number;
  verdict: PqcVerdict;
  /** True when the repository scan hit a file-count cap before walking every file. */
  partial?: boolean;
  /** Human-readable explanation when `partial` is true. */
  truncatedReason?: string;
}

export type PasteDetectedType =
  | 'ssh_public_key'
  | 'jwt'
  | 'x509_cert'
  | 'public_key_pem'
  | 'wireguard_conf'
  | 'private_key_blocked'
  | 'unknown';

export interface PasteInspectionResult {
  detectedType: PasteDetectedType;
  blockedSensitive: boolean;
  verdict: PqcVerdict;
  severity: ExposureSeverity;
  clock: ThreatClock;
  title: string;
  summary: string;
  details: Record<string, string>;
  remediations: RemediationDiff[];
}

export interface GithubUserKeysResult {
  username: string;
  profileUrl: string;
  keysUrl: string;
  fetchedAt: string;
  keys: SshKeyFinding[];
  verdict: PqcVerdict;
  summary: string;
}

// ---------------------------------------------------------------------------
// Full Exposure Report, Streaming SSE Events & Comparative Views
// ---------------------------------------------------------------------------

export interface ExposureReportStats {
  totalChecked: number;
  cnsa2Ready: number;
  hybridReady: number;
  interim: number;
  exposed: number;
  inconclusive: number;
}

export interface ExposureReport {
  id: string;
  domain: string;
  scannedAt: string;
  mode: 'live' | 'demo';
  durationMs: number;
  overallVerdict: PqcVerdict;
  cnsa2DaysRemaining: number;
  cdnIllusion: CdnIllusionSummary;
  apex: TlsEndpointResult;
  subdomains: TlsEndpointResult[];
  emailDns: EmailDnsAudit;
  saasVendors: SaasVendorFinding[];
  /**
   * How login tokens are signed (OIDC / OAuth JWKS). Optional: absent on reports
   * produced before this check existed, or when the scan ended before it finished.
   */
  identity?: IdentityTokenAudit;
  localAudit?: LocalAndRepoAudit;
  priorityRemediations: RemediationDiff[];
  stats: ExposureReportStats;
  /**
   * True when the scan hit its global time budget before every probe finished.
   * Partial reports are never cached and should not be treated as a clean bill.
   */
  partial?: boolean;
}

export interface QuickHostResult {
  host: string;
  verdict: PqcVerdict;
  negotiatedGroup?: string;
  negotiatedVersion?: string;
  cdnProvider?: string;
  isHybridPqc: boolean;
  isCnsa2: boolean;
  latencyMs: number;
  cached: boolean;
  checkedAt: string;
  summary: string;
  error?: string;
}

export type ScanEvent =
  | { type: 'started'; domain: string; startedAt: string }
  | { type: 'telemetry'; message: string; ts: string }
  | { type: 'apex'; data: TlsEndpointResult }
  | { type: 'email_dns'; data: EmailDnsAudit }
  | { type: 'subdomain'; data: TlsEndpointResult }
  | { type: 'saas_vendor'; data: SaasVendorFinding }
  | { type: 'identity'; data: IdentityTokenAudit }
  | { type: 'complete'; report: ExposureReport }
  | { type: 'error'; message: string };

export interface CompareReport {
  left: ExposureReport;
  right: ExposureReport;
  comparedAt: string;
}

export interface LeaderboardEntry {
  domain: string;
  name: string;
  category: string;
  cdnProvider?: string;
  edgeVerdict: PqcVerdict;
  edgeGroup: string;
  surfaceVerdict: PqcVerdict;
  exposedSubdomains: number;
  totalSubdomains: number;
  exposedVendors: number;
  totalVendors: number;
  illusionGap: string;
}

// ---------------------------------------------------------------------------
// CycloneDX 1.6 Cryptography Bill of Materials (CBOM)
// ---------------------------------------------------------------------------

export interface CbomProperty {
  name: string;
  value: string;
}

export interface CbomAlgorithmProperties {
  primitive:
    | 'kem'
    | 'key-agree'
    | 'signature'
    | 'ae'
    | 'block-cipher'
    | 'hash'
    | 'pke'
    | 'mac'
    | 'other';
  parameterSetIdentifier?: string;
  curve?: string;
  executionEnvironment?: string;
  implementationPlatform?: string;
  certificationLevel?: string[];
  mode?: string;
  classicalSecurityLevel?: number;
  nistQuantumSecurityLevel?: number;
}

export interface CbomCertificateProperties {
  subjectName?: string;
  issuerName?: string;
  notValidBefore?: string;
  notValidAfter?: string;
  signatureAlgorithmRef?: string;
  subjectPublicKeyRef?: string;
}

export interface CbomProtocolProperties {
  type: 'tls' | 'ssh' | 'dnssec' | 'smtp' | 'ike' | 'other';
  version?: string;
  cipherSuites?: {
    name: string;
    algorithms?: string[];
    identifiers?: string[];
  }[];
  cryptoRefArray?: string[];
}

export interface CbomRelatedCryptoMaterialProperties {
  type: 'public-key' | 'private-key' | 'secret-key' | 'key' | 'other';
  id?: string;
  state?:
    | 'active'
    | 'compromised'
    | 'deactivated'
    | 'pre-activation'
    | 'suspended'
    | 'destroyed';
  algorithmRef?: string;
  size?: number;
  format?: string;
}

export interface CbomCryptoProperties {
  assetType: 'algorithm' | 'certificate' | 'protocol' | 'related-crypto-material';
  algorithmProperties?: CbomAlgorithmProperties;
  certificateProperties?: CbomCertificateProperties;
  protocolProperties?: CbomProtocolProperties;
  relatedCryptoMaterialProperties?: CbomRelatedCryptoMaterialProperties;
  oid?: string;
}

export interface CbomComponent {
  type: 'cryptographic-asset' | 'service' | 'application' | 'library' | 'file';
  'bom-ref': string;
  name: string;
  version?: string;
  description?: string;
  cryptoProperties?: CbomCryptoProperties;
  properties?: CbomProperty[];
}

export interface CbomMetadata {
  timestamp: string;
  tools?: {
    components: {
      type: 'application';
      name: string;
      version: string;
      description?: string;
    }[];
  };
  component?: {
    type: 'application' | 'service' | 'organization';
    name: string;
    'bom-ref'?: string;
    description?: string;
  };
  properties?: CbomProperty[];
}

export interface CbomDocument {
  $schema?: string;
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  serialNumber: string;
  version: number;
  metadata: CbomMetadata;
  components: CbomComponent[];
}
