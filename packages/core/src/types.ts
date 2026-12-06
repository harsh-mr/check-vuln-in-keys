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
  /** Operational or protocol compatibility caveat explaining what the upgrade could break. */
  watchOutFor?: string;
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
  /** Raw DER-encoded certificate size in bytes. */
  derBytes?: number;
  /** True when validTo extends past Jan 19, 2038 (32-bit time_t overflow risk on legacy embedded clients). */
  expiresAfterY2038?: boolean;
  verdict: PqcVerdict;
  note: string;
}

export interface TlsSizeBudget {
  /** Number of certificates transmitted on the wire (excluding local trust-store self-signed root). */
  wireCertCount: number;
  /** Wire-transmitted DER certificate chain bytes (leaf + intermediates). */
  chainWireBytes: number;
  /** Total DER bytes across all parsed certificates in the chain (including root if present). */
  chainTotalBytes: number;
  /** Standard TCP IW10 first-burst window on 1,500 B Ethernet MTU (~14,600 B). */
  iw10BudgetBytes: number;
  /** Estimated TLS 1.3 server first flight today (classical KEX + current cert chain). */
  currentFirstFlightBytes: number;
  /** Estimated TLS 1.3 server first flight with X25519MLKEM768 + current cert chain. */
  withMlkemFirstFlightBytes: number;
  /** Estimated TLS 1.3 server first flight if leaf + intermediate switch to ML-DSA-65. */
  projectedMldsa65FirstFlightBytes: number;
  fitsIw10Now: boolean;
  fitsIw10WithMlkem: boolean;
  /** HTTP/3 (QUIC RFC 9000 §8.1) 3× anti-amplification budget for a 1,200 B Initial (~3,600 B). */
  quicAntiAmpBudgetBytes?: number;
  /** Whether current classical first flight fits within the ~3,600 B QUIC anti-amplification cap. */
  fitsQuicAntiAmpNow?: boolean;
  /** Whether first flight with X25519MLKEM768 fits within the ~3,600 B QUIC anti-amplification cap. */
  fitsQuicAntiAmpWithMlkem?: boolean;
  /** True when the ML-KEM first flight exceeds the 3,600 B QUIC cap, forcing an extra round trip on HTTP/3. */
  quicExtraRoundTrip?: boolean;
  /** Number of certificates in chain whose validTo exceeds Jan 19, 2038 (Y2038). */
  y2038CertCount?: number;
  summary: string;
}

export interface CertChainInfo {
  leaf: CertInfo;
  chain: CertInfo[];
  valid: boolean;
  error?: string;
  sizeBudget?: TlsSizeBudget;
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
  /** Exact byte length of the hybrid ML-KEM TLS 1.3 ClientHello sent during probing. */
  clientHelloBytes?: number;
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

export type DnsTcpStatus = 'open' | 'blocked_or_timeout' | 'refused' | 'skipped';

export interface DnssecSizeProjection {
  algorithm: string;
  estimatedBytes: number;
  exceedsUdpLimit: boolean;
  note: string;
}

export interface DnssecSizeCheck {
  /** Standard DNS Flag Day 2020 EDNS0 UDP buffer limit (1,232 bytes). */
  udpLimitBytes: number;
  /** Exact DNS wire-format response size for DNSKEY (+ RRSIG) with DO=1. */
  dnskeyResponseBytes?: number;
  /** Exact DNS wire-format response size for signed apex SOA (+ RRSIG) with DO=1. */
  signedAnswerBytes?: number;
  /** Remaining bytes below 1,232 B for the DNSKEY answer (negative when already over UDP MTU). */
  headroomBytes?: number;
  exceedsUdpLimit?: boolean;
  source: 'authoritative_tcp' | 'doh_wire' | 'estimated';
  tcpFallbackStatus: DnsTcpStatus;
  tcpTestedServer?: string;
  projections: DnssecSizeProjection[];
  summary: string;
}

export interface DnssecAlgorithmInfo {
  id: number;
  name: string;
  keyTag?: number;
  flags?: number;
  /** Extracted public key modulus/curve size in bits when available (e.g. RSA-2048, P-256). */
  keyBits?: number;
  /** Raw public key bytes inside DNSKEY RDATA. */
  keyBytes?: number;
  verdict: PqcVerdict;
  note: string;
}

export interface DnssecInfo {
  enabled: boolean;
  authenticatedData: boolean;
  algorithms: DnssecAlgorithmInfo[];
  sizeCheck?: DnssecSizeCheck;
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
  /** Number of RFC 1035 <=255-byte quoted TXT character strings returned for this record. */
  chunkCount?: number;
  /** Combined byte length of the reassembled TXT record. */
  totalTxtBytes?: number;
  /** Largest single TXT string chunk in bytes (RFC 1035 caps each chunk at 255 B). */
  maxChunkBytes?: number;
  /** True when the split TXT strings reassembled into a cryptographically valid key of expected size. */
  reassemblyValid?: boolean;
  /** Concise health confirmation or split-TXT diagnostic. */
  healthNote?: string;
  /** Populated when reassembly fails, key appears truncated, or split TXT is malformed. */
  healthWarning?: string;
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
  | 'ssh_config'
  | 'compatibility';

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

export interface HardwareCapabilityFinding {
  component: 'tpm' | 'yubikey_piv' | 'pkcs11' | 'platform_time_t';
  label: string;
  detected: boolean;
  status: 'ready' | 'limited' | 'unavailable' | 'permission_denied';
  model?: string;
  firmware?: string;
  supportedAlgorithms: string[];
  supportsP384?: boolean;
  supportsRsa3072?: boolean;
  supportsPqc: boolean;
  summary: string;
  watchOutFor?: string;
}

export interface LocalAndRepoAudit {
  scannedAt: string;
  targetLabel: string;
  source: 'cli_local' | 'github_repo' | 'uploaded_json';
  privacyGuarantee: string;
  tools: LocalToolFinding[];
  /** Non-blocking local hardware & platform compatibility probes (TPM, YubiKey/PIV, PKCS#11, 32-bit time_t). */
  hardware?: HardwareCapabilityFinding[];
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

export interface TokenSizeProjection {
  algorithm: string;
  signatureChars: number;
  totalBytes: number;
  cookieHeadroomBytes: number;
  headerHeadroomBytes: number;
  exceedsCookieLimit: boolean;
  exceedsHeaderLimit: boolean;
}

export interface TokenSizeHeadroom {
  currentBytes: number;
  headerPayloadBytes: number;
  signatureBytes: number;
  cookieLimitBytes: number;
  headerLimitBytes: number;
  projections: TokenSizeProjection[];
  summary: string;
}

export interface PasteInspectionResult {
  detectedType: PasteDetectedType;
  blockedSensitive: boolean;
  verdict: PqcVerdict;
  severity: ExposureSeverity;
  clock: ThreatClock;
  title: string;
  summary: string;
  details: Record<string, string>;
  tokenHeadroom?: TokenSizeHeadroom;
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
  type: 'cryptographic-asset' | 'service' | 'application' | 'library' | 'file' | 'device';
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

// ---------------------------------------------------------------------------
// Zero-Trust Pre-Cutover Verifiers & Before / After Proof Diff
// ---------------------------------------------------------------------------

export type CutoverStatus = 'safe_to_switch' | 'warning' | 'blocked';

export interface CutoverCheckItem {
  id: string;
  label: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

export interface DkimTxtSplitResult {
  chunks: string[];
  chunkByteLengths: number[];
  totalBytes: number;
  chunkCount: number;
  maxChunkBytes: number;
  exceedsSingleTxtString: boolean;
  estimatedDnsResponseBytes: number;
}

export interface DkimPublicKeyValidation {
  ok: boolean;
  privateKeyBlocked?: boolean;
  keyType?: 'rsa' | 'ed25519';
  keyBits?: number;
  /** Canonical base64 value for the DKIM `p=` tag (SPKI for RSA, raw 32-byte key for Ed25519). */
  pValue?: string;
  /** Full canonical `v=DKIM1; k=...; p=...` record string. */
  dkimValue?: string;
  /** Hex SHA-256 of the decoded `p=` key bytes (used to confirm exact live DNS match). */
  keySha256?: string;
  verdict?: PqcVerdict;
  warning?: string;
  error?: string;
}

export interface DkimProviderFormatEntry {
  id: 'cloudflare' | 'route53' | 'bind' | 'gcloud' | 'terraform' | 'generic';
  label: string;
  recordName: string;
  content: string;
  note: string;
}

export interface DkimProviderFormats {
  domain: string;
  selector: string;
  recordName: string;
  dkimValue: string;
  keyType: 'rsa' | 'ed25519';
  keyBits: number;
  keySha256: string;
  split: DkimTxtSplitResult;
  formats: DkimProviderFormatEntry[];
  verifyCommand: string;
  localKeygenCommand: string;
}

export interface TlsCutoverVerifyResult {
  verifiedAt: string;
  stagingHost: string;
  prodHost?: string;
  status: CutoverStatus;
  summary: string;
  staging: TlsEndpointResult;
  prod?: TlsEndpointResult;
  classicalFallbackOk: boolean;
  classicalFallbackGroup?: string;
  mlkemActive: boolean;
  mlkemGroup?: string;
  middleboxClean: boolean;
  fitsIw10WithMlkem?: boolean;
  certChainByteDelta?: number;
  checks: CutoverCheckItem[];
  markdownProof: string;
}

export interface DkimCutoverVerifyResult {
  verifiedAt: string;
  domain: string;
  selector: string;
  recordName: string;
  status: CutoverStatus;
  summary: string;
  found: boolean;
  record?: DkimRecordInfo;
  rawChunks: string[];
  chunkByteLengths: number[];
  liveKeySha256?: string;
  expectedKeySha256?: string;
  matchesExpectedKey?: boolean;
  estimatedDnsResponseBytes?: number;
  checks: CutoverCheckItem[];
  verifyCommand: string;
  markdownProof: string;
}

export interface JwksRolloverKeySummary {
  kid?: string;
  kty: string;
  alg?: string;
  keyBits?: number;
  use: JwkKeyUse;
  verdict: PqcVerdict;
  leaksSecret?: boolean;
}

export interface JwksRolloverVerifyResult {
  verifiedAt: string;
  target: string;
  issuer?: string;
  jwksUri?: string;
  status: CutoverStatus;
  summary: string;
  activeSigningKeys: number;
  dualKeyPublished: boolean;
  hasPrivateKeyLeak: boolean;
  hasInterimOrPqcKey: boolean;
  expectedOldKid?: string;
  expectedNewKid?: string;
  oldKidFound?: boolean;
  newKidFound?: boolean;
  keys: JwksRolloverKeySummary[];
  checks: CutoverCheckItem[];
  markdownProof: string;
}

export interface BaselineEndpointSnapshot {
  host: string;
  verdict: PqcVerdict;
  group?: string;
  chainWireBytes?: number;
  withMlkemFirstFlightBytes?: number;
  fitsIw10WithMlkem?: boolean;
  fitsQuicAntiAmpWithMlkem?: boolean;
  middleboxDrop?: boolean;
}

export interface BaselineDkimSnapshot {
  selector: string;
  keyType: string;
  keyBits: number;
  verdict: PqcVerdict;
  reassemblyValid?: boolean;
}

export interface BaselineSnapshot {
  version: 1;
  domain: string;
  scannedAt: string;
  score: number;
  grade: string;
  overallVerdict: PqcVerdict;
  cdnIllusion: boolean;
  apex: BaselineEndpointSnapshot;
  subdomains: BaselineEndpointSnapshot[];
  dnssecEnabled: boolean;
  dnssecVerdict: PqcVerdict;
  dnskeyBytes?: number;
  dnsTcpStatus?: DnsTcpStatus;
  mtaStsMode?: string;
  dkim: BaselineDkimSnapshot[];
  identityVerdict?: PqcVerdict;
  identityKeyCount?: number;
}

export interface ProofDiffItem {
  area: 'Website' | 'Subdomain' | 'DNSSEC' | 'DKIM' | 'MTA-STS' | 'Logins';
  target: string;
  before: string;
  after: string;
  direction: 'improved' | 'regressed';
}

export interface ProofSafetyCheck {
  id: string;
  label: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

export interface ScanProofDiff {
  domain: string;
  beforeScannedAt: string;
  afterScannedAt: string;
  beforeScore: number;
  afterScore: number;
  scoreDelta: number;
  beforeGrade: string;
  afterGrade: string;
  outcome: 'improved' | 'unchanged' | 'regressed';
  improved: ProofDiffItem[];
  regressed: ProofDiffItem[];
  safetyChecks: ProofSafetyCheck[];
  summary: string;
}

// ---------------------------------------------------------------------------
// Dependency-Aware Repo Auto-Fixer (`quantafeed fix`) & CI Baseline Gate
// ---------------------------------------------------------------------------

export type FixSafetyTier = 'safe' | 'requires_coordination' | 'manual_only';

export type FixActionStatus =
  | 'ready'
  | 'held_dependency'
  | 'skipped_coordination'
  | 'manual_only';

export interface DockerBaseImageCheck {
  file: string;
  line: number;
  image: string;
  supportsOpenssl35: boolean | null;
  note: string;
}

export interface RepoUpgradeEnvironment {
  dockerBaseImages: DockerBaseImageCheck[];
  hasLegacyOpensslBase: boolean;
  hasUpgradeableDockerBase: boolean;
  localOpensslVersion?: string;
  localOpenssl35Ready?: boolean;
  localSshVersion?: string;
  localSsh99Ready?: boolean;
}

export interface PlannedFileEdit {
  findingId: string;
  remediationId: string;
  file: string;
  line: number;
  category: CodeFindingCategory;
  algorithm: string;
  title: string;
  safetyTier: FixSafetyTier;
  status: FixActionStatus;
  reason?: string;
  dependsOn?: string;
  beforeLine: string;
  afterLine?: string;
  watchOutFor?: string;
}

export interface RepoFixPlan {
  plannedAt: string;
  targetLabel: string;
  totalFindings: number;
  readyCount: number;
  heldCount: number;
  coordinatedSkippedCount: number;
  manualCount: number;
  environment: RepoUpgradeEnvironment;
  edits: PlannedFileEdit[];
  filesToModify: string[];
  /** Valid POSIX unified diff (`git apply`-compatible) for all `status === 'ready'` edits. */
  unifiedDiff: string;
}

export interface RepoFixApplyResult {
  appliedFiles: string[];
  appliedEdits: number;
  skippedEdits: number;
  verificationHints: string[];
}

export interface RepoBaselineEntry {
  fingerprint: string;
  id: string;
  file: string;
  category: CodeFindingCategory;
  algorithm: string;
  verdict: PqcVerdict;
}

export interface RepoBaselineDocument {
  version: 1;
  generatedAt: string;
  targetLabel: string;
  entries: RepoBaselineEntry[];
}

export interface RepoBaselineComparison {
  baselineGeneratedAt: string;
  totalCurrent: number;
  knownDebtCount: number;
  newBlockingFindings: CodeFinding[];
  newCompatibilityFindings: CodeFinding[];
  resolvedEntries: RepoBaselineEntry[];
  passesCiGate: boolean;
  summary: string;
  markdownComment: string;
}


