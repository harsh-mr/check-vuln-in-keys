import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import type { CertChainInfo, CertInfo, PqcVerdict, TlsSizeBudget } from '../types.js';
import {
  evaluateQuicAntiAmplification,
  QUIC_ANTI_AMPLIFICATION_BYTES,
} from '../export/proof-diff.js';
import { parseCertDerDetails } from './asn1.js';

export const TLS_IW10_FIRST_BURST_BYTES = 14600;
const Y2038_EPOCH_MS = Date.UTC(2038, 0, 19, 3, 14, 7);

function formatDistinguishedName(dn: string): string {
  return dn
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .join(', ');
}

function isAfterY2038(dateStr: string): boolean {
  const parsed = Date.parse(dateStr);
  return Number.isFinite(parsed) && parsed > Y2038_EPOCH_MS;
}

/**
 * Computes wire-transmitted certificate-chain bytes and estimates TLS 1.3
 * server first-flight bytes against the standard 14,600 B (TCP IW10) first-burst budget
 * and the ~3,600 B HTTP/3 QUIC 3× anti-amplification limit (RFC 9000 §8.1).
 *
 * Node's `socket.getPeerCertificate(true)` appends the local trust-store self-signed root
 * even though servers omit roots on the wire (RFC 8446 §4.4.2), so a trailing self-signed
 * root (when chain.length > 1) is excluded from `chainWireBytes`.
 */
export function computeTlsSizeBudget(chain: CertInfo[]): TlsSizeBudget {
  const wireCerts = chain.filter(
    (c, idx) => !(chain.length > 1 && idx === chain.length - 1 && c.isSelfSigned),
  );
  const wireCertCount = wireCerts.length;
  const chainWireBytes = wireCerts.reduce((sum, c) => sum + (c.derBytes ?? 0), 0);
  const chainTotalBytes = chain.reduce((sum, c) => sum + (c.derBytes ?? 0), 0);

  const leaf = chain[0];
  const certVerifySigBytes =
    leaf?.keyAlgorithm === 'RSA'
      ? Math.ceil((leaf.keyBits || 2048) / 8)
      : leaf?.keyAlgorithm?.startsWith('ML-DSA-87')
        ? 4627
        : leaf?.keyAlgorithm?.startsWith('ML-DSA-65')
          ? 3309
          : leaf?.keyAlgorithm?.startsWith('ML-DSA')
            ? 2420
            : 104;

  // Classical TLS 1.3 server flight: ServerHello (~120 B) + EncryptedExtensions (~60 B)
  // + Certificate framing (~30 B) + CertificateVerify + Finished (~52 B) + TLS record headers (~90 B)
  const baseFramingBytes = 352 + certVerifySigBytes;
  const currentFirstFlightBytes = chainWireBytes + baseFramingBytes;
  // X25519MLKEM768 ServerHello adds 1,088 B ML-KEM ciphertext + 32 B X25519 share (~1,120 B delta vs X25519)
  const withMlkemFirstFlightBytes = currentFirstFlightBytes + 1088;
  // Projected full ML-DSA-65 chain (~5.8 KB per wire cert + 3,309 B CertVerify + 1,440 B ML-KEM ServerHello/framing)
  const projectedMldsa65FirstFlightBytes =
    Math.max(1, wireCertCount) * 5800 + 3309 + 1440;

  const fitsIw10Now = currentFirstFlightBytes <= TLS_IW10_FIRST_BURST_BYTES;
  const fitsIw10WithMlkem = withMlkemFirstFlightBytes <= TLS_IW10_FIRST_BURST_BYTES;
  const quicNow = evaluateQuicAntiAmplification(currentFirstFlightBytes);
  const quicMlkem = evaluateQuicAntiAmplification(withMlkemFirstFlightBytes);
  const y2038CertCount = chain.filter((c) => c.expiresAfterY2038).length;

  const headroomMlkem = TLS_IW10_FIRST_BURST_BYTES - withMlkemFirstFlightBytes;
  const quicSuffix = quicMlkem.extraRoundTrip
    ? ` Exceeds the ${QUIC_ANTI_AMPLIFICATION_BYTES.toLocaleString('en-US')} B QUIC 3× anti-amplification cap (RFC 9000 §8.1) — extra round trip on HTTP/3.`
    : ` Fits within the ${QUIC_ANTI_AMPLIFICATION_BYTES.toLocaleString('en-US')} B HTTP/3 QUIC 3× anti-amplification cap.`;
  const summary = fitsIw10WithMlkem
    ? `Wire cert chain is ${chainWireBytes.toLocaleString('en-US')} B (${wireCertCount} cert${wireCertCount === 1 ? '' : 's'}). First flight with X25519MLKEM768 is ~${withMlkemFirstFlightBytes.toLocaleString('en-US')} / ${TLS_IW10_FIRST_BURST_BYTES.toLocaleString('en-US')} B IW10 budget (${headroomMlkem.toLocaleString('en-US')} B headroom — fits in 1 burst).${quicSuffix} A future ML-DSA-65 cert chain (~${(projectedMldsa65FirstFlightBytes / 1024).toFixed(1)} KB) will exceed IW10 and add 1 extra RTT.`
    : `Wire cert chain is ${chainWireBytes.toLocaleString('en-US')} B (${wireCertCount} cert${wireCertCount === 1 ? '' : 's'}). First flight with X25519MLKEM768 (~${withMlkemFirstFlightBytes.toLocaleString('en-US')} B) exceeds the ${TLS_IW10_FIRST_BURST_BYTES.toLocaleString('en-US')} B TCP IW10 first-burst budget by ${Math.abs(headroomMlkem).toLocaleString('en-US')} B — trim unnecessary intermediates/roots or prefer ECDSA P-384 over RSA-4096.${quicSuffix}`;

  return {
    wireCertCount,
    chainWireBytes,
    chainTotalBytes,
    iw10BudgetBytes: TLS_IW10_FIRST_BURST_BYTES,
    currentFirstFlightBytes,
    withMlkemFirstFlightBytes,
    projectedMldsa65FirstFlightBytes,
    fitsIw10Now,
    fitsIw10WithMlkem,
    quicAntiAmpBudgetBytes: QUIC_ANTI_AMPLIFICATION_BYTES,
    fitsQuicAntiAmpNow: quicNow.fits,
    fitsQuicAntiAmpWithMlkem: quicMlkem.fits,
    quicExtraRoundTrip: quicMlkem.extraRoundTrip,
    ...(y2038CertCount > 0 ? { y2038CertCount } : {}),
    summary,
  };
}

/**
 * Grades an individual X.509 certificate honestly against NSA PP-26-4956:
 * - ML-DSA / SLH-DSA -> CNSA_2_READY
 * - RSA < 2048 / DSA / EC < 256 / SHA-1 / MD5 -> PP_26_4956_EXPOSED (broken/deprecated)
 * - P-384 / P-521 / RSA >= 3072 -> CNSA_1_INTERIM
 * - Public WebPKI P-256 / Ed25519 / RSA-2048 -> CNSA_1_INTERIM with explicit `pki_staged`
 *   informational inventory note (NOT broken; signatures are non-HNDL and public WebPKI
 *   ML-DSA CA issuance is staged).
 */
export function gradeCertificateInfo(params: {
  keyAlgorithm: string;
  keyBits: number;
  curve?: string;
  signatureAlgorithm: string;
}): { verdict: PqcVerdict; note: string } {
  const alg = params.keyAlgorithm.toUpperCase();
  const sig = params.signatureAlgorithm.toLowerCase();

  // Post-quantum signature / key algorithms (FIPS 204 / FIPS 205)
  if (alg.startsWith('ML-DSA') || alg.startsWith('SLH-DSA')) {
    return {
      verdict: 'CNSA_2_READY',
      note: `Post-quantum certificate public key (${params.keyAlgorithm}) aligned with CNSA 2.0.`,
    };
  }

  // Critically weak / deprecated signature hashes or key algorithms
  if (sig.includes('md5') || sig.includes('sha1') || sig.includes('sha-1')) {
    return {
      verdict: 'PP_26_4956_EXPOSED',
      note: `Deprecated certificate signature hash (${params.signatureAlgorithm}); rotate immediately.`,
    };
  }
  if (alg === 'DSA') {
    return {
      verdict: 'PP_26_4956_EXPOSED',
      note: 'Legacy DSA certificate is flagged by NSA PP-26-4956; replace with P-384 or RSA-3072+.',
    };
  }
  if (alg === 'RSA' && params.keyBits > 0 && params.keyBits < 2048) {
    return {
      verdict: 'PP_26_4956_EXPOSED',
      note: `Weak RSA-${params.keyBits} key (< 2048 bits); rotate immediately.`,
    };
  }
  if (alg === 'EC' && params.keyBits > 0 && params.keyBits < 256) {
    return {
      verdict: 'PP_26_4956_EXPOSED',
      note: `Weak ${params.curve ?? `EC-${params.keyBits}`} key (< 256 bits); rotate immediately.`,
    };
  }

  // CNSA 1.0 interim threshold: P-384 / P-521 / RSA >= 3072 / Ed448
  if ((alg === 'EC' && params.keyBits >= 384) || (alg === 'RSA' && params.keyBits >= 3072) || alg === 'ED448') {
    return {
      verdict: 'CNSA_1_INTERIM',
      note: `Meets CNSA 1.0 interim threshold (${params.curve ?? `${params.keyAlgorithm}-${params.keyBits}`}); WebPKI ML-DSA CA adoption is staged (pki_staged).`,
    };
  }

  // Standard public WebPKI leaf/intermediate inventory (P-256 / Ed25519 / RSA-2048)
  if (alg === 'EC' || alg === 'ED25519') {
    return {
      verdict: 'CNSA_1_INTERIM',
      note: `Standard WebPKI ${params.curve ?? `ECC-${params.keyBits}`} inventory (pki_staged — TLS signatures are not HNDL-vulnerable; public ML-DSA CAs are staged; P-384 ACME available for CNSA 1.0 interim).`,
    };
  }

  if (alg === 'RSA' && params.keyBits >= 2048) {
    return {
      verdict: 'CNSA_1_INTERIM',
      note: `Standard WebPKI RSA-${params.keyBits} legacy stopgap inventory (pki_staged — non-HNDL; rotate to P-384/RSA-3072 interim or ML-DSA when WebPKI CAs support it).`,
    };
  }

  return {
    verdict: 'INCONCLUSIVE',
    note: `Unclassified certificate algorithm (${params.keyAlgorithm}, ${params.keyBits} bits).`,
  };
}

function buildCertInfoFromDer(rawDer: Buffer): CertInfo {
  const x509 = new crypto.X509Certificate(rawDer);
  const derDetails = parseCertDerDetails(rawDer);

  const subject = formatDistinguishedName(x509.subject);
  const issuer = formatDistinguishedName(x509.issuer);
  const isSelfSigned = subject.length > 0 && subject === issuer;
  const expiresAfterY2038 = isAfterY2038(x509.validTo);

  const { verdict, note } = gradeCertificateInfo({
    keyAlgorithm: derDetails.keyAlgorithm,
    keyBits: derDetails.keyBits,
    curve: derDetails.curve,
    signatureAlgorithm: derDetails.signatureAlgorithm,
  });

  return {
    subject,
    issuer,
    validFrom: x509.validFrom,
    validTo: x509.validTo,
    keyAlgorithm: derDetails.keyAlgorithm,
    keyBits: derDetails.keyBits,
    curve: derDetails.curve,
    signatureAlgorithm: derDetails.signatureAlgorithm,
    signatureOid: derDetails.signatureOid,
    spkiOid: derDetails.spkiOid,
    isSelfSigned,
    derBytes: rawDer.length,
    ...(expiresAfterY2038 ? { expiresAfterY2038: true } : {}),
    verdict,
    note,
  };
}

/**
 * Inspects a remote TLS endpoint's X.509 certificate chain using a pinned IP
 * (with SNI set to `host`) and optionally performs a lightweight HTTP HEAD probe
 * on the already-open socket to read `Server` / `Via` headers for CDN detection.
 */
export async function probeTlsCertChain(
  host: string,
  pinnedIp: string,
  port: number,
  timeoutMs = 4000,
): Promise<{ cert?: CertChainInfo; serverHeader?: string; viaHeader?: string; error?: string }> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: {
      cert?: CertChainInfo;
      serverHeader?: string;
      viaHeader?: string;
      error?: string;
    }) => {
      if (settled) return;
      settled = true;
      clearTimeout(overallTimer);
      try {
        socket.destroy();
      } catch {
        // Ignore cleanup errors
      }
      resolve(result);
    };

    const socket = tls.connect({
      host: pinnedIp,
      port,
      ...(net.isIP(host) === 0 ? { servername: host } : {}),
      rejectUnauthorized: false,
      ALPNProtocols: ['http/1.1'],
    });

    const overallTimer = setTimeout(() => {
      finish({ error: `TLS certificate probe timed out after ${timeoutMs}ms` });
    }, timeoutMs);

    socket.once('error', (err: Error) => {
      finish({ error: err.message });
    });

    socket.once('secureConnect', () => {
      try {
        const peer = socket.getPeerCertificate(true);
        if (!peer || !Buffer.isBuffer(peer.raw) || peer.raw.length === 0) {
          finish({ error: 'Peer did not present an X.509 certificate' });
          return;
        }

        const chain: CertInfo[] = [];
        const seen = new Set<string>();
        let current: tls.DetailedPeerCertificate | undefined = peer;

        while (current && Buffer.isBuffer(current.raw) && current.raw.length > 0 && chain.length < 10) {
          const id = current.fingerprint256 || current.raw.toString('hex');
          if (seen.has(id)) break;
          seen.add(id);

          chain.push(buildCertInfoFromDer(current.raw));

          const next = current.issuerCertificate as tls.DetailedPeerCertificate | undefined;
          if (!next || next === current) break;
          current = next;
        }

        const leaf = chain[0];
        if (!leaf) {
          finish({ error: 'Unable to parse peer X.509 certificate' });
          return;
        }

        const authErr = socket.authorizationError;
        const certInfo: CertChainInfo = {
          leaf,
          chain,
          valid: socket.authorized,
          error: socket.authorized ? undefined : String(authErr ?? 'Certificate validation failed'),
          sizeBudget: computeTlsSizeBudget(chain),
        };

        // Only perform lightweight HTTP HEAD banner read on HTTPS-like ports
        const shouldProbeHttpHeader = port === 443 || port === 8443;
        if (!shouldProbeHttpHeader) {
          finish({ cert: certInfo });
          return;
        }

        let headerBuf = '';
        const headTimer = setTimeout(() => {
          finish({ cert: certInfo });
        }, Math.min(700, Math.max(250, Math.floor(timeoutMs / 3))));

        const parseHeadersAndFinish = () => {
          clearTimeout(headTimer);
          const headerSection = headerBuf.split('\r\n\r\n')[0] ?? headerBuf;
          let serverHeader: string | undefined;
          let viaHeader: string | undefined;
          for (const line of headerSection.split(/\r?\n/)) {
            const colon = line.indexOf(':');
            if (colon === -1) continue;
            const key = line.slice(0, colon).trim().toLowerCase();
            const val = line.slice(colon + 1).trim();
            if (key === 'server' && !serverHeader) serverHeader = val;
            if (key === 'via' && !viaHeader) viaHeader = val;
          }
          finish({ cert: certInfo, serverHeader, viaHeader });
        };

        socket.on('data', (chunk: Buffer) => {
          headerBuf += chunk.toString('latin1');
          if (headerBuf.includes('\r\n\r\n') || headerBuf.length >= 4096) {
            parseHeadersAndFinish();
          }
        });

        socket.once('end', () => {
          parseHeadersAndFinish();
        });

        socket.write(
          `HEAD / HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: quantafeed/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n`,
        );
      } catch (err) {
        finish({ error: err instanceof Error ? err.message : String(err) });
      }
    });
  });
}
