import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import type { CertChainInfo, CertInfo, PqcVerdict } from '../types.js';
import { parseCertDerDetails } from './asn1.js';

function formatDistinguishedName(dn: string): string {
  return dn
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .join(', ');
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
