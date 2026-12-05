import { describe, expect, it } from 'vitest';
import {
  computeProofDiff,
  computeTlsSizeBudget,
  evaluateQuicAntiAmplification,
  evaluateTlsCutover,
  extractBaselineSnapshot,
  getDemoReport,
  getDemoTlsCutoverResult,
  QUIC_ANTI_AMPLIFICATION_BYTES,
  QUIC_INITIAL_PACKET_BYTES,
  type CertInfo,
} from '../index.js';
import {
  buildRipeAtlasMeasurementPayloads,
  summarizeRipeAtlasResults,
} from '../../../../scripts/ripe-atlas-dns-size.js';

function makeCert(derBytes: number, keyAlgorithm = 'EC', keyBits = 384): CertInfo {
  return {
    subject: 'CN=test.example',
    issuer: 'CN=CA',
    validFrom: '2026-01-01T00:00:00Z',
    validTo: '2027-01-01T00:00:00Z',
    keyAlgorithm,
    keyBits,
    signatureAlgorithm: 'ecdsa-with-SHA384',
    isSelfSigned: false,
    derBytes,
    verdict: 'CNSA_1_INTERIM',
    note: 'test',
  };
}

describe('HTTP/3 QUIC RFC 9000 §8.1 3× anti-amplification budget', () => {
  it('calculates exact 3× budget (~3,600 B for a 1,200 B Initial) and flags over-budget flights', () => {
    expect(QUIC_INITIAL_PACKET_BYTES).toBe(1200);
    expect(QUIC_ANTI_AMPLIFICATION_BYTES).toBe(3600);

    const under = evaluateQuicAntiAmplification(3500);
    expect(under.fits).toBe(true);
    expect(under.extraRoundTrip).toBe(false);
    expect(under.excessBytes).toBe(0);
    expect(under.flag).toBeUndefined();

    const exact = evaluateQuicAntiAmplification(3600);
    expect(exact.fits).toBe(true);
    expect(exact.extraRoundTrip).toBe(false);

    const over = evaluateQuicAntiAmplification(4850);
    expect(over.fits).toBe(false);
    expect(over.extraRoundTrip).toBe(true);
    expect(over.excessBytes).toBe(1250);
    expect(over.flag).toBe('extra round trip on HTTP/3');
    expect(over.detail).toContain('extra round trip on HTTP/3');
  });

  it('integrates QUIC anti-amplification into computeTlsSizeBudget, evaluateTlsCutover, and computeProofDiff', () => {
    // Small ECDSA chain (1,800 B wire -> ~3,344 B with ML-KEM) fits inside 3,600 B QUIC budget
    const slim = computeTlsSizeBudget([makeCert(900), makeCert(900)]);
    expect(slim.quicAntiAmpBudgetBytes).toBe(3600);
    expect(slim.fitsQuicAntiAmpWithMlkem).toBe(true);
    expect(slim.quicExtraRoundTrip).toBe(false);

    // Larger RSA-2048 chain (3,200 B wire -> ~4,896 B with ML-KEM) fits IW10 but exceeds 3,600 B QUIC limit
    const large = computeTlsSizeBudget([
      makeCert(1600, 'RSA', 2048),
      makeCert(1600, 'RSA', 2048),
    ]);
    expect(large.fitsIw10WithMlkem).toBe(true);
    expect(large.fitsQuicAntiAmpWithMlkem).toBe(false);
    expect(large.quicExtraRoundTrip).toBe(true);
    expect(large.summary).toContain('extra round trip on HTTP/3');

    // Cutover evaluator emits warning check when flight exceeds 3,600 B
    const demoCutover = getDemoTlsCutoverResult();
    expect(demoCutover.checks.find((c) => c.id === 'quic-anti-amp-budget')?.status).toBe('pass');

    const heavyStaging = {
      ...demoCutover.staging,
      cert: {
        ...demoCutover.staging.cert!,
        sizeBudget: large,
      },
    };
    const heavyCutover = evaluateTlsCutover(heavyStaging);
    const quicCutoverCheck = heavyCutover.checks.find((c) => c.id === 'quic-anti-amp-budget');
    expect(quicCutoverCheck?.status).toBe('warn');
    expect(quicCutoverCheck?.detail).toContain('extra round trip on HTTP/3');

    // Proof diff records QUIC check in safetyChecks
    const report = getDemoReport('acme');
    const patchedReport = {
      ...report,
      apex: {
        ...report.apex,
        cert: {
          ...report.apex.cert!,
          sizeBudget: large,
        },
      },
    };
    const snap = extractBaselineSnapshot(patchedReport, 80, 'B');
    const diff = computeProofDiff(snap, snap);
    const quicSafety = diff.safetyChecks.find((s) => s.id === 'quic-anti-amp');
    expect(quicSafety?.status).toBe('warn');
    expect(quicSafety?.detail).toContain('extra round trip on HTTP/3');
  });
});

describe('RIPE Atlas DNS size script (dry-run payloads & aggregation — zero live API calls)', () => {
  it('builds DO=1 payloads for EDNS 512, 1232, 4096 plus TCP fallback and summarizes by country and ASN', () => {
    const specs = buildRipeAtlasMeasurementPayloads({
      zone: 'big-dns.example.com',
      queryType: 'TXT',
      probes: 40,
      ednsSizes: [512, 1232, 4096],
    });
    expect(specs.map((s) => s.key)).toEqual(['udp_512', 'udp_1232', 'udp_4096', 'tcp_fallback']);
    for (const s of specs) {
      expect(s.payload.definitions[0]?.set_do_bit).toBe(true);
      expect(s.payload.probes[0]?.requested).toBe(40);
    }

    const summary = summarizeRipeAtlasResults({
      zone: 'big-dns.example.com',
      queryType: 'TXT',
      ednsSizes: [512, 1232, 4096],
      resultsByBucket: {
        udp_1232: [
          { prb_id: 1, country_code: 'US', asn_v4: 13335, result: { HEADER: { rcode: 'NOERROR', TC: true } } },
          { prb_id: 2, country_code: 'DE', asn_v4: 3320, result: { HEADER: { rcode: 'NOERROR', TC: false } } },
          { prb_id: 3, country_code: 'DE', asn_v4: 3320, error: { timeout: 5000 } },
        ],
        tcp_fallback: [
          { prb_id: 1, country_code: 'US', asn_v4: 13335, result: { HEADER: { rcode: 'NOERROR', TC: false } } },
        ],
      },
    });

    expect(summary.totals.udp_1232).toEqual({
      total: 3,
      success: 1,
      truncated: 1,
      tcpFallbackSuccess: 1,
      failed: 1,
    });
    expect(summary.byCountry.US?.udp_1232?.tcpFallbackSuccess).toBe(1);
    expect(summary.byAsn.AS3320?.udp_1232?.failed).toBe(1);
  });
});
