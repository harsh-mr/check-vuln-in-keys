#!/usr/bin/env tsx
/**
 * RIPE Atlas Worldwide DNSSEC Size & TCP Fallback Measurement Runner.
 *
 * Creates one-off RIPE Atlas v2 DNS measurements against your BIG_DNS hostname with
 * the DNSSEC OK (`DO`) bit set at EDNS0 UDP payload sizes 512, 1232, and 4096 bytes
 * (plus a TCP/53 fallback probe), fetches results, and summarizes success, truncation,
 * and TCP fallback by country and ASN to JSON.
 *
 * SAFETY:
 * - Defaults to `--dry-run`, printing the exact RIPE Atlas API payloads without spending credits.
 * - Pass `--live` (with `RIPE_ATLAS_KEY` set) to execute live measurements.
 *
 * Usage:
 *   npx tsx scripts/ripe-atlas-dns-size.ts --zone big-dns.nettest.example.com
 *   RIPE_ATLAS_KEY=... npx tsx scripts/ripe-atlas-dns-size.ts --zone big-dns.nettest.example.com --probes 100 --live --out results.json
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const RIPE_ATLAS_API_BASE = 'https://atlas.ripe.net/api/v2';
export const DEFAULT_EDNS_SIZES = [512, 1232, 4096] as const;

export interface RipeAtlasCliOptions {
  zone: string;
  queryType: string;
  probes: number;
  ednsSizes: number[];
  dryRun: boolean;
  out?: string;
  pollTimeoutSec: number;
}

export interface RipeAtlasMeasurementPayload {
  definitions: Array<{
    type: 'dns';
    af: 4;
    description: string;
    query_class: 'IN';
    query_type: string;
    query_argument: string;
    use_probe_resolver: true;
    protocol: 'UDP' | 'TCP';
    udp_payload_size?: number;
    set_rd_bit: true;
    set_do_bit: true;
    set_cd_bit: false;
    retry: number;
    include_abuf: true;
  }>;
  probes: Array<{
    requested: number;
    type: 'area';
    value: 'WW';
  }>;
  is_oneoff: true;
}

export interface RipeAtlasRawDnsResult {
  prb_id: number;
  country_code?: string;
  asn_v4?: number;
  proto?: 'UDP' | 'TCP';
  ednsSize?: number;
  result?: {
    abuf?: string;
    rt?: number;
    size?: number;
    HEADER?: {
      rcode?: string;
      TC?: boolean;
      AD?: boolean;
    };
  };
  error?: Record<string, unknown>;
}

export interface GroupSummaryCounts {
  total: number;
  success: number;
  truncated: number;
  tcpFallbackSuccess: number;
  failed: number;
}

export interface RipeAtlasSummaryReport {
  generatedAt: string;
  zone: string;
  queryType: string;
  ednsSizes: number[];
  totals: Record<string, GroupSummaryCounts>;
  byCountry: Record<string, Record<string, GroupSummaryCounts>>;
  byAsn: Record<string, Record<string, GroupSummaryCounts>>;
}

export function parseRipeAtlasArgs(argv: string[]): RipeAtlasCliOptions {
  const opts: RipeAtlasCliOptions = {
    zone: process.env.QUANTAFEED_NETTEST_BIG_DNS?.replace(/^https?:\/\//i, '').split('/')[0] ||
      'big-dns.nettest.example.com',
    queryType: 'TXT',
    probes: 50,
    ednsSizes: [...DEFAULT_EDNS_SIZES],
    dryRun: true,
    pollTimeoutSec: 180,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--live' || arg === '--no-dry-run') {
      opts.dryRun = false;
    } else if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--zone' && argv[i + 1]) {
      opts.zone = argv[++i]!.trim().replace(/^https?:\/\//i, '').split('/')[0]!;
    } else if (arg === '--type' && argv[i + 1]) {
      opts.queryType = argv[++i]!.trim().toUpperCase();
    } else if (arg === '--probes' && argv[i + 1]) {
      const n = Number.parseInt(argv[++i]!, 10);
      if (Number.isFinite(n) && n >= 1 && n <= 1000) opts.probes = n;
    } else if ((arg === '--out' || arg === '-o') && argv[i + 1]) {
      opts.out = argv[++i]!.trim();
    } else if (arg === '--poll-timeout' && argv[i + 1]) {
      const n = Number.parseInt(argv[++i]!, 10);
      if (Number.isFinite(n) && n >= 10 && n <= 600) opts.pollTimeoutSec = n;
    }
  }
  return opts;
}

/**
 * Builds the exact RIPE Atlas v2 POST `/measurements/` payloads for UDP EDNS sizes
 * (512, 1232, 4096) with DO=1 plus a matching TCP/53 fallback probe.
 */
export function buildRipeAtlasMeasurementPayloads(
  opts: Pick<RipeAtlasCliOptions, 'zone' | 'queryType' | 'probes' | 'ednsSizes'>,
): Array<{ key: string; ednsSize?: number; protocol: 'UDP' | 'TCP'; payload: RipeAtlasMeasurementPayload }> {
  const out: Array<{
    key: string;
    ednsSize?: number;
    protocol: 'UDP' | 'TCP';
    payload: RipeAtlasMeasurementPayload;
  }> = [];

  for (const size of opts.ednsSizes) {
    out.push({
      key: `udp_${size}`,
      ednsSize: size,
      protocol: 'UDP',
      payload: {
        definitions: [
          {
            type: 'dns',
            af: 4,
            description: `QuantaFeed BIG_DNS DO=1 UDP EDNS=${size} (${opts.zone})`,
            query_class: 'IN',
            query_type: opts.queryType,
            query_argument: opts.zone,
            use_probe_resolver: true,
            protocol: 'UDP',
            udp_payload_size: size,
            set_rd_bit: true,
            set_do_bit: true,
            set_cd_bit: false,
            retry: 1,
            include_abuf: true,
          },
        ],
        probes: [{ requested: opts.probes, type: 'area', value: 'WW' }],
        is_oneoff: true,
      },
    });
  }

  out.push({
    key: 'tcp_fallback',
    protocol: 'TCP',
    payload: {
      definitions: [
        {
          type: 'dns',
          af: 4,
          description: `QuantaFeed BIG_DNS DO=1 TCP/53 fallback (${opts.zone})`,
          query_class: 'IN',
          query_type: opts.queryType,
          query_argument: opts.zone,
          use_probe_resolver: true,
          protocol: 'TCP',
          set_rd_bit: true,
          set_do_bit: true,
          set_cd_bit: false,
          retry: 1,
          include_abuf: true,
        },
      ],
      probes: [{ requested: opts.probes, type: 'area', value: 'WW' }],
      is_oneoff: true,
    },
  });

  return out;
}

/**
 * Decodes DNS header RCODE + TC (truncation) bit from RIPE Atlas base64 `abuf` when
 * parsed `HEADER` fields are absent.
 */
export function decodeDnsHeaderFlagsFromAbuf(abufBase64?: string): {
  rcode: number | null;
  tc: boolean;
} {
  if (!abufBase64) return { rcode: null, tc: false };
  try {
    const buf = Buffer.from(abufBase64, 'base64');
    if (buf.length < 4) return { rcode: null, tc: false };
    const flags = buf.readUInt16BE(2);
    const tc = Boolean(flags & 0x0200);
    const rcode = flags & 0x000f;
    return { rcode, tc };
  } catch {
    return { rcode: null, tc: false };
  }
}

function emptyCounts(): GroupSummaryCounts {
  return { total: 0, success: 0, truncated: 0, tcpFallbackSuccess: 0, failed: 0 };
}

function bumpBucket(
  target: Record<string, Record<string, GroupSummaryCounts>>,
  groupKey: string,
  bucketKey: string,
): GroupSummaryCounts {
  let byBucket = target[groupKey];
  if (!byBucket) {
    byBucket = {};
    target[groupKey] = byBucket;
  }
  let counts = byBucket[bucketKey];
  if (!counts) {
    counts = emptyCounts();
    byBucket[bucketKey] = counts;
  }
  return counts;
}

/**
 * Aggregates RIPE Atlas DNS measurement results by country and ASN, tracking
 * overall success, UDP truncation (`TC=1`), and TCP/53 fallback recovery.
 */
export function summarizeRipeAtlasResults(params: {
  zone: string;
  queryType: string;
  ednsSizes: number[];
  resultsByBucket: Record<string, RipeAtlasRawDnsResult[]>;
  probeMetaById?: Record<number, { country_code?: string; asn_v4?: number }>;
}): RipeAtlasSummaryReport {
  const totals: Record<string, GroupSummaryCounts> = {};
  const byCountry: Record<string, Record<string, GroupSummaryCounts>> = {};
  const byAsn: Record<string, Record<string, GroupSummaryCounts>> = {};

  // Track which probes succeeded over TCP/53 so truncated UDP probes can be paired with TCP recovery
  const tcpOkProbes = new Set<number>();
  for (const r of params.resultsByBucket.tcp_fallback ?? []) {
    const abufFlags = decodeDnsHeaderFlagsFromAbuf(r.result?.abuf);
    const ok =
      !r.error &&
      (r.result?.HEADER?.rcode === 'NOERROR' || abufFlags.rcode === 0);
    if (ok) tcpOkProbes.add(r.prb_id);
  }

  for (const [bucketKey, rows] of Object.entries(params.resultsByBucket)) {
    const totalCounts = (totals[bucketKey] = emptyCounts());
    for (const row of rows) {
      const meta = params.probeMetaById?.[row.prb_id];
      const country = (row.country_code ?? meta?.country_code ?? 'ZZ').toUpperCase();
      const asnNum = row.asn_v4 ?? meta?.asn_v4;
      const asn = asnNum ? `AS${asnNum}` : 'AS0';

      const abufFlags = decodeDnsHeaderFlagsFromAbuf(row.result?.abuf);
      const isTruncated = Boolean(row.result?.HEADER?.TC || abufFlags.tc);
      const isNoError =
        !row.error &&
        (row.result?.HEADER?.rcode === 'NOERROR' || abufFlags.rcode === 0);
      const recoveredViaTcp =
        bucketKey === 'tcp_fallback'
          ? isNoError
          : isTruncated && tcpOkProbes.has(row.prb_id);

      const countryCounts = bumpBucket(byCountry, country, bucketKey);
      const asnCounts = bumpBucket(byAsn, asn, bucketKey);

      for (const c of [totalCounts, countryCounts, asnCounts]) {
        c.total += 1;
        if (isTruncated) {
          c.truncated += 1;
          if (recoveredViaTcp) c.tcpFallbackSuccess += 1;
        } else if (isNoError) {
          c.success += 1;
          if (bucketKey === 'tcp_fallback') c.tcpFallbackSuccess += 1;
        } else {
          c.failed += 1;
        }
      }
    }
  }

  return {
    generatedAt: new Date().toISOString(),
    zone: params.zone,
    queryType: params.queryType,
    ednsSizes: params.ednsSizes,
    totals,
    byCountry,
    byAsn,
  };
}

async function fetchProbeMetadata(
  probeIds: number[],
): Promise<Record<number, { country_code?: string; asn_v4?: number }>> {
  const out: Record<number, { country_code?: string; asn_v4?: number }> = {};
  const unique = [...new Set(probeIds)];
  for (let i = 0; i < unique.length; i += 100) {
    const slice = unique.slice(i, i + 100);
    const res = await fetch(`${RIPE_ATLAS_API_BASE}/probes/?id__in=${slice.join(',')}`);
    if (!res.ok) continue;
    const body = (await res.json()) as {
      results?: Array<{ id: number; country_code?: string; asn_v4?: number }>;
    };
    for (const p of body.results ?? []) {
      out[p.id] = { country_code: p.country_code, asn_v4: p.asn_v4 };
    }
  }
  return out;
}

async function runLiveRipeAtlas(opts: RipeAtlasCliOptions): Promise<RipeAtlasSummaryReport> {
  const apiKey = process.env.RIPE_ATLAS_KEY?.trim();
  if (!apiKey) {
    throw new Error(
      'RIPE_ATLAS_KEY environment variable is required for --live mode (omit --live for --dry-run).',
    );
  }

  const specs = buildRipeAtlasMeasurementPayloads(opts);
  const measurementIds: Record<string, number> = {};

  for (const spec of specs) {
    const res = await fetch(`${RIPE_ATLAS_API_BASE}/measurements/`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Key ${apiKey}`,
      },
      body: JSON.stringify(spec.payload),
    });
    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`RIPE Atlas creation failed for ${spec.key} (${res.status}): ${errText}`);
    }
    const created = (await res.json()) as { measurements?: number[] };
    const msmId = created.measurements?.[0];
    if (!msmId) throw new Error(`RIPE Atlas returned no measurement ID for ${spec.key}`);
    measurementIds[spec.key] = msmId;
    process.stderr.write(`Created RIPE Atlas measurement ${spec.key}: #${msmId}\n`);
  }

  const deadline = Date.now() + opts.pollTimeoutSec * 1000;
  const resultsByBucket: Record<string, RipeAtlasRawDnsResult[]> = {};
  const allProbeIds: number[] = [];

  for (const [key, msmId] of Object.entries(measurementIds)) {
    while (Date.now() < deadline) {
      const statusRes = await fetch(`${RIPE_ATLAS_API_BASE}/measurements/${msmId}/`);
      if (statusRes.ok) {
        const meta = (await statusRes.json()) as { status?: { id?: number; name?: string } };
        // Status id 4 = Stopped (finished one-off)
        if (meta.status?.id === 4 || meta.status?.name === 'Stopped') break;
      }
      await new Promise((r) => setTimeout(r, 5000));
    }

    const resData = await fetch(`${RIPE_ATLAS_API_BASE}/measurements/${msmId}/results/?format=json`);
    if (!resData.ok) {
      throw new Error(`Failed to fetch RIPE Atlas results for #${msmId} (${resData.status})`);
    }
    const rows = (await resData.json()) as RipeAtlasRawDnsResult[];
    resultsByBucket[key] = rows;
    for (const r of rows) allProbeIds.push(r.prb_id);
  }

  const probeMetaById = await fetchProbeMetadata(allProbeIds);
  return summarizeRipeAtlasResults({
    zone: opts.zone,
    queryType: opts.queryType,
    ednsSizes: opts.ednsSizes,
    resultsByBucket,
    probeMetaById,
  });
}

async function main(): Promise<void> {
  const opts = parseRipeAtlasArgs(process.argv.slice(2));
  if (opts.dryRun) {
    const payloads = buildRipeAtlasMeasurementPayloads(opts);
    const output = JSON.stringify(
      {
        mode: 'dry-run',
        note: 'Pass --live with RIPE_ATLAS_KEY set to execute against atlas.ripe.net.',
        endpoint: `${RIPE_ATLAS_API_BASE}/measurements/`,
        zone: opts.zone,
        measurements: payloads,
      },
      null,
      2,
    );
    if (opts.out) {
      const abs = path.resolve(opts.out);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, `${output}\n`, 'utf8');
      process.stderr.write(`Wrote dry-run RIPE Atlas payloads to ${abs}\n`);
    } else {
      process.stdout.write(`${output}\n`);
    }
    return;
  }

  const report = await runLiveRipeAtlas(opts);
  const json = JSON.stringify(report, null, 2);
  if (opts.out) {
    const abs = path.resolve(opts.out);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, `${json}\n`, 'utf8');
    process.stderr.write(`Wrote RIPE Atlas DNS size summary to ${abs}\n`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

const isDirect =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirect) {
  main().catch((err) => {
    process.stderr.write(`RIPE Atlas script failed: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  });
}
