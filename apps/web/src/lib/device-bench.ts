/**
 * Client-Side Post-Quantum Device Speed Benchmark.
 *
 * Benchmarks ML-KEM-768 (keygen, encaps, decaps) and ML-DSA-65 (sign, verify) via
 * lazy-loaded `@noble/post-quantum` against native WebCrypto baselines
 * (X25519 with automatic fallback to ECDH P-256, and ECDSA P-256).
 *
 * - Keeps `@noble/post-quantum` strictly out of the main bundle via dynamic `import()`.
 * - Reports medians in milliseconds.
 * - Enforces a hard total budget <= 2,000 ms and aborts cleanly on slow devices.
 */

export type DeviceClassTier = 'low' | 'mid' | 'high' | 'unknown';

export interface DeviceProfile {
  tier: DeviceClassTier;
  label: string;
  cores: number | null;
  memoryGb: number | null;
}

export interface BenchmarkMetric {
  id: string;
  group: 'kem' | 'sig';
  operation: string;
  pqAlgorithm: string;
  pqMedianMs: number | null;
  classicalAlgorithm: string;
  classicalMedianMs: number | null;
  samples: number;
  ratio: number | null;
}

export interface DeviceBenchResult {
  ranAt: string;
  device: DeviceProfile;
  totalElapsedMs: number;
  budgetMs: number;
  abortedEarly: boolean;
  kemClassicalBaseline: 'X25519' | 'ECDH P-256' | 'unavailable';
  sigClassicalBaseline: 'ECDSA P-256' | 'unavailable';
  metrics: BenchmarkMetric[];
}

export const DEFAULT_BENCH_BUDGET_MS = 2000;

export function classifyDeviceClass(
  nav: { hardwareConcurrency?: number; deviceMemory?: number } | undefined =
    typeof navigator !== 'undefined'
      ? (navigator as Navigator & { deviceMemory?: number })
      : undefined,
): DeviceProfile {
  const cores =
    typeof nav?.hardwareConcurrency === 'number' && nav.hardwareConcurrency > 0
      ? nav.hardwareConcurrency
      : null;
  const memoryGb =
    typeof nav?.deviceMemory === 'number' && nav.deviceMemory > 0 ? nav.deviceMemory : null;

  if (cores === null && memoryGb === null) {
    return { tier: 'unknown', label: 'Unknown device', cores: null, memoryGb: null };
  }

  let tier: DeviceClassTier = 'mid';
  if ((cores !== null && cores <= 4) || (memoryGb !== null && memoryGb <= 4)) {
    tier = 'low';
  } else if ((cores !== null && cores >= 8) && (memoryGb === null || memoryGb >= 8)) {
    tier = 'high';
  }

  const parts: string[] = [];
  if (cores !== null) parts.push(`${cores} threads`);
  if (memoryGb !== null) parts.push(`${memoryGb} GB RAM`);
  const tierLabel =
    tier === 'high' ? 'High-end' : tier === 'mid' ? 'Mid-range' : 'Entry / mobile';

  return {
    tier,
    label: `${tierLabel} (${parts.join(', ')})`,
    cores,
    memoryGb,
  };
}

export function median(values: readonly number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const raw =
    sorted.length % 2 === 1 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2;
  return Math.round(raw * 100) / 100;
}

function nowMs(): number {
  return typeof performance !== 'undefined' ? performance.now() : Date.now();
}

async function measureMedianAsync(
  fn: () => Promise<void> | void,
  maxSamples: number,
  deadlineMs: number,
  signal?: AbortSignal,
): Promise<{ medianMs: number | null; samples: number; timedOut: boolean }> {
  if (signal?.aborted || nowMs() >= deadlineMs) {
    return { medianMs: null, samples: 0, timedOut: true };
  }
  // 1 quick warmup iteration if budget permits
  await fn();
  if (signal?.aborted || nowMs() >= deadlineMs) {
    return { medianMs: null, samples: 0, timedOut: true };
  }

  const samples: number[] = [];
  for (let i = 0; i < maxSamples; i++) {
    if (signal?.aborted || nowMs() >= deadlineMs) {
      return { medianMs: median(samples), samples: samples.length, timedOut: true };
    }
    const t0 = nowMs();
    await fn();
    samples.push(Math.max(0.01, nowMs() - t0));
  }
  return { medianMs: median(samples), samples: samples.length, timedOut: false };
}

async function detectClassicalKem(subtle: SubtleCrypto | undefined): Promise<{
  label: 'X25519' | 'ECDH P-256' | 'unavailable';
  genKey: () => Promise<CryptoKeyPair>;
  derive: (priv: CryptoKey, pub: CryptoKey) => Promise<ArrayBuffer>;
}> {
  if (!subtle) {
    return {
      label: 'unavailable',
      genKey: async () => {
        throw new Error('WebCrypto unavailable');
      },
      derive: async () => new ArrayBuffer(0),
    };
  }

  try {
    const kp = (await subtle.generateKey({ name: 'X25519' }, false, [
      'deriveBits',
    ])) as CryptoKeyPair;
    await subtle.deriveBits({ name: 'X25519', public: kp.publicKey }, kp.privateKey, 256);
    return {
      label: 'X25519',
      genKey: () =>
        subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']) as Promise<CryptoKeyPair>,
      derive: (priv, pub) => subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256),
    };
  } catch {
    // Fallback to ECDH P-256 when browser WebCrypto lacks X25519
    try {
      const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, [
        'deriveBits',
      ]);
      await subtle.deriveBits({ name: 'ECDH', public: kp.publicKey }, kp.privateKey, 256);
      return {
        label: 'ECDH P-256',
        genKey: () =>
          subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']),
        derive: (priv, pub) => subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256),
      };
    } catch {
      return {
        label: 'unavailable',
        genKey: async () => {
          throw new Error('WebCrypto ECDH unavailable');
        },
        derive: async () => new ArrayBuffer(0),
      };
    }
  }
}

export interface RunDeviceBenchmarkOptions {
  /** Total time budget in ms (capped at 2000 ms). */
  budgetMs?: number;
  /** Number of timed samples per operation (default 5). */
  samples?: number;
  signal?: AbortSignal;
}

/**
 * Lazy-loads `@noble/post-quantum` and benchmarks ML-KEM-768 and ML-DSA-65
 * against native WebCrypto X25519 / ECDH P-256 and ECDSA P-256 within <= 2 s.
 */
export async function runDeviceBenchmark(
  options: RunDeviceBenchmarkOptions = {},
): Promise<DeviceBenchResult> {
  const budgetMs = Math.min(DEFAULT_BENCH_BUDGET_MS, Math.max(250, options.budgetMs ?? DEFAULT_BENCH_BUDGET_MS));
  const maxSamples = Math.max(1, Math.min(11, options.samples ?? 5));
  const start = nowMs();
  const deadline = start + budgetMs;
  const device = classifyDeviceClass();
  const subtle = typeof crypto !== 'undefined' ? crypto.subtle : undefined;

  // Dynamic import keeps @noble/post-quantum out of the main application bundle.
  const [{ ml_kem768 }, { ml_dsa65 }] = await Promise.all([
    import('@noble/post-quantum/ml-kem.js'),
    import('@noble/post-quantum/ml-dsa.js'),
  ]);

  let abortedEarly = false;
  const metrics: BenchmarkMetric[] = [];
  const makeRatio = (pq: number | null, cl: number | null): number | null => {
    if (pq === null || cl === null || cl <= 0) return null;
    return Math.round((pq / cl) * 10) / 10;
  };

  // --- 1. Key Exchange: ML-KEM-768 vs X25519 (fallback ECDH P-256) ---
  const classicalKem = await detectClassicalKem(subtle);
  const kemKeys = ml_kem768.keygen();
  const kemEnc = ml_kem768.encapsulate(kemKeys.publicKey);

  let classicalKpA: CryptoKeyPair | null = null;
  let classicalKpB: CryptoKeyPair | null = null;
  if (classicalKem.label !== 'unavailable' && nowMs() < deadline) {
    classicalKpA = await classicalKem.genKey();
    classicalKpB = await classicalKem.genKey();
  }

  const kemKeygenPq = await measureMedianAsync(() => {
    ml_kem768.keygen();
  }, maxSamples, deadline, options.signal);
  if (kemKeygenPq.timedOut) abortedEarly = true;

  const kemKeygenCl =
    !abortedEarly && classicalKem.label !== 'unavailable'
      ? await measureMedianAsync(async () => {
          await classicalKem.genKey();
        }, maxSamples, deadline, options.signal)
      : { medianMs: null, samples: 0, timedOut: abortedEarly };
  if (kemKeygenCl.timedOut) abortedEarly = true;

  metrics.push({
    id: 'kem-keygen',
    group: 'kem',
    operation: 'Key generation',
    pqAlgorithm: 'ML-KEM-768',
    pqMedianMs: kemKeygenPq.medianMs,
    classicalAlgorithm: classicalKem.label,
    classicalMedianMs: kemKeygenCl.medianMs,
    samples: Math.min(kemKeygenPq.samples, kemKeygenCl.samples || kemKeygenPq.samples),
    ratio: makeRatio(kemKeygenPq.medianMs, kemKeygenCl.medianMs),
  });

  const kemEncapsPq = !abortedEarly
    ? await measureMedianAsync(() => {
        ml_kem768.encapsulate(kemKeys.publicKey);
      }, maxSamples, deadline, options.signal)
    : { medianMs: null, samples: 0, timedOut: true };
  if (kemEncapsPq.timedOut) abortedEarly = true;

  const kemDeriveCl =
    !abortedEarly && classicalKem.label !== 'unavailable' && classicalKpA && classicalKpB
      ? await measureMedianAsync(async () => {
          await classicalKem.derive(classicalKpA!.privateKey, classicalKpB!.publicKey);
        }, maxSamples, deadline, options.signal)
      : { medianMs: null, samples: 0, timedOut: abortedEarly };
  if (kemDeriveCl.timedOut) abortedEarly = true;

  metrics.push({
    id: 'kem-encaps',
    group: 'kem',
    operation: 'Encapsulate / Derive',
    pqAlgorithm: 'ML-KEM-768',
    pqMedianMs: kemEncapsPq.medianMs,
    classicalAlgorithm: classicalKem.label,
    classicalMedianMs: kemDeriveCl.medianMs,
    samples: kemEncapsPq.samples,
    ratio: makeRatio(kemEncapsPq.medianMs, kemDeriveCl.medianMs),
  });

  const kemDecapsPq = !abortedEarly
    ? await measureMedianAsync(() => {
        ml_kem768.decapsulate(kemEnc.cipherText, kemKeys.secretKey);
      }, maxSamples, deadline, options.signal)
    : { medianMs: null, samples: 0, timedOut: true };
  if (kemDecapsPq.timedOut) abortedEarly = true;

  metrics.push({
    id: 'kem-decaps',
    group: 'kem',
    operation: 'Decapsulate / Derive',
    pqAlgorithm: 'ML-KEM-768',
    pqMedianMs: kemDecapsPq.medianMs,
    classicalAlgorithm: classicalKem.label,
    classicalMedianMs: kemDeriveCl.medianMs,
    samples: kemDecapsPq.samples,
    ratio: makeRatio(kemDecapsPq.medianMs, kemDeriveCl.medianMs),
  });

  // --- 2. Digital Signatures: ML-DSA-65 vs ECDSA P-256 ---
  let sigClassicalBaseline: 'ECDSA P-256' | 'unavailable' = 'unavailable';
  const msg = new TextEncoder().encode('quantafeed-pqc-device-benchmark-2026');

  if (!abortedEarly && nowMs() < deadline) {
    const dsaKeys = ml_dsa65.keygen();
    const dsaSig = ml_dsa65.sign(msg, dsaKeys.secretKey);

    let ecdsaKp: CryptoKeyPair | null = null;
    let ecdsaSig: ArrayBuffer | null = null;
    if (subtle) {
      try {
        ecdsaKp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
          'sign',
          'verify',
        ]);
        ecdsaSig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, ecdsaKp.privateKey, msg);
        sigClassicalBaseline = 'ECDSA P-256';
      } catch {
        sigClassicalBaseline = 'unavailable';
      }
    }

    const dsaSignPq = await measureMedianAsync(() => {
      ml_dsa65.sign(msg, dsaKeys.secretKey);
    }, Math.min(3, maxSamples), deadline, options.signal);
    if (dsaSignPq.timedOut) abortedEarly = true;

    const ecdsaSignCl =
      !abortedEarly && subtle && ecdsaKp
        ? await measureMedianAsync(async () => {
            await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, ecdsaKp!.privateKey, msg);
          }, maxSamples, deadline, options.signal)
        : { medianMs: null, samples: 0, timedOut: abortedEarly };
    if (ecdsaSignCl.timedOut) abortedEarly = true;

    metrics.push({
      id: 'sig-sign',
      group: 'sig',
      operation: 'Sign message',
      pqAlgorithm: 'ML-DSA-65',
      pqMedianMs: dsaSignPq.medianMs,
      classicalAlgorithm: sigClassicalBaseline,
      classicalMedianMs: ecdsaSignCl.medianMs,
      samples: dsaSignPq.samples,
      ratio: makeRatio(dsaSignPq.medianMs, ecdsaSignCl.medianMs),
    });

    const dsaVerifyPq = !abortedEarly
      ? await measureMedianAsync(() => {
          ml_dsa65.verify(dsaSig, msg, dsaKeys.publicKey);
        }, Math.min(3, maxSamples), deadline, options.signal)
      : { medianMs: null, samples: 0, timedOut: true };
    if (dsaVerifyPq.timedOut) abortedEarly = true;

    const ecdsaVerifyCl =
      !abortedEarly && subtle && ecdsaKp && ecdsaSig
        ? await measureMedianAsync(async () => {
            await subtle.verify(
              { name: 'ECDSA', hash: 'SHA-256' },
              ecdsaKp!.publicKey,
              ecdsaSig!,
              msg,
            );
          }, maxSamples, deadline, options.signal)
        : { medianMs: null, samples: 0, timedOut: abortedEarly };
    if (ecdsaVerifyCl.timedOut) abortedEarly = true;

    metrics.push({
      id: 'sig-verify',
      group: 'sig',
      operation: 'Verify signature',
      pqAlgorithm: 'ML-DSA-65',
      pqMedianMs: dsaVerifyPq.medianMs,
      classicalAlgorithm: sigClassicalBaseline,
      classicalMedianMs: ecdsaVerifyCl.medianMs,
      samples: dsaVerifyPq.samples,
      ratio: makeRatio(dsaVerifyPq.medianMs, ecdsaVerifyCl.medianMs),
    });
  }

  return {
    ranAt: new Date().toISOString(),
    device,
    totalElapsedMs: Math.round((nowMs() - start) * 10) / 10,
    budgetMs,
    abortedEarly,
    kemClassicalBaseline: classicalKem.label,
    sigClassicalBaseline,
    metrics,
  };
}
