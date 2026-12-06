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
  pqBelowResolution?: boolean;
  classicalAlgorithm: string;
  classicalMedianMs: number | null;
  classicalBelowResolution?: boolean;
  samples: number;
  batchSize?: number;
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
export const MIN_BATCH_ELAPSED_MS = 12;
export const MAX_BATCH_SIZE = 512;
export const MIN_RESOLVABLE_BATCH_MS = 0.5;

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
  } else if (cores !== null && cores >= 8 && (memoryGb === null || memoryGb >= 8)) {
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
  return Math.round(raw * 1000) / 1000;
}

export function formatBenchMs(ms: number | null, belowResolution?: boolean): string {
  if (belowResolution) return '< 0.1 ms';
  if (ms === null) return '—';
  if (ms < 0.01) return '< 0.01 ms';
  if (ms < 1) return `${ms.toFixed(3)} ms`;
  return `${ms.toFixed(2)} ms`;
}

function defaultNowMs(): number {
  return typeof performance !== 'undefined' ? performance.now() : Date.now();
}

function defaultYieldToMain(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

export interface BatchedMeasurementResult {
  medianMs: number | null;
  belowResolution: boolean;
  samples: number;
  batchSize: number;
  timedOut: boolean;
}

/**
 * Measures per-operation median duration accurately even under coarsened
 * browser timers (0.1 ms without COOP/COEP) by calibrating an iteration batch
 * to span >= 12 ms, dividing by batch size, and yielding to the event loop
 * between batches so the main thread stays responsive.
 */
export async function measureBatchedMedianAsync(
  fn: () => Promise<void> | void,
  maxBatches: number,
  deadlineMs: number,
  signal?: AbortSignal,
  deps?: { nowFn?: () => number; yieldFn?: () => Promise<void> },
): Promise<BatchedMeasurementResult> {
  const nowFn = deps?.nowFn ?? defaultNowMs;
  const yieldFn = deps?.yieldFn ?? defaultYieldToMain;

  if (signal?.aborted || nowFn() >= deadlineMs) {
    return { medianMs: null, belowResolution: false, samples: 0, batchSize: 1, timedOut: true };
  }

  // 1 warmup iteration + yield to keep the UI responsive
  await fn();
  await yieldFn();
  if (signal?.aborted || nowFn() >= deadlineMs) {
    return { medianMs: null, belowResolution: false, samples: 0, batchSize: 1, timedOut: true };
  }

  const runBatch = async (n: number): Promise<number> => {
    const t0 = nowFn();
    for (let j = 0; j < n; j++) {
      await fn();
    }
    return Math.max(0, nowFn() - t0);
  };

  // Adaptive batch calibration: grow batchSize until one batch spans >= MIN_BATCH_ELAPSED_MS
  let batchSize = 1;
  let calibratedSampleMs: number | null = null;
  let belowResolution = false;

  while (true) {
    if (signal?.aborted || nowFn() >= deadlineMs) {
      return { medianMs: null, belowResolution: false, samples: 0, batchSize, timedOut: true };
    }
    const elapsed = await runBatch(batchSize);
    if (elapsed >= MIN_BATCH_ELAPSED_MS) {
      calibratedSampleMs = elapsed / batchSize;
      break;
    }
    if (batchSize >= MAX_BATCH_SIZE) {
      if (elapsed < MIN_RESOLVABLE_BATCH_MS) {
        belowResolution = true;
      } else {
        calibratedSampleMs = elapsed / batchSize;
      }
      break;
    }
    const factor = elapsed > 0.2 ? Math.min(8, Math.max(2, Math.ceil(MIN_BATCH_ELAPSED_MS / elapsed))) : 4;
    const nextSize = Math.min(MAX_BATCH_SIZE, batchSize * factor);
    batchSize = nextSize > batchSize ? nextSize : MAX_BATCH_SIZE;
    await yieldFn();
  }

  if (belowResolution) {
    return {
      medianMs: null,
      belowResolution: true,
      samples: 1,
      batchSize,
      timedOut: false,
    };
  }

  const perOpSamples: number[] = calibratedSampleMs !== null ? [calibratedSampleMs] : [];
  for (let i = perOpSamples.length; i < maxBatches; i++) {
    await yieldFn();
    if (signal?.aborted || nowFn() >= deadlineMs) {
      return {
        medianMs: median(perOpSamples),
        belowResolution: false,
        samples: perOpSamples.length,
        batchSize,
        timedOut: true,
      };
    }
    const elapsed = await runBatch(batchSize);
    if (elapsed >= MIN_RESOLVABLE_BATCH_MS) {
      perOpSamples.push(elapsed / batchSize);
    }
  }

  if (perOpSamples.length === 0) {
    return {
      medianMs: null,
      belowResolution: true,
      samples: 0,
      batchSize,
      timedOut: false,
    };
  }

  return {
    medianMs: median(perOpSamples),
    belowResolution: false,
    samples: perOpSamples.length,
    batchSize,
    timedOut: false,
  };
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
  /** Number of timed batches per operation (default 3). */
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
  const budgetMs = Math.min(
    DEFAULT_BENCH_BUDGET_MS,
    Math.max(250, options.budgetMs ?? DEFAULT_BENCH_BUDGET_MS),
  );
  const maxBatches = Math.max(1, Math.min(7, options.samples ?? 3));
  const start = defaultNowMs();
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
  const makeRatio = (
    pq: BatchedMeasurementResult,
    cl: BatchedMeasurementResult,
  ): number | null => {
    if (
      pq.belowResolution ||
      cl.belowResolution ||
      pq.medianMs === null ||
      cl.medianMs === null ||
      cl.medianMs <= 0
    ) {
      return null;
    }
    return Math.round((pq.medianMs / cl.medianMs) * 10) / 10;
  };
  const emptyRes = (timedOut: boolean): BatchedMeasurementResult => ({
    medianMs: null,
    belowResolution: false,
    samples: 0,
    batchSize: 1,
    timedOut,
  });

  // --- 1. Key Exchange: ML-KEM-768 vs X25519 (fallback ECDH P-256) ---
  const classicalKem = await detectClassicalKem(subtle);
  const kemKeys = ml_kem768.keygen();
  const kemEnc = ml_kem768.encapsulate(kemKeys.publicKey);

  let classicalKpA: CryptoKeyPair | null = null;
  let classicalKpB: CryptoKeyPair | null = null;
  if (classicalKem.label !== 'unavailable' && defaultNowMs() < deadline) {
    classicalKpA = await classicalKem.genKey();
    classicalKpB = await classicalKem.genKey();
  }

  const kemKeygenPq = await measureBatchedMedianAsync(
    () => {
      ml_kem768.keygen();
    },
    maxBatches,
    deadline,
    options.signal,
  );
  if (kemKeygenPq.timedOut) abortedEarly = true;

  const kemKeygenCl =
    !abortedEarly && classicalKem.label !== 'unavailable'
      ? await measureBatchedMedianAsync(
          async () => {
            await classicalKem.genKey();
          },
          maxBatches,
          deadline,
          options.signal,
        )
      : emptyRes(abortedEarly);
  if (kemKeygenCl.timedOut) abortedEarly = true;

  metrics.push({
    id: 'kem-keygen',
    group: 'kem',
    operation: 'Key generation',
    pqAlgorithm: 'ML-KEM-768',
    pqMedianMs: kemKeygenPq.medianMs,
    pqBelowResolution: kemKeygenPq.belowResolution,
    classicalAlgorithm: classicalKem.label,
    classicalMedianMs: kemKeygenCl.medianMs,
    classicalBelowResolution: kemKeygenCl.belowResolution,
    samples: kemKeygenPq.samples,
    batchSize: kemKeygenPq.batchSize,
    ratio: makeRatio(kemKeygenPq, kemKeygenCl),
  });

  const kemEncapsPq = !abortedEarly
    ? await measureBatchedMedianAsync(
        () => {
          ml_kem768.encapsulate(kemKeys.publicKey);
        },
        maxBatches,
        deadline,
        options.signal,
      )
    : emptyRes(true);
  if (kemEncapsPq.timedOut) abortedEarly = true;

  const kemDeriveCl =
    !abortedEarly && classicalKem.label !== 'unavailable' && classicalKpA && classicalKpB
      ? await measureBatchedMedianAsync(
          async () => {
            await classicalKem.derive(classicalKpA!.privateKey, classicalKpB!.publicKey);
          },
          maxBatches,
          deadline,
          options.signal,
        )
      : emptyRes(abortedEarly);
  if (kemDeriveCl.timedOut) abortedEarly = true;

  metrics.push({
    id: 'kem-encaps',
    group: 'kem',
    operation: 'Encapsulate / Derive',
    pqAlgorithm: 'ML-KEM-768',
    pqMedianMs: kemEncapsPq.medianMs,
    pqBelowResolution: kemEncapsPq.belowResolution,
    classicalAlgorithm: classicalKem.label,
    classicalMedianMs: kemDeriveCl.medianMs,
    classicalBelowResolution: kemDeriveCl.belowResolution,
    samples: kemEncapsPq.samples,
    batchSize: kemEncapsPq.batchSize,
    ratio: makeRatio(kemEncapsPq, kemDeriveCl),
  });

  const kemDecapsPq = !abortedEarly
    ? await measureBatchedMedianAsync(
        () => {
          ml_kem768.decapsulate(kemEnc.cipherText, kemKeys.secretKey);
        },
        maxBatches,
        deadline,
        options.signal,
      )
    : emptyRes(true);
  if (kemDecapsPq.timedOut) abortedEarly = true;

  metrics.push({
    id: 'kem-decaps',
    group: 'kem',
    operation: 'Decapsulate / Derive',
    pqAlgorithm: 'ML-KEM-768',
    pqMedianMs: kemDecapsPq.medianMs,
    pqBelowResolution: kemDecapsPq.belowResolution,
    classicalAlgorithm: classicalKem.label,
    classicalMedianMs: kemDeriveCl.medianMs,
    classicalBelowResolution: kemDeriveCl.belowResolution,
    samples: kemDecapsPq.samples,
    batchSize: kemDecapsPq.batchSize,
    ratio: makeRatio(kemDecapsPq, kemDeriveCl),
  });

  // --- 2. Digital Signatures: ML-DSA-65 vs ECDSA P-256 ---
  let sigClassicalBaseline: 'ECDSA P-256' | 'unavailable' = 'unavailable';
  const msg = new TextEncoder().encode('quantafeed-pqc-device-benchmark-2026');

  if (!abortedEarly && defaultNowMs() < deadline) {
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

    const dsaSignPq = await measureBatchedMedianAsync(
      () => {
        ml_dsa65.sign(msg, dsaKeys.secretKey);
      },
      maxBatches,
      deadline,
      options.signal,
    );
    if (dsaSignPq.timedOut) abortedEarly = true;

    const ecdsaSignCl =
      !abortedEarly && subtle && ecdsaKp
        ? await measureBatchedMedianAsync(
            async () => {
              await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, ecdsaKp!.privateKey, msg);
            },
            maxBatches,
            deadline,
            options.signal,
          )
        : emptyRes(abortedEarly);
    if (ecdsaSignCl.timedOut) abortedEarly = true;

    metrics.push({
      id: 'sig-sign',
      group: 'sig',
      operation: 'Sign message',
      pqAlgorithm: 'ML-DSA-65',
      pqMedianMs: dsaSignPq.medianMs,
      pqBelowResolution: dsaSignPq.belowResolution,
      classicalAlgorithm: sigClassicalBaseline,
      classicalMedianMs: ecdsaSignCl.medianMs,
      classicalBelowResolution: ecdsaSignCl.belowResolution,
      samples: dsaSignPq.samples,
      batchSize: dsaSignPq.batchSize,
      ratio: makeRatio(dsaSignPq, ecdsaSignCl),
    });

    const dsaVerifyPq = !abortedEarly
      ? await measureBatchedMedianAsync(
          () => {
            ml_dsa65.verify(dsaSig, msg, dsaKeys.publicKey);
          },
          maxBatches,
          deadline,
          options.signal,
        )
      : emptyRes(true);
    if (dsaVerifyPq.timedOut) abortedEarly = true;

    const ecdsaVerifyCl =
      !abortedEarly && subtle && ecdsaKp && ecdsaSig
        ? await measureBatchedMedianAsync(
            async () => {
              await subtle.verify(
                { name: 'ECDSA', hash: 'SHA-256' },
                ecdsaKp!.publicKey,
                ecdsaSig!,
                msg,
              );
            },
            maxBatches,
            deadline,
            options.signal,
          )
        : emptyRes(abortedEarly);
    if (ecdsaVerifyCl.timedOut) abortedEarly = true;

    metrics.push({
      id: 'sig-verify',
      group: 'sig',
      operation: 'Verify signature',
      pqAlgorithm: 'ML-DSA-65',
      pqMedianMs: dsaVerifyPq.medianMs,
      pqBelowResolution: dsaVerifyPq.belowResolution,
      classicalAlgorithm: sigClassicalBaseline,
      classicalMedianMs: ecdsaVerifyCl.medianMs,
      classicalBelowResolution: ecdsaVerifyCl.belowResolution,
      samples: dsaVerifyPq.samples,
      batchSize: dsaVerifyPq.batchSize,
      ratio: makeRatio(dsaVerifyPq, ecdsaVerifyCl),
    });
  }

  return {
    ranAt: new Date().toISOString(),
    device,
    totalElapsedMs: Math.round((defaultNowMs() - start) * 10) / 10,
    budgetMs,
    abortedEarly,
    kemClassicalBaseline: classicalKem.label,
    sigClassicalBaseline,
    metrics,
  };
}
