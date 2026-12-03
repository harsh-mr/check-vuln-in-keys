import type { Context, MiddlewareHandler } from 'hono';

export interface RateLimitConfig {
  /** Maximum burst / requests per window. */
  maxTokens: number;
  /** Window duration in milliseconds (default 60_000 = 1 minute). */
  windowMs?: number;
  /** Optional predicate to skip rate limiting for a given request (e.g. demo=1). */
  skip?: (c: Context) => boolean;
}

interface BucketState {
  tokens: number;
  lastRefill: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSec: number;
}

export class TokenBucketLimiter {
  private readonly maxTokens: number;
  private readonly windowMs: number;
  private readonly refillPerMs: number;
  private readonly buckets = new Map<string, BucketState>();
  private readonly maxTrackedIps = 5000;

  constructor(maxTokens: number, windowMs = 60_000) {
    this.maxTokens = Math.max(1, maxTokens);
    this.windowMs = Math.max(1000, windowMs);
    this.refillPerMs = this.maxTokens / this.windowMs;
  }

  consume(key: string, now = Date.now()): RateLimitDecision {
    if (this.buckets.size >= this.maxTrackedIps && !this.buckets.has(key)) {
      this.prune(now);
    }

    let state = this.buckets.get(key);
    if (!state) {
      state = { tokens: this.maxTokens, lastRefill: now };
      this.buckets.set(key, state);
    } else {
      const elapsed = Math.max(0, now - state.lastRefill);
      state.tokens = Math.min(this.maxTokens, state.tokens + elapsed * this.refillPerMs);
      state.lastRefill = now;
    }

    if (state.tokens >= 1) {
      state.tokens -= 1;
      return {
        allowed: true,
        limit: this.maxTokens,
        remaining: Math.floor(state.tokens),
        retryAfterSec: 0,
      };
    }

    const missing = 1 - state.tokens;
    const retryAfterSec = Math.max(1, Math.ceil(missing / this.refillPerMs / 1000));
    return {
      allowed: false,
      limit: this.maxTokens,
      remaining: 0,
      retryAfterSec,
    };
  }

  private prune(now: number): void {
    const staleThreshold = this.windowMs * 2;
    for (const [ip, state] of this.buckets) {
      if (now - state.lastRefill > staleThreshold) {
        this.buckets.delete(ip);
      }
    }
    if (this.buckets.size >= this.maxTrackedIps) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== undefined) {
        this.buckets.delete(oldestKey);
      }
    }
  }
}

export function extractClientIp(c: Context): string {
  const forwarded = c.req.header('x-forwarded-for');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) return first;
  }
  const realIp = c.req.header('x-real-ip')?.trim();
  if (realIp) return realIp;

  const env = c.env as
    | { incoming?: { socket?: { remoteAddress?: string } } }
    | undefined;
  const remote = env?.incoming?.socket?.remoteAddress;
  if (remote) return remote;

  return '127.0.0.1';
}

export function createRateLimitMiddleware(
  config: RateLimitConfig,
  disabled = false,
): MiddlewareHandler {
  const limiter = new TokenBucketLimiter(config.maxTokens, config.windowMs ?? 60_000);

  return async (c, next) => {
    if (disabled || config.skip?.(c)) {
      await next();
      return;
    }

    const ip = extractClientIp(c);
    const decision = limiter.consume(ip);

    c.header('X-RateLimit-Limit', String(decision.limit));
    c.header('X-RateLimit-Remaining', String(decision.remaining));

    if (!decision.allowed) {
      c.header('Retry-After', String(decision.retryAfterSec));
      return c.json(
        {
          error: 'Rate limit exceeded. Please wait before retrying.',
          code: 'RATE_LIMITED',
          retryAfterSec: decision.retryAfterSec,
        },
        429,
      );
    }

    await next();
  };
}
