/**
 * Sliding-window in-memory rate limiter with automatic stale-entry cleanup.
 * Protects short-code retrieval against brute-force enumeration and creation against spam.
 */

export interface RateLimitConfig {
  windowMs: number;
  maxRequests: number;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetAtMs: number;
  retryAfterSeconds: number;
}

interface BucketEntry {
  timestamps: number[];
}

class SlidingWindowRateLimiter {
  private buckets = new Map<string, BucketEntry>();
  private lastCleanup = Date.now();

  public check(
    key: string,
    config: RateLimitConfig,
    nowMs: number = Date.now()
  ): RateLimitResult {
    this.maybeCleanup(nowMs, config.windowMs);

    const windowStart = nowMs - config.windowMs;
    const entry = this.buckets.get(key) ?? { timestamps: [] };

    entry.timestamps = entry.timestamps.filter((ts) => ts > windowStart);

    if (entry.timestamps.length >= config.maxRequests) {
      const oldestInWindow = entry.timestamps[0] ?? nowMs;
      const resetAtMs = oldestInWindow + config.windowMs;
      const retryAfterSeconds = Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000));
      this.buckets.set(key, entry);
      return {
        allowed: false,
        remaining: 0,
        resetAtMs,
        retryAfterSeconds,
      };
    }

    entry.timestamps.push(nowMs);
    this.buckets.set(key, entry);

    const resetAtMs = (entry.timestamps[0] ?? nowMs) + config.windowMs;
    return {
      allowed: true,
      remaining: Math.max(0, config.maxRequests - entry.timestamps.length),
      resetAtMs,
      retryAfterSeconds: 0,
    };
  }

  public resetAll(): void {
    this.buckets.clear();
  }

  private maybeCleanup(nowMs: number, maxWindowMs: number): void {
    if (nowMs - this.lastCleanup < 60_000) return;
    this.lastCleanup = nowMs;
    const cutoff = nowMs - Math.max(maxWindowMs, 300_000);
    for (const [key, entry] of this.buckets.entries()) {
      const latest = entry.timestamps[entry.timestamps.length - 1] ?? 0;
      if (latest <= cutoff) {
        this.buckets.delete(key);
      }
    }
  }
}

export const globalRateLimiter = new SlidingWindowRateLimiter();

export const RATE_LIMIT_PROFILES = {
  // Code lookup: max 30 retrieval attempts per minute per IP
  CODE_LOOKUP: {
    windowMs: 60_000,
    maxRequests: 30,
  },
  // Failed code guess penalty: max 10 misses per minute per IP (anti-enumeration)
  FAILED_CODE_MISS: {
    windowMs: 60_000,
    maxRequests: 10,
  },
  // Creation: max 25 transfers created per minute per IP
  CREATE_TRANSFER: {
    windowMs: 60_000,
    maxRequests: 25,
  },
  // Mutation: max 40 updates/deletes per minute per IP
  MUTATE_TRANSFER: {
    windowMs: 60_000,
    maxRequests: 40,
  },
} as const;
