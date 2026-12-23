/**
 * Local concurrency + per-target RPS limiter with exponential backoff.
 * Mirrors A.I.G's Semaphore(4) protection so the desktop workbench never
 * overwhelms a target Agent or LLM endpoint.
 */
export interface RateLimiterConfig {
  maxConcurrent: number;
  maxTargetRps: number;
}

export interface RetryOptions {
  retries?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  isRetryable?: (error: unknown) => boolean;
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

const TRANSIENT = /(429|500|502|503|504|ECONNRESET|ETIMEDOUT|ECONNREFUSED|timeout|temporarily)/i;

export class RateLimiter {
  private active = 0;
  private hits = new Map<string, number[]>();
  private config: RateLimiterConfig;

  constructor(config: RateLimiterConfig) {
    this.config = {
      maxConcurrent: Math.max(1, config.maxConcurrent),
      maxTargetRps: Math.max(1, config.maxTargetRps),
    };
  }

  get stats(): { active: number; maxConcurrent: number; maxTargetRps: number } {
    return { active: this.active, ...this.config };
  }

  /** Acquire a global slot and a per-target RPS token; returns a release function. */
  async acquire(target: string, isCancelled: () => boolean = () => false): Promise<(() => void) | null> {
    const key = target || 'default';
    while (!isCancelled()) {
      if (this.active < this.config.maxConcurrent) {
        const now = Date.now();
        const recent = (this.hits.get(key) ?? []).filter((t) => now - t < 1000);
        if (recent.length < this.config.maxTargetRps) {
          recent.push(now);
          this.hits.set(key, recent);
          this.active += 1;
          let released = false;
          return () => {
            if (released) return;
            released = true;
            this.active = Math.max(0, this.active - 1);
          };
        }
      }
      await sleep(40);
    }
    return null;
  }

  /** Retry transient failures with exponential backoff + jitter. */
  async withRetry<T>(fn: () => Promise<T>, options: RetryOptions = {}): Promise<T> {
    const retries = options.retries ?? 2;
    const base = options.baseDelayMs ?? 400;
    const max = options.maxDelayMs ?? 4000;
    const isRetryable = options.isRetryable ?? ((e: unknown) => TRANSIENT.test(String(e)));
    let lastError: unknown;
    for (let attempt = 0; attempt <= retries; attempt++) {
      try {
        return await fn();
      } catch (e) {
        lastError = e;
        if (attempt === retries || !isRetryable(e)) break;
        const delay = Math.min(max, base * 2 ** attempt) + Math.floor(Math.random() * 120);
        await sleep(delay);
      }
    }
    throw lastError;
  }
}
