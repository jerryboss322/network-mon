/**
 * Tiny in-memory query cache with TTL expiry and stale-while-revalidate reads.
 *
 * The console performs many independent reads against the same endpoints. This
 * cache keeps the last good value visible while a refresh is in flight, so
 * navigation between views does not flash empty states. It is deliberately
 * synchronous and dependency-free; persistence is not required for the SPA.
 */

export interface CacheEntry<T> {
  value: T;
  storedAt: number;
  expiresAt: number;
}

export interface CacheRead<T> {
  value: T | null;
  fresh: boolean;
  stale: boolean;
}

/** Key/value cache with TTL and per-key invalidation. */
export class QueryCache {
  private readonly entries = new Map<string, CacheEntry<unknown>>();
  private readonly inFlight = new Map<string, Promise<unknown>>();

  constructor(private readonly defaultTtlMs = 30_000) {}

  /** Number of cached keys, including stale entries. */
  get size(): number {
    return this.entries.size;
  }

  private key(namespace: string, params: Record<string, unknown> = {}): string {
    const suffix = Object.keys(params)
      .sort()
      .map((name) => `${name}=${String(params[name] ?? "")}`)
      .join("&");
    return suffix ? `${namespace}?${suffix}` : namespace;
  }

  /** Store a value under a namespace and optional parameter set. */
  set<T>(
    namespace: string,
    value: T,
    params: Record<string, unknown> = {},
    ttlMs = this.defaultTtlMs,
  ): void {
    const now = Date.now();
    this.entries.set(this.key(namespace, params), {
      value,
      storedAt: now,
      expiresAt: now + Math.max(0, ttlMs),
    });
  }

  /** Read a value, reporting whether it is still fresh. */
  get<T>(
    namespace: string,
    params: Record<string, unknown> = {},
  ): CacheRead<T> {
    const entry = this.entries.get(this.key(namespace, params)) as
      | CacheEntry<T>
      | undefined;
    if (!entry) return {value: null, fresh: false, stale: false};
    const stale = entry.expiresAt <= Date.now();
    return {value: entry.value, fresh: !stale, stale};
  }

  /** Return a cached value immediately and refresh it in the background when stale. */
  async staleWhileRevalidate<T>(
    namespace: string,
    fetcher: () => Promise<T>,
    params: Record<string, unknown> = {},
  ): Promise<T> {
    const cached = this.get<T>(namespace, params);
    const key = this.key(namespace, params);
    const pending = this.inFlight.get(key) as Promise<T> | undefined;
    if (pending) return pending;
    if (cached.fresh && cached.value !== null) return cached.value;

    const request = fetcher()
      .then((value) => {
        this.set(namespace, value, params);
        return value;
      })
      .finally(() => {
        this.inFlight.delete(key);
      });
    this.inFlight.set(key, request);
    if (cached.value !== null && cached.stale) {
      void request.catch(() => undefined);
      return cached.value;
    }
    return request;
  }

  /** Drop one key, all keys under a namespace, or the whole cache. */
  invalidate(namespace?: string, params: Record<string, unknown> = {}): number {
    if (!namespace) {
      const count = this.entries.size;
      this.entries.clear();
      return count;
    }
    const prefix = this.key(namespace, params);
    let removed = 0;
    for (const key of this.entries.keys()) {
      if (key === prefix || key.startsWith(`${prefix}?`) || key.startsWith(`${namespace}?`)) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }
}

export const queryCache = new QueryCache();
