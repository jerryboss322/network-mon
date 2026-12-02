import { describe, expect, it, vi } from "vitest";
import { QueryCache } from "@/lib/query";

describe("QueryCache", () => {
  it("stores and reads values with parameterised keys", () => {
    const cache = new QueryCache(1000);
    cache.set("alerts", ["a"], {status: "firing"});
    expect(cache.get<string[]>("alerts", {status: "firing"}).value).toEqual(["a"]);
    expect(cache.get<string[]>("alerts", {status: "resolved"}).value).toBeNull();
    expect(cache.size).toBe(1);
  });

  it("marks expired entries stale", () => {
    vi.useFakeTimers();
    const cache = new QueryCache(100);
    cache.set("devices", 1);
    expect(cache.get<number>("devices").fresh).toBe(true);
    vi.advanceTimersByTime(101);
    const read = cache.get<number>("devices");
    expect(read.value).toBe(1);
    expect(read.stale).toBe(true);
    vi.useRealTimers();
  });

  it("returns fresh values without fetching", async () => {
    const cache = new QueryCache(10_000);
    cache.set("sites", ["s1"]);
    const fetcher = vi.fn(async () => ["fresh"]);
    await expect(cache.staleWhileRevalidate("sites", fetcher)).resolves.toEqual(["s1"]);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("deduplicates concurrent requests for the same key", async () => {
    const cache = new QueryCache(10_000);
    const fetcher = vi.fn(async () => {
      await Promise.resolve();
      return 42;
    });
    const [a, b] = await Promise.all([
      cache.staleWhileRevalidate("stats", fetcher),
      cache.staleWhileRevalidate("stats", fetcher),
    ]);
    expect(a).toBe(42);
    expect(b).toBe(42);
    expect(fetcher).toHaveBeenCalledOnce();
  });

  it("serves stale data and refreshes in the background", async () => {
    vi.useFakeTimers();
    const cache = new QueryCache(50);
    cache.set("metrics", "old");
    vi.advanceTimersByTime(51);
    const fetcher = vi.fn(async () => "new");
    const first = await cache.staleWhileRevalidate("metrics", fetcher);
    expect(first).toBe("old");
    await Promise.resolve();
    await Promise.resolve();
    expect(cache.get<string>("metrics").value).toBe("new");
    vi.useRealTimers();
  });

  it("invalidates a namespace and the entire cache", () => {
    const cache = new QueryCache();
    cache.set("alerts", 1, {page: 1});
    cache.set("alerts", 2, {page: 2});
    cache.set("devices", 3);
    expect(cache.invalidate("alerts")).toBe(2);
    expect(cache.get<number>("alerts", {page: 1}).value).toBeNull();
    expect(cache.get<number>("devices").value).toBe(3);
    expect(cache.invalidate()).toBe(1);
    expect(cache.size).toBe(0);
  });
});
