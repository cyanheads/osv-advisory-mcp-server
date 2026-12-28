/**
 * @fileoverview CISA Known Exploited Vulnerabilities (KEV) catalog client, cache, and CVE matcher.
 * Fetches the keyless CISA KEV JSON feed with a bounded per-request timeout, caches a detached
 * `Map<string, string>` in `BoundedCache` with 24-hour `If-Modified-Since` 304 revalidation and
 * singleflight coalescing, degrades upstream failures without blocking OSV results, and always
 * propagates caller `ctx.signal` cancellation.
 * @module services/osv-api/cisa-kev
 */

import { type Context, z } from '@cyanheads/mcp-ts-core';
import { McpError } from '@cyanheads/mcp-ts-core/errors';
import { BoundedCache, fetchWithTimeout, isRecord } from '@cyanheads/mcp-ts-core/utils';
import type { KnownExploitedMatch } from './types.js';

/** Official keyless CISA KEV JSON feed URL (CC0 1.0). */
export const CISA_KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

const CATALOG_CACHE_KEY = 'catalog';
const DEFAULT_KEV_TIMEOUT_MS = 8_000;
const DEFAULT_REFRESH_INTERVAL_MS = 24 * 60 * 60 * 1000;
const CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const CACHE_MAX_BYTES = 4 * 1024 * 1024;
const MAX_KEV_RESPONSE_BYTES = 16 * 1024 * 1024;

/** Narrow entry parser: accepts and strips extra CISA keys such as `forensicTriage`. */
const RawCisaKevEntrySchema = z.object({
  cveID: z.string().trim().min(1),
  dateAdded: z.string().trim().min(1),
});

const RawCisaKevCatalogSchema = z.object({
  vulnerabilities: z.array(RawCisaKevEntrySchema),
});

interface CachedKevCatalog {
  entries: Map<string, string>;
  fetchedAt: number;
  lastModified?: string;
}

interface InFlightRefresh {
  controller: AbortController;
  outcome: Promise<CachedKevCatalog>;
  waiters: number;
}

/** Advisory fields scanned for CISA KEV CVE candidates (`related` is deliberately excluded). */
export interface KevCandidateAdvisory {
  aliases?: readonly string[] | null | undefined;
  id: string;
  upstream?: readonly string[] | null | undefined;
}

/** Outcome of loading or reading the CISA KEV catalog. */
export type KevCatalogResult =
  { available: true; entries: ReadonlyMap<string, string> } | { available: false };

/** Construction options for {@link CisaKevClient}. */
export interface CisaKevClientOptions {
  /** Clock function in epoch ms (primarily for tests). Defaults to `() => Date.now()`. */
  now?: () => number;
  /** Age after which a cached catalog revalidates with `If-Modified-Since`. Defaults to 24 h. */
  refreshIntervalMs?: number;
  /** Per-fetch timeout in ms, kept well below OSV's 50 s operation deadline. Defaults to 8000. */
  timeoutMs?: number;
}

/** Options for a single {@link CisaKevClient.getCatalog} call. */
export interface GetKevCatalogOptions {
  /**
   * When true, serve a fresh cached catalog if present but do not start a network fetch on a miss
   * or stale entry (used when OSV has already exhausted its operation deadline).
   */
  skipFetch?: boolean;
}

function isCvePrefixed(value: string): boolean {
  return value.length >= 4 && value.slice(0, 4).toUpperCase() === 'CVE-';
}

/**
 * True when any advisory carries at least one `CVE-`-prefixed identifier (case-insensitive) in
 * `id`, `aliases`, or `upstream`. `related` is never scanned.
 */
export function hasCveCandidates(advisories: readonly KevCandidateAdvisory[]): boolean {
  for (const advisory of advisories) {
    if (isCvePrefixed(advisory.id)) return true;
    if (advisory.aliases?.some(isCvePrefixed)) return true;
    if (advisory.upstream?.some(isCvePrefixed)) return true;
  }
  return false;
}

/**
 * Match exact CVE IDs case-insensitively across `id` → `aliases` → `upstream` (never `related`),
 * deduplicated in field order with canonical uppercase `cveId`. Returns `undefined` when unmatched.
 */
export function matchKnownExploited(
  advisory: KevCandidateAdvisory,
  catalog: ReadonlyMap<string, string>,
): KnownExploitedMatch[] | undefined {
  const seen = new Set<string>();
  const matches: KnownExploitedMatch[] = [];
  const check = (candidate: string) => {
    if (!isCvePrefixed(candidate)) return;
    const cveId = candidate.toUpperCase();
    if (seen.has(cveId)) return;
    const dateAdded = catalog.get(cveId);
    if (dateAdded === undefined) return;
    seen.add(cveId);
    matches.push({ cveId, dateAdded });
  };
  check(advisory.id);
  for (const alias of advisory.aliases ?? []) check(alias);
  for (const upstreamId of advisory.upstream ?? []) check(upstreamId);
  return matches.length > 0 ? matches : undefined;
}

async function safeCancel(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<void> {
  try {
    await reader.cancel();
  } catch {
    // Best-effort teardown on timeout, abort, or size-cap cut.
  }
}

/**
 * Read a 200 KEV response body within a strict byte limit and remaining deadline, racing
 * `reader.read()` against abort signals so even synthetic stalled streams cannot hang.
 */
async function readResponseTextBounded(
  response: Response,
  remainingMs: number,
  loadSignal: AbortSignal,
): Promise<string> {
  loadSignal.throwIfAborted();
  const { body } = response;
  if (!body) return '';

  const readController = new AbortController();
  const readTimer = setTimeout(
    () => readController.abort(new DOMException('CISA KEV body read timed out.', 'TimeoutError')),
    Math.max(1, remainingMs),
  );
  const combinedSignal = AbortSignal.any([loadSignal, readController.signal]);
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let cancelled: Promise<void> | undefined;
  const cancelStream = () => {
    cancelled ??= safeCancel(reader);
  };
  const aborted = Promise.withResolvers<'aborted'>();
  const onAbort = () => {
    cancelStream();
    aborted.resolve('aborted');
  };
  combinedSignal.addEventListener('abort', onAbort, { once: true });

  try {
    if (combinedSignal.aborted) {
      cancelStream();
      throw combinedSignal.reason;
    }
    let totalBytes = 0;
    let text = '';
    while (true) {
      const next = await Promise.race([reader.read(), aborted.promise]);
      if (next === 'aborted' || combinedSignal.aborted) {
        throw combinedSignal.reason;
      }
      if (next.done) break;
      totalBytes += next.value.byteLength;
      if (totalBytes > MAX_KEV_RESPONSE_BYTES) {
        cancelStream();
        throw new Error(`CISA KEV response exceeded ${MAX_KEV_RESPONSE_BYTES} bytes.`);
      }
      text += decoder.decode(next.value, { stream: true });
    }
    text += decoder.decode();
    return text;
  } finally {
    clearTimeout(readTimer);
    combinedSignal.removeEventListener('abort', onAbort);
    if (cancelled) await cancelled;
    reader.releaseLock();
  }
}

function readHeaderValue(headers: unknown, key: string): string | undefined {
  if (!isRecord(headers)) return undefined;
  const value = headers[key];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

/** Isolated CISA KEV catalog fetcher and in-memory `BoundedCache` holder. */
export class CisaKevClient {
  private readonly cache: BoundedCache<CachedKevCatalog>;
  private readonly now: () => number;
  private readonly refreshIntervalMs: number;
  private readonly timeoutMs: number;
  private refreshInFlight: InFlightRefresh | undefined;

  constructor(options: CisaKevClientOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.refreshIntervalMs = options.refreshIntervalMs ?? DEFAULT_REFRESH_INTERVAL_MS;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_KEV_TIMEOUT_MS;
    this.cache = new BoundedCache<CachedKevCatalog>({
      name: 'cisa-kev',
      maxEntries: 1,
      maxBytes: CACHE_MAX_BYTES,
      ttlMs: CACHE_TTL_MS,
      now: this.now,
    });
  }

  /**
   * Return the cached CISA KEV map or load/revalidate it via singleflight coalescing.
   * Keeps the cached entry and its `lastModified` header intact across 24-hour revalidation so a
   * transient failure or caller abort never evicts `If-Modified-Since` state. Always propagates
   * caller `ctx.signal` aborts; degrades HTTP, timeout, network, and parse failures to
   * `{ available: false }` without caching the failure.
   */
  async getCatalog(ctx: Context, options?: GetKevCatalogOptions): Promise<KevCatalogResult> {
    ctx.signal.throwIfAborted();
    const held = this.cache.get(CATALOG_CACHE_KEY);
    if (held !== undefined && this.now() - held.fetchedAt < this.refreshIntervalMs) {
      return { available: true, entries: held.entries };
    }
    if (options?.skipFetch) {
      return { available: false };
    }

    const refresh =
      this.refreshInFlight ?? (held !== undefined ? this.startRefresh(held, ctx) : undefined);
    if (refresh !== undefined) {
      try {
        const refreshed = await this.awaitRefresh(refresh, ctx.signal);
        return { available: true, entries: refreshed.entries };
      } catch {
        ctx.signal.throwIfAborted();
        return { available: false };
      }
    }

    try {
      const loaded = await this.cache.getOrLoad(
        CATALOG_CACHE_KEY,
        (loadSignal) => this.fetchCatalog(undefined, ctx, loadSignal),
        { signal: ctx.signal },
      );
      return { available: true, entries: loaded.entries };
    } catch {
      ctx.signal.throwIfAborted();
      return { available: false };
    }
  }

  private startRefresh(held: CachedKevCatalog, ctx: Context): InFlightRefresh {
    const controller = new AbortController();
    const { promise, resolve } = Promise.withResolvers<CachedKevCatalog>();
    const refresh: InFlightRefresh = {
      controller,
      waiters: 0,
      outcome: promise.then(
        (refreshed) => {
          if (this.refreshInFlight === refresh) {
            this.cache.set(CATALOG_CACHE_KEY, refreshed);
            this.refreshInFlight = undefined;
          }
          return refreshed;
        },
        (error) => {
          if (this.refreshInFlight === refresh) {
            this.refreshInFlight = undefined;
          }
          throw error;
        },
      ),
    };
    this.refreshInFlight = refresh;
    resolve(this.fetchCatalog(held, ctx, controller.signal));
    return refresh;
  }

  private async awaitRefresh(
    refresh: InFlightRefresh,
    signal: AbortSignal,
  ): Promise<CachedKevCatalog> {
    const left = Promise.withResolvers<never>();
    const leave = () => {
      left.reject(signal.reason);
      refresh.waiters--;
      if (refresh.waiters > 0) return;
      if (this.refreshInFlight === refresh) {
        this.refreshInFlight = undefined;
      }
      refresh.controller.abort(signal.reason);
    };
    refresh.waiters++;
    signal.addEventListener('abort', leave, { once: true });
    try {
      return await Promise.race([refresh.outcome, left.promise]);
    } finally {
      signal.removeEventListener('abort', leave);
    }
  }

  private async fetchCatalog(
    stale: CachedKevCatalog | undefined,
    ctx: Context,
    loadSignal: AbortSignal,
  ): Promise<CachedKevCatalog> {
    loadSignal.throwIfAborted();
    const headers: Record<string, string> = { Accept: 'application/json' };
    // CISA's edge returns HTTP 304 on If-Modified-Since (and ignores If-None-Match alone).
    if (stale?.lastModified !== undefined) {
      headers['If-Modified-Since'] = stale.lastModified;
    }

    const startedMs = performance.now();
    let response: Response;
    try {
      response = await fetchWithTimeout(CISA_KEV_URL, this.timeoutMs, ctx, {
        method: 'GET',
        headers,
        expectedStatuses: [304],
        errorHeaders: ['last-modified'],
        signal: loadSignal,
      });
    } catch (error) {
      if (error instanceof McpError && error.data?.status === 304 && stale !== undefined) {
        const lastModified =
          readHeaderValue(error.data.headers, 'last-modified') ?? stale.lastModified;
        return {
          entries: stale.entries,
          fetchedAt: this.now(),
          ...(lastModified === undefined ? {} : { lastModified }),
        };
      }
      throw error;
    }

    const remainingMs = this.timeoutMs - (performance.now() - startedMs);
    const text = await readResponseTextBounded(response, remainingMs, loadSignal);
    const parsed = RawCisaKevCatalogSchema.safeParse(JSON.parse(text));
    if (!parsed.success) {
      throw new Error('CISA KEV catalog response did not match expected schema.', {
        cause: parsed.error,
      });
    }

    const rawMap = new Map<string, string>();
    for (const entry of parsed.data.vulnerabilities) {
      const cveId = entry.cveID.toUpperCase();
      if (!rawMap.has(cveId)) rawMap.set(cveId, entry.dateAdded);
    }
    // Detach short CVE/date strings from the ~2 MiB parsed JSON buffer before caching.
    const entries = structuredClone(rawMap);
    const lastModified = response.headers.get('last-modified') ?? undefined;
    return {
      entries,
      fetchedAt: this.now(),
      ...(lastModified ? { lastModified } : {}),
    };
  }
}
