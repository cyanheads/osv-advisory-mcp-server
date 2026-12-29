/**
 * @fileoverview Isolated deps.dev client for verifying whether 0-advisory OSV releases exist in
 * public package registries. Uses `GET /v3/...` for single lookups and chunked `POST
 * /v3alpha/versionbatch` with automatic `v3` `GET` fallback for batches, backed by a shared
 * `BoundedCache` with per-status TTLs and concurrent in-flight coalescing. Settles deps.dev
 * `not_found` results for platform-specific RubyGems releases via a bounded RubyGems.org v2 API
 * fallback under platform-scoped cache keys.
 * @module services/deps-dev/deps-dev-service
 */

import { type Context, z } from '@cyanheads/mcp-ts-core';
import { BoundedCache, createHistogram } from '@cyanheads/mcp-ts-core/utils';
import type { ReleaseVerification } from '@/mcp-server/tools/inconclusive-result.js';
import {
  type DepsDevKey,
  type DepsDevTarget,
  depsDevCacheKey,
  normalizeDepsDevTarget,
  rubyGemsPlatformCacheKey,
} from './deps-dev-normalizer.js';

const DEPS_DEV_HOST = 'api.deps.dev';
const RUBYGEMS_HOST = 'rubygems.org';
const DEFAULT_REQUEST_TIMEOUT_MS = 5_000;
const DEFAULT_BATCH_BUDGET_MS = 10_000;
const DEFAULT_BATCH_CONCURRENCY = 6;
const DEFAULT_RUBYGEMS_BATCH_CONCURRENCY = 4;
const DEFAULT_RUBYGEMS_BATCH_CAP = 20;
const MAX_VERSIONBATCH_KEYS = 100;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const REDIRECTS = new Set([301, 302, 303, 307, 308]);

const FOUND_TTL_MS = 3_600_000;
const NOT_FOUND_TTL_MS = 300_000;
const DEFAULT_CACHE_MAX_BYTES = 16 * 1024 * 1024;
const DEFAULT_CACHE_MAX_ENTRIES = 20_000;

const requestDuration = createHistogram(
  'http.client.request.duration',
  'Duration of outbound HTTP requests',
  's',
);

const VersionKeySchema = z.object({
  system: z.string().min(1),
  name: z.string().min(1),
  version: z.string().min(1),
});

const RawDepsDevVersionSchema = z.object({
  versionKey: VersionKeySchema,
  publishedAt: z.string().optional(),
  isDeprecated: z.boolean().optional(),
  deprecatedReason: z.string().optional(),
});

const RawVersionBatchResponseSchema = z.object({
  responses: z.array(
    z.object({
      request: z.object({ versionKey: VersionKeySchema }).optional(),
      version: RawDepsDevVersionSchema.nullish(),
    }),
  ),
  nextPageToken: z.string().optional(),
});

const RawRubyGemsVersionSchema = z.object({
  name: z.string().min(1),
  version: z.string().min(1).optional(),
  number: z.string().min(1).optional(),
  platform: z.string().min(1),
  version_created_at: z.string().nullish(),
  created_at: z.string().nullish(),
  yanked: z.boolean().optional(),
});

type RawDepsDevVersion = z.infer<typeof RawDepsDevVersionSchema>;

function parseRubyGemsFound(
  text: string,
  expected: DepsDevKey,
  expectedPlatform: string,
): ReleaseVerification | null {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    return null;
  }
  const parsed = RawRubyGemsVersionSchema.safeParse(json);
  if (!parsed.success) return null;
  const raw = parsed.data;
  if (raw.name !== expected.name) return null;
  if (raw.version === undefined && raw.number === undefined) return null;
  if (raw.version !== undefined && raw.version !== expected.version) return null;
  if (raw.number !== undefined && raw.number !== expected.version) return null;
  if (raw.platform.trim().toLowerCase() !== expectedPlatform) return null;

  const publishedAt = raw.version_created_at?.trim() || raw.created_at?.trim() || undefined;
  return {
    status: 'found',
    ...(publishedAt ? { publishedAt } : {}),
    ...(raw.yanked === true ? { deprecated: true as const, deprecatedReason: 'yanked' } : {}),
  };
}

function toFoundRelease(raw: RawDepsDevVersion): ReleaseVerification {
  const publishedAt = raw.publishedAt?.trim();
  const deprecatedReason = raw.deprecatedReason?.trim();
  return {
    status: 'found',
    ...(publishedAt ? { publishedAt } : {}),
    ...(raw.isDeprecated === true
      ? {
          deprecated: true as const,
          ...(deprecatedReason ? { deprecatedReason } : {}),
        }
      : {}),
  };
}

function versionKeyMatches(
  actual: z.infer<typeof VersionKeySchema> | undefined,
  expected: DepsDevKey,
): boolean {
  if (actual === undefined) return true;
  return (
    actual.system === expected.system &&
    actual.name === expected.name &&
    actual.version === expected.version
  );
}

async function safeCancel(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<void> {
  try {
    await reader.cancel();
  } catch {
    // Best-effort teardown on timeout, abort, or size-cap cut.
  }
}

/**
 * Read a response body within a strict byte limit while respecting `signal` even for synthetic
 * stalled streams that do not wire `fetch`'s AbortSignal into `response.body`.
 * Rethrows `abortSignal.reason` when `abortSignal` (caller/load cancellation) fired; returns
 * `null` on per-request timeout, stream error, or byte overflow so callers degrade to `unchecked`.
 */
async function readResponseTextBounded(
  response: Response,
  combinedSignal: AbortSignal,
  callerSignal: AbortSignal,
): Promise<string | null> {
  callerSignal.throwIfAborted();
  const { body } = response;
  if (!body) {
    if (combinedSignal.aborted) {
      callerSignal.throwIfAborted();
      return null;
    }
    return '';
  }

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
      callerSignal.throwIfAborted();
      return null;
    }
    let totalBytes = 0;
    let text = '';
    while (true) {
      const next = await Promise.race([reader.read(), aborted.promise]);
      if (next === 'aborted' || combinedSignal.aborted) {
        callerSignal.throwIfAborted();
        return null;
      }
      if (next.done) break;
      totalBytes += next.value.byteLength;
      if (totalBytes > MAX_RESPONSE_BYTES) {
        cancelStream();
        return null;
      }
      text += decoder.decode(next.value, { stream: true });
    }
    text += decoder.decode();
    return text;
  } catch {
    callerSignal.throwIfAborted();
    cancelStream();
    return null;
  } finally {
    combinedSignal.removeEventListener('abort', onAbort);
    if (cancelled) await cancelled;
    reader.releaseLock();
  }
}

type FetchOutcome = { kind: 'ok'; status: number; text: string | null } | { kind: 'failed' };

async function fetchUpstream(
  host: string,
  path: string,
  body: string | undefined,
  timeoutMs: number,
  callerSignal: AbortSignal,
): Promise<FetchOutcome> {
  callerSignal.throwIfAborted();
  if (timeoutMs <= 0) return { kind: 'failed' };

  const method = body === undefined ? 'GET' : 'POST';
  const timeoutController = new AbortController();
  const timer = setTimeout(() => timeoutController.abort(), timeoutMs);
  const combinedSignal = AbortSignal.any([callerSignal, timeoutController.signal]);
  const startedMs = performance.now();
  let status: number | undefined;
  let headersMs: number | undefined;

  try {
    let url = `https://${host}${path}`;
    let currentBody = body;
    let response: Response | undefined;

    for (let hops = 0; ; hops++) {
      combinedSignal.throwIfAborted();
      const res = await fetch(url, {
        signal: combinedSignal,
        redirect: 'manual',
        ...(currentBody === undefined
          ? { method: 'GET', headers: { Accept: 'application/json' } }
          : {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
              body: currentBody,
            }),
      });
      const location = REDIRECTS.has(res.status) ? res.headers.get('location') : null;
      if (!location) {
        response = res;
        break;
      }
      await res.body?.cancel();
      if (hops === MAX_REDIRECTS) return { kind: 'failed' };
      const next = new URL(location, url);
      if (next.protocol !== 'https:' && next.protocol !== 'http:') return { kind: 'failed' };
      url = next.href;
      if (res.status !== 307 && res.status !== 308) currentBody = undefined;
    }

    status = response.status;
    if (response.ok) headersMs = performance.now();

    if (status !== 200) {
      await response.body?.cancel();
      return { kind: 'ok', status, text: null };
    }

    const text = await readResponseTextBounded(response, combinedSignal, callerSignal);
    if (text === null) return { kind: 'failed' };
    return { kind: 'ok', status, text };
  } catch {
    callerSignal.throwIfAborted();
    return { kind: 'failed' };
  } finally {
    clearTimeout(timer);
    requestDuration.record(((headersMs ?? performance.now()) - startedMs) / 1000, {
      'http.request.method': method,
      'server.address': host,
      ...(status === undefined ? {} : { 'http.response.status_code': status }),
    });
  }
}

interface PendingBatchItem {
  key: DepsDevKey;
  reject: (reason: unknown) => void;
  resolve: (value: ReleaseVerification) => void;
  signal: AbortSignal;
}

interface PendingRubyGemsItem extends PendingBatchItem {
  platform: string;
}

interface RubyGemsFetchOutcome {
  rateLimited: boolean;
  result: ReleaseVerification;
}

type VersionBatchChunkOutcome =
  | { kind: 'ok'; results: ReleaseVerification[] }
  | { kind: 'fallback'; endpointUnsupported: boolean }
  | { kind: 'unchecked' };

/** Construction options for {@link DepsDevService}. */
export interface DepsDevServiceOptions {
  /** Total post-OSV wall-clock budget for one `verifyBatch` call (ms). Defaults to 10000. */
  batchBudgetMs?: number;
  /** Max concurrent outbound deps.dev requests per batch. Defaults to 6. */
  batchConcurrency?: number;
  /** Cache byte budget. Defaults to 16 MiB. */
  maxBytes?: number;
  /** Max cached entries. Defaults to 20000. */
  maxEntries?: number;
  /** Clock function in epoch ms (primarily for tests). Defaults to `() => Date.now()`. */
  now?: () => number;
  /** Per-request HTTP timeout (ms). Defaults to 5000. */
  requestTimeoutMs?: number;
}

export class DepsDevService {
  private readonly cache: BoundedCache<ReleaseVerification>;
  private readonly requestTimeoutMs: number;
  private readonly batchBudgetMs: number;
  private readonly batchConcurrency: number;
  private readonly now: () => number;

  constructor(options: DepsDevServiceOptions = {}) {
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.batchBudgetMs = options.batchBudgetMs ?? DEFAULT_BATCH_BUDGET_MS;
    this.batchConcurrency = options.batchConcurrency ?? DEFAULT_BATCH_CONCURRENCY;
    this.now = options.now ?? (() => Date.now());
    this.cache = new BoundedCache<ReleaseVerification>({
      name: 'deps_dev_releases',
      maxBytes: options.maxBytes ?? DEFAULT_CACHE_MAX_BYTES,
      maxEntries: options.maxEntries ?? DEFAULT_CACHE_MAX_ENTRIES,
      ttlMs: (value) =>
        value.status === 'found'
          ? FOUND_TTL_MS
          : value.status === 'not_found'
            ? NOT_FOUND_TTL_MS
            : 0,
      now: this.now,
    });
  }

  /** Clear all cached entries (useful for test isolation). */
  clearCache(): void {
    this.cache.clear();
  }

  /**
   * Verify one package release against `GET /v3/systems/...` and, on deps.dev `not_found` for a
   * non-`ruby` platform RubyGems release, settle against RubyGems.org API v2 under a
   * platform-scoped cache key.
   * Returns `undefined` when the package is outside the 7 eligible bare ecosystems or names Go
   * `stdlib`/`toolchain`. Rethrows caller `ctx.signal` aborts; degrades upstream errors/timeouts to
   * `{ status: 'unchecked' }`.
   */
  async verifyRelease(
    target: DepsDevTarget,
    ctx: Context,
  ): Promise<ReleaseVerification | undefined> {
    ctx.signal.throwIfAborted();
    const normalized = normalizeDepsDevTarget(target);
    if (normalized === null) return undefined;
    const { key, rubygemsPlatform } = normalized;

    const platformCacheKey =
      rubygemsPlatform === undefined ? undefined : rubyGemsPlatformCacheKey(key, rubygemsPlatform);
    if (platformCacheKey !== undefined) {
      const cachedPlatform = this.cache.get(platformCacheKey);
      if (cachedPlatform?.status === 'found') return { ...cachedPlatform };
    }

    const depsDevResult = await this.cache.getOrLoad(
      depsDevCacheKey(key),
      (loadSignal) => this.fetchSingleGet(key, loadSignal),
      { signal: ctx.signal },
    );

    if (
      depsDevResult.status !== 'not_found' ||
      rubygemsPlatform === undefined ||
      platformCacheKey === undefined
    ) {
      return { ...depsDevResult };
    }

    return {
      ...(await this.cache.getOrLoad(
        platformCacheKey,
        async (loadSignal) =>
          (
            await this.fetchRubyGemsVersion(key, rubygemsPlatform, loadSignal)
          ).result,
        { signal: ctx.signal },
      )),
    };
  }

  /**
   * Verify a batch of package releases, returning results positionally aligned with `targets`.
   * Ineligible targets map to `undefined`. Deduplicates normalized keys client-side, serves cached
   * and concurrent in-flight keys via `BoundedCache.getOrLoad`, chunks remaining uncached keys into
   * `<= 100`-key `POST /v3alpha/versionbatch` calls under an independent post-OSV budget and
   * concurrency pool, and falls back to `v3` `GET` on HTTP `404`/`405`/`501` or schema/alignment
   * mismatch. Settles deps.dev `not_found` results for non-`ruby` platform RubyGems releases via a
   * bounded, deduplicated RubyGems.org v2 pass (`<= 4` concurrency, `<= 20` uncached GETs, instant
   * HTTP 429 short-circuiting).
   */
  async verifyBatch(
    targets: readonly DepsDevTarget[],
    ctx: Context,
  ): Promise<Array<ReleaseVerification | undefined>> {
    ctx.signal.throwIfAborted();
    if (targets.length === 0) return [];

    const budgetDeadlineMs = this.now() + this.batchBudgetMs;
    const results: Array<ReleaseVerification | undefined> = new Array(targets.length);
    const normalizedRows = targets.map((target) => normalizeDepsDevTarget(target));

    const uniqueKeys: Array<{ cacheKey: string; key: DepsDevKey }> = [];
    const indexByCacheKey = new Map<string, number>();
    const rowToUniqueIndex: Array<number | null> = normalizedRows.map((normalized, rowIndex) => {
      if (normalized === null) return null;
      if (normalized.rubygemsPlatform !== undefined) {
        const cachedPlatform = this.cache.get(
          rubyGemsPlatformCacheKey(normalized.key, normalized.rubygemsPlatform),
        );
        if (cachedPlatform?.status === 'found') {
          results[rowIndex] = { ...cachedPlatform };
          return null;
        }
      }
      const cacheKey = depsDevCacheKey(normalized.key);
      let index = indexByCacheKey.get(cacheKey);
      if (index === undefined) {
        index = uniqueKeys.length;
        indexByCacheKey.set(cacheKey, index);
        uniqueKeys.push({ cacheKey, key: normalized.key });
      }
      return index;
    });

    if (uniqueKeys.length > 0) {
      const toFetch: PendingBatchItem[] = [];
      const uniquePromises = uniqueKeys.map(({ cacheKey, key }) =>
        this.cache.getOrLoad(
          cacheKey,
          (loadSignal) => {
            const deferred = Promise.withResolvers<ReleaseVerification>();
            toFetch.push({ key, signal: loadSignal, ...deferred });
            return deferred.promise;
          },
          { signal: ctx.signal },
        ),
      );

      // `executeBatchChunks` never rejects; every item in `toFetch` settles in `finally`.
      // If `ctx.signal` cancels, `Promise.all(uniquePromises)` rejects immediately and signals
      // items whose last waiter left; surviving concurrent callers keep awaiting their own items.
      const batchRun =
        toFetch.length > 0 ? this.executeBatchChunks(toFetch, budgetDeadlineMs) : undefined;
      const resolved = await Promise.all(uniquePromises);
      if (batchRun) await batchRun;
      for (const [rowIndex, uniqueIndex] of rowToUniqueIndex.entries()) {
        if (uniqueIndex !== null) {
          const entry = resolved[uniqueIndex];
          if (entry !== undefined) results[rowIndex] = { ...entry };
        }
      }
    }

    ctx.signal.throwIfAborted();

    const uniqueRubyGems: Array<{ cacheKey: string; key: DepsDevKey; platform: string }> = [];
    const rgIndexByCacheKey = new Map<string, number>();
    const rowToRubyGemsIndex: Array<number | null> = normalizedRows.map((normalized, rowIndex) => {
      if (
        normalized === null ||
        normalized.rubygemsPlatform === undefined ||
        results[rowIndex]?.status !== 'not_found'
      ) {
        return null;
      }
      const cacheKey = rubyGemsPlatformCacheKey(normalized.key, normalized.rubygemsPlatform);
      let index = rgIndexByCacheKey.get(cacheKey);
      if (index === undefined) {
        index = uniqueRubyGems.length;
        rgIndexByCacheKey.set(cacheKey, index);
        uniqueRubyGems.push({
          cacheKey,
          key: normalized.key,
          platform: normalized.rubygemsPlatform,
        });
      }
      return index;
    });

    if (uniqueRubyGems.length === 0) return results;

    const toFetchRubyGems: PendingRubyGemsItem[] = [];
    const rgPromises = uniqueRubyGems.map(({ cacheKey, key, platform }) => {
      const cached = this.cache.get(cacheKey);
      if (cached !== undefined) return Promise.resolve(cached);
      if (toFetchRubyGems.length >= DEFAULT_RUBYGEMS_BATCH_CAP) {
        return Promise.resolve<ReleaseVerification>({ status: 'unchecked' });
      }
      return this.cache.getOrLoad(
        cacheKey,
        (loadSignal) => {
          const deferred = Promise.withResolvers<ReleaseVerification>();
          toFetchRubyGems.push({ key, platform, signal: loadSignal, ...deferred });
          return deferred.promise;
        },
        { signal: ctx.signal },
      );
    });

    const rgRun =
      toFetchRubyGems.length > 0
        ? this.executeRubyGemsBatch(toFetchRubyGems, budgetDeadlineMs)
        : undefined;
    const resolvedRubyGems = await Promise.all(rgPromises);
    if (rgRun) await rgRun;

    for (const [rowIndex, rgIndex] of rowToRubyGemsIndex.entries()) {
      if (rgIndex !== null) {
        const entry = resolvedRubyGems[rgIndex];
        if (entry !== undefined) results[rowIndex] = { ...entry };
      }
    }
    return results;
  }

  private timeoutWithinBudget(budgetDeadlineMs?: number): number {
    return budgetDeadlineMs === undefined
      ? this.requestTimeoutMs
      : Math.min(this.requestTimeoutMs, budgetDeadlineMs - this.now());
  }

  private async fetchSingleGet(
    key: DepsDevKey,
    signal: AbortSignal,
    budgetDeadlineMs?: number,
  ): Promise<ReleaseVerification> {
    signal.throwIfAborted();
    const timeoutMs = this.timeoutWithinBudget(budgetDeadlineMs);
    if (timeoutMs <= 0) return { status: 'unchecked' };

    const path = `/v3/systems/${encodeURIComponent(key.system)}/packages/${encodeURIComponent(key.name)}/versions/${encodeURIComponent(key.version)}`;
    const outcome = await fetchUpstream(DEPS_DEV_HOST, path, undefined, timeoutMs, signal);
    if (outcome.kind === 'failed') return { status: 'unchecked' };
    if (outcome.status === 404) return { status: 'not_found' };
    if (outcome.status !== 200 || outcome.text === null) return { status: 'unchecked' };

    try {
      const parsed = RawDepsDevVersionSchema.safeParse(JSON.parse(outcome.text));
      return parsed.success ? toFoundRelease(parsed.data) : { status: 'unchecked' };
    } catch {
      return { status: 'unchecked' };
    }
  }

  private async fetchRubyGemsVersion(
    key: DepsDevKey,
    platform: string,
    signal: AbortSignal,
    budgetDeadlineMs?: number,
  ): Promise<RubyGemsFetchOutcome> {
    signal.throwIfAborted();
    if (key.name === '.' || key.name === '..') {
      return { result: { status: 'not_found' }, rateLimited: false };
    }
    const timeoutMs = this.timeoutWithinBudget(budgetDeadlineMs);
    if (timeoutMs <= 0) return { result: { status: 'unchecked' }, rateLimited: false };

    const path = `/api/v2/rubygems/${encodeURIComponent(key.name)}/versions/${encodeURIComponent(key.version)}.json?platform=${encodeURIComponent(platform)}`;
    const outcome = await fetchUpstream(RUBYGEMS_HOST, path, undefined, timeoutMs, signal);
    if (outcome.kind === 'failed') return { result: { status: 'unchecked' }, rateLimited: false };
    if (outcome.status === 404) return { result: { status: 'not_found' }, rateLimited: false };
    if (outcome.status === 429) return { result: { status: 'unchecked' }, rateLimited: true };
    if (outcome.status !== 200 || outcome.text === null) {
      return { result: { status: 'unchecked' }, rateLimited: false };
    }

    const found = parseRubyGemsFound(outcome.text, key, platform);
    return {
      result: found ?? { status: 'unchecked' },
      rateLimited: false,
    };
  }

  private async fetchVersionBatchChunk(
    chunk: readonly PendingBatchItem[],
    chunkSignal: AbortSignal,
    budgetDeadlineMs: number,
  ): Promise<VersionBatchChunkOutcome> {
    chunkSignal.throwIfAborted();
    const timeoutMs = this.timeoutWithinBudget(budgetDeadlineMs);
    if (timeoutMs <= 0) return { kind: 'unchecked' };

    const body = JSON.stringify({
      requests: chunk.map(({ key }) => ({ versionKey: key })),
    });
    const outcome = await fetchUpstream(
      DEPS_DEV_HOST,
      '/v3alpha/versionbatch',
      body,
      timeoutMs,
      chunkSignal,
    );
    if (outcome.kind === 'failed') return { kind: 'unchecked' };
    if (outcome.status === 404 || outcome.status === 405 || outcome.status === 501) {
      return { kind: 'fallback', endpointUnsupported: true };
    }
    if (outcome.status !== 200 || outcome.text === null) return { kind: 'unchecked' };

    let json: unknown;
    try {
      json = JSON.parse(outcome.text);
    } catch {
      return { kind: 'fallback', endpointUnsupported: false };
    }

    const parsed = RawVersionBatchResponseSchema.safeParse(json);
    if (
      !parsed.success ||
      parsed.data.responses.length !== chunk.length ||
      (parsed.data.nextPageToken !== undefined && parsed.data.nextPageToken !== '')
    ) {
      return { kind: 'fallback', endpointUnsupported: false };
    }

    const results: ReleaseVerification[] = [];
    for (const [index, entry] of parsed.data.responses.entries()) {
      // biome-ignore lint/style/noNonNullAssertion: validated positional length match
      const expected = chunk[index]!.key;
      if (!versionKeyMatches(entry.request?.versionKey, expected)) {
        return { kind: 'fallback', endpointUnsupported: false };
      }
      results.push(entry.version == null ? { status: 'not_found' } : toFoundRelease(entry.version));
    }
    return { kind: 'ok', results };
  }

  private async runPool<T>(
    items: readonly T[],
    concurrency: number,
    run: (item: T) => Promise<void>,
  ): Promise<void> {
    let cursor = 0;
    const width = Math.min(concurrency, items.length);
    await Promise.all(
      Array.from({ length: width }, async () => {
        while (cursor < items.length) {
          // biome-ignore lint/style/noNonNullAssertion: cursor is bounded by items.length
          await run(items[cursor++]!);
        }
      }),
    );
  }

  private async executeBatchChunks(
    items: readonly PendingBatchItem[],
    budgetDeadlineMs: number,
  ): Promise<void> {
    const chunks: PendingBatchItem[][] = [];
    for (let offset = 0; offset < items.length; offset += MAX_VERSIONBATCH_KEYS) {
      chunks.push(items.slice(offset, offset + MAX_VERSIONBATCH_KEYS));
    }

    let batchEndpointUnsupported = false;
    const fallbackItems: PendingBatchItem[] = [];
    const settled = new Set<PendingBatchItem>();
    const settleItem = (item: PendingBatchItem, value: ReleaseVerification) => {
      if (settled.has(item)) return;
      settled.add(item);
      if (item.signal.aborted) item.reject(item.signal.reason);
      else item.resolve(value);
    };

    try {
      await this.runPool(chunks, this.batchConcurrency, async (chunk) => {
        if (chunk.every((item) => item.signal.aborted)) {
          for (const item of chunk) settleItem(item, { status: 'unchecked' });
          return;
        }
        if (this.now() >= budgetDeadlineMs) {
          for (const item of chunk) settleItem(item, { status: 'unchecked' });
          return;
        }
        if (batchEndpointUnsupported) {
          fallbackItems.push(...chunk);
          return;
        }

        const chunkController = new AbortController();
        const checkChunkAborted = () => {
          if (chunk.every((item) => item.signal.aborted)) {
            chunkController.abort(chunk[0]?.signal.reason);
          }
        };
        for (const item of chunk) {
          item.signal.addEventListener('abort', checkChunkAborted, { once: true });
        }

        let outcome: VersionBatchChunkOutcome;
        try {
          checkChunkAborted();
          outcome = await this.fetchVersionBatchChunk(
            chunk,
            chunkController.signal,
            budgetDeadlineMs,
          );
        } catch {
          for (const item of chunk) settleItem(item, { status: 'unchecked' });
          return;
        } finally {
          for (const item of chunk) {
            item.signal.removeEventListener('abort', checkChunkAborted);
          }
        }

        if (outcome.kind === 'ok') {
          for (const [index, item] of chunk.entries()) {
            // biome-ignore lint/style/noNonNullAssertion: validated positional length match
            settleItem(item, outcome.results[index]!);
          }
          return;
        }
        if (outcome.kind === 'fallback') {
          if (outcome.endpointUnsupported) batchEndpointUnsupported = true;
          fallbackItems.push(...chunk);
          return;
        }
        for (const item of chunk) settleItem(item, { status: 'unchecked' });
      });

      if (fallbackItems.length > 0) {
        await this.runPool(fallbackItems, this.batchConcurrency, async (item) => {
          if (item.signal.aborted || this.now() >= budgetDeadlineMs) {
            settleItem(item, { status: 'unchecked' });
            return;
          }
          try {
            const result = await this.fetchSingleGet(item.key, item.signal, budgetDeadlineMs);
            settleItem(item, result);
          } catch {
            settleItem(item, { status: 'unchecked' });
          }
        });
      }
    } finally {
      for (const item of items) settleItem(item, { status: 'unchecked' });
    }
  }

  private async executeRubyGemsBatch(
    items: readonly PendingRubyGemsItem[],
    budgetDeadlineMs: number,
  ): Promise<void> {
    let rateLimited = false;
    const settled = new Set<PendingRubyGemsItem>();
    const settleItem = (item: PendingRubyGemsItem, value: ReleaseVerification) => {
      if (settled.has(item)) return;
      settled.add(item);
      if (item.signal.aborted) item.reject(item.signal.reason);
      else item.resolve(value);
    };

    try {
      await this.runPool(items, DEFAULT_RUBYGEMS_BATCH_CONCURRENCY, async (item) => {
        if (item.signal.aborted || rateLimited || this.now() >= budgetDeadlineMs) {
          settleItem(item, { status: 'unchecked' });
          return;
        }
        try {
          const outcome = await this.fetchRubyGemsVersion(
            item.key,
            item.platform,
            item.signal,
            budgetDeadlineMs,
          );
          if (outcome.rateLimited) rateLimited = true;
          settleItem(item, outcome.result);
        } catch {
          settleItem(item, { status: 'unchecked' });
        }
      });
    } finally {
      for (const item of items) settleItem(item, { status: 'unchecked' });
    }
  }
}

let _service: DepsDevService | undefined;

/** Initialize or replace the shared {@link DepsDevService} instance. */
export function initDepsDevService(options?: DepsDevServiceOptions): DepsDevService {
  _service = new DepsDevService(options);
  return _service;
}

/** Return the shared {@link DepsDevService}, lazily creating a default instance if needed. */
export function getDepsDevService(): DepsDevService {
  _service ??= new DepsDevService();
  return _service;
}
