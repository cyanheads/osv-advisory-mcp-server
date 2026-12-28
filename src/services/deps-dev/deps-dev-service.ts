/**
 * @fileoverview Isolated deps.dev client for verifying whether 0-advisory OSV releases exist in
 * public package registries. Uses `GET /v3/...` for single lookups and chunked `POST
 * /v3alpha/versionbatch` with automatic `v3` `GET` fallback for batches, backed by a shared
 * `BoundedCache` with per-status TTLs and concurrent in-flight coalescing.
 * @module services/deps-dev/deps-dev-service
 */

import { type Context, z } from '@cyanheads/mcp-ts-core';
import { BoundedCache, createHistogram } from '@cyanheads/mcp-ts-core/utils';
import type { ReleaseVerification } from '@/mcp-server/tools/inconclusive-result.js';
import {
  type DepsDevKey,
  type DepsDevTarget,
  depsDevCacheKey,
  normalizeDepsDevKey,
} from './deps-dev-normalizer.js';

const DEPS_DEV_HOST = 'api.deps.dev';
const DEFAULT_REQUEST_TIMEOUT_MS = 5_000;
const DEFAULT_BATCH_BUDGET_MS = 10_000;
const DEFAULT_BATCH_CONCURRENCY = 6;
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

type RawDepsDevVersion = z.infer<typeof RawDepsDevVersionSchema>;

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

async function fetchDepsDev(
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
    let url = `https://${DEPS_DEV_HOST}${path}`;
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
      'server.address': DEPS_DEV_HOST,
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
   * Verify one package release against `GET /v3/systems/...`.
   * Returns `undefined` when the package is outside the 7 eligible bare ecosystems or names Go
   * `stdlib`/`toolchain`. Rethrows caller `ctx.signal` aborts; degrades upstream errors/timeouts to
   * `{ status: 'unchecked' }`.
   */
  async verifyRelease(
    target: DepsDevTarget,
    ctx: Context,
  ): Promise<ReleaseVerification | undefined> {
    ctx.signal.throwIfAborted();
    const key = normalizeDepsDevKey(target);
    if (key === null) return undefined;
    return await this.cache.getOrLoad(
      depsDevCacheKey(key),
      (loadSignal) => this.fetchSingleGet(key, loadSignal),
      { signal: ctx.signal },
    );
  }

  /**
   * Verify a batch of package releases, returning results positionally aligned with `targets`.
   * Ineligible targets map to `undefined`. Deduplicates normalized keys client-side, serves cached
   * and concurrent in-flight keys via `BoundedCache.getOrLoad`, chunks remaining uncached keys into
   * `<= 100`-key `POST /v3alpha/versionbatch` calls under an independent post-OSV budget and
   * concurrency pool, and falls back to `v3` `GET` on HTTP `404`/`405`/`501` or schema/alignment
   * mismatch.
   */
  async verifyBatch(
    targets: readonly DepsDevTarget[],
    ctx: Context,
  ): Promise<Array<ReleaseVerification | undefined>> {
    ctx.signal.throwIfAborted();
    if (targets.length === 0) return [];

    const uniqueKeys: Array<{ cacheKey: string; key: DepsDevKey }> = [];
    const indexByCacheKey = new Map<string, number>();
    const rowToUniqueIndex: Array<number | null> = targets.map((target) => {
      const key = normalizeDepsDevKey(target);
      if (key === null) return null;
      const cacheKey = depsDevCacheKey(key);
      let index = indexByCacheKey.get(cacheKey);
      if (index === undefined) {
        index = uniqueKeys.length;
        indexByCacheKey.set(cacheKey, index);
        uniqueKeys.push({ cacheKey, key });
      }
      return index;
    });

    if (uniqueKeys.length === 0) return targets.map(() => undefined);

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
    const batchRun = toFetch.length > 0 ? this.executeBatchChunks(toFetch) : undefined;
    const resolved = await Promise.all(uniquePromises);
    if (batchRun) await batchRun;
    return rowToUniqueIndex.map((index) => (index === null ? undefined : resolved[index]));
  }

  private async fetchSingleGet(
    key: DepsDevKey,
    signal: AbortSignal,
    budgetDeadlineMs?: number,
  ): Promise<ReleaseVerification> {
    signal.throwIfAborted();
    const timeoutMs =
      budgetDeadlineMs === undefined
        ? this.requestTimeoutMs
        : Math.min(this.requestTimeoutMs, budgetDeadlineMs - this.now());
    if (timeoutMs <= 0) return { status: 'unchecked' };

    const path = `/v3/systems/${encodeURIComponent(key.system)}/packages/${encodeURIComponent(key.name)}/versions/${encodeURIComponent(key.version)}`;
    const outcome = await fetchDepsDev(path, undefined, timeoutMs, signal);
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

  private async fetchVersionBatchChunk(
    chunk: readonly PendingBatchItem[],
    chunkSignal: AbortSignal,
    budgetDeadlineMs: number,
  ): Promise<VersionBatchChunkOutcome> {
    chunkSignal.throwIfAborted();
    const timeoutMs = Math.min(this.requestTimeoutMs, budgetDeadlineMs - this.now());
    if (timeoutMs <= 0) return { kind: 'unchecked' };

    const body = JSON.stringify({
      requests: chunk.map(({ key }) => ({ versionKey: key })),
    });
    const outcome = await fetchDepsDev('/v3alpha/versionbatch', body, timeoutMs, chunkSignal);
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

  private async runPool<T>(items: readonly T[], run: (item: T) => Promise<void>): Promise<void> {
    let cursor = 0;
    const width = Math.min(this.batchConcurrency, items.length);
    await Promise.all(
      Array.from({ length: width }, async () => {
        while (cursor < items.length) {
          // biome-ignore lint/style/noNonNullAssertion: cursor is bounded by items.length
          await run(items[cursor++]!);
        }
      }),
    );
  }

  private async executeBatchChunks(items: readonly PendingBatchItem[]): Promise<void> {
    const budgetDeadlineMs = this.now() + this.batchBudgetMs;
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
      await this.runPool(chunks, async (chunk) => {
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
        await this.runPool(fallbackItems, async (item) => {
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
