/**
 * @fileoverview Unit tests for CISA KEV catalog fetching, caching, 304 revalidation,
 * singleflight coalescing, failure isolation, cancellation, and CVE matching (#99).
 * @module tests/services/cisa-kev.test
 */

import { readFileSync } from 'node:fs';
import { createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  CISA_KEV_URL,
  CisaKevClient,
  hasCveCandidates,
  matchKnownExploited,
} from '@/services/osv-api/cisa-kev.js';
import { loadOsvRecord } from '../helpers/osv-fixtures.js';

function loadTrimmedKevCatalog(): Record<string, unknown> {
  return JSON.parse(
    readFileSync(new URL('../fixtures/cisa-kev/cisa-kev-trimmed.json', import.meta.url), 'utf8'),
  ) as Record<string, unknown>;
}

describe('hasCveCandidates & matchKnownExploited', () => {
  it('skips empty lists, non-CVE advisories, and related-only CVEs', () => {
    expect(hasCveCandidates([])).toBe(false);
    expect(hasCveCandidates([{ id: 'MAL-2025-47141', aliases: ['GHSA-qjqf-7j6f-82c4'] }])).toBe(
      false,
    );
    expect(
      hasCveCandidates([
        {
          id: 'RUSTSEC-2021-0139',
          aliases: [],
          // `related` must never trigger a CISA KEV fetch
        },
      ]),
    ).toBe(false);
  });

  it('detects case-insensitive CVE- candidates in id, aliases, or upstream', () => {
    expect(hasCveCandidates([{ id: 'cve-2024-36971' }])).toBe(true);
    expect(hasCveCandidates([{ id: 'GHSA-1', aliases: ['GHSA-2', 'cve-2021-44228'] }])).toBe(true);
    expect(
      hasCveCandidates([{ id: 'USN-5314-1', aliases: [], upstream: ['CVE-2022-26485'] }]),
    ).toBe(true);
  });

  it('matches id, aliases, and upstream (including multi-KEV) in field order with case-insensitive dedup and ignores related', () => {
    const rawCatalog = loadTrimmedKevCatalog() as {
      vulnerabilities: Array<{ cveID: string; dateAdded: string }>;
    };
    const catalog = new Map(
      rawCatalog.vulnerabilities.map((entry) => [entry.cveID.toUpperCase(), entry.dateAdded]),
    );

    const idRecord = loadOsvRecord('CVE-2024-36971');
    expect(matchKnownExploited(idRecord, catalog)).toEqual([
      { cveId: 'CVE-2024-36971', dateAdded: '2024-08-07' },
    ]);

    const aliasRecord = loadOsvRecord('GHSA-jfh8-c2jp-5v3q');
    expect(matchKnownExploited(aliasRecord, catalog)).toEqual([
      { cveId: 'CVE-2021-44228', dateAdded: '2021-12-10' },
    ]);

    const upstreamSingle = loadOsvRecord('UBUNTU-CVE-2023-4863');
    expect(matchKnownExploited(upstreamSingle, catalog)).toEqual([
      { cveId: 'CVE-2023-4863', dateAdded: '2023-09-13' },
    ]);

    const upstreamMulti = loadOsvRecord('USN-5314-1');
    expect(matchKnownExploited(upstreamMulti, catalog)).toEqual([
      { cveId: 'CVE-2022-26485', dateAdded: '2022-03-07' },
      { cveId: 'CVE-2022-26486', dateAdded: '2022-03-07' },
    ]);

    // Dedup across id -> aliases -> upstream, canonical uppercase cveId
    expect(
      matchKnownExploited(
        {
          id: 'cve-2021-44228',
          aliases: ['CVE-2021-44228', 'cve-2021-45046'],
          upstream: ['CVE-2021-45046', 'cve-2023-4863'],
        },
        catalog,
      ),
    ).toEqual([
      { cveId: 'CVE-2021-44228', dateAdded: '2021-12-10' },
      { cveId: 'CVE-2021-45046', dateAdded: '2023-05-01' },
      { cveId: 'CVE-2023-4863', dateAdded: '2023-09-13' },
    ]);

    // `related` never matches; unmatched returns undefined
    expect(
      matchKnownExploited(
        {
          id: 'GHSA-unmatched',
          aliases: ['CVE-1999-0001'],
          upstream: ['CVE-1999-0002'],
          // Even if an object carries a `related` property with a KEV CVE, matchKnownExploited ignores it
          ...({ related: ['CVE-2021-44228'] } as Record<string, unknown>),
        },
        catalog,
      ),
    ).toBeUndefined();
  });
});

describe('CisaKevClient', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('parses the live trimmed catalog (stripping extra keys like forensicTriage), caches detached Map, and skips refetch within 24h', async () => {
    const trimmed = loadTrimmedKevCatalog();
    const fetchMock = vi.fn(async (url: string | URL) => {
      expect(String(url)).toBe(CISA_KEV_URL);
      return new Response(JSON.stringify(trimmed), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'Last-Modified': 'Wed, 23 Dec 2026 17:48:04 GMT',
          ETag: '"1eb564-66350b15a7588"',
        },
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    let nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const client = new CisaKevClient({ now: () => nowMs });
    const ctx = createMockContext();

    const first = await client.getCatalog(ctx);
    expect(first.available).toBe(true);
    if (!first.available) return;
    expect(first.entries).toBeInstanceOf(Map);
    expect(first.entries.size).toBe(12);
    expect(first.entries.get('CVE-2026-156442')).toBe('2026-12-23');
    expect(first.entries.get('CVE-2021-44228')).toBe('2021-12-10');
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // 23 hours later: still fresh in cache -> 0 fetches
    nowMs += 23 * 60 * 60 * 1000;
    const second = await client.getCatalog(ctx);
    expect(second.available).toBe(true);
    if (!second.available) return;
    expect(second.entries).toBe(first.entries);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('revalidates after 24h using If-Modified-Since (not relying on If-None-Match alone) and preserves entries on HTTP 304', async () => {
    const trimmed = loadTrimmedKevCatalog();
    const seenHeaders: Array<{ ims: string | null; inm: string | null }> = [];
    let call = 0;
    const fetchMock = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      call++;
      const headers = new Headers(init?.headers);
      seenHeaders.push({
        ims: headers.get('if-modified-since'),
        inm: headers.get('if-none-match'),
      });
      if (call === 1) {
        return new Response(JSON.stringify(trimmed), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Last-Modified': 'Wed, 23 Dec 2026 17:48:04 GMT',
            ETag: '"1eb564-66350b15a7588"',
          },
        });
      }
      if (call === 2) {
        // CISA returns 304 only when If-Modified-Since matches
        if (headers.get('if-modified-since') === 'Wed, 23 Dec 2026 17:48:04 GMT') {
          return new Response(null, {
            status: 304,
            headers: {
              'Last-Modified': 'Thu, 24 Dec 2026 00:00:00 GMT',
              ETag: '"updated-etag"',
            },
          });
        }
        return Response.json(trimmed);
      }
      return new Response(null, { status: 304 });
    });
    vi.stubGlobal('fetch', fetchMock);

    let nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const client = new CisaKevClient({ now: () => nowMs });
    const ctx = createMockContext();

    const first = await client.getCatalog(ctx);
    expect(first.available).toBe(true);

    // Advance 25 hours -> triggers If-Modified-Since revalidation -> 304 preserves entries & updates Last-Modified
    nowMs += 25 * 60 * 60 * 1000;
    const revalidated = await client.getCatalog(ctx);
    expect(revalidated.available).toBe(true);
    if (!revalidated.available || !first.available) return;
    expect(revalidated.entries.get('CVE-2021-44228')).toBe('2021-12-10');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(seenHeaders[1]?.ims).toBe('Wed, 23 Dec 2026 17:48:04 GMT');

    // Still fresh 12h after 304 -> 0 fetches
    nowMs += 12 * 60 * 60 * 1000;
    await client.getCatalog(ctx);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // Advance another 13h (>24h since 304) -> sends updated Last-Modified from the 304 response
    nowMs += 13 * 60 * 60 * 1000;
    await client.getCatalog(ctx);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(seenHeaders[2]?.ims).toBe('Thu, 24 Dec 2026 00:00:00 GMT');
  });

  it('preserves cached entries and Last-Modified across a transient 503 at the 24h boundary so recovery succeeds via 304', async () => {
    const trimmed = loadTrimmedKevCatalog();
    const seenIms: Array<string | null> = [];
    let mode: '200' | '503' | '304' = '200';
    const fetchMock = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      seenIms.push(headers.get('if-modified-since'));
      if (mode === '200') {
        return new Response(JSON.stringify(trimmed), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Last-Modified': 'Wed, 23 Dec 2026 17:48:04 GMT',
          },
        });
      }
      if (mode === '503') return new Response('Service Unavailable', { status: 503 });
      // Recovery: only answer 304 if If-Modified-Since was preserved!
      if (headers.get('if-modified-since') === 'Wed, 23 Dec 2026 17:48:04 GMT') {
        return new Response(null, {
          status: 304,
          headers: { 'Last-Modified': 'Wed, 23 Dec 2026 17:48:04 GMT' },
        });
      }
      return new Response('missing If-Modified-Since', { status: 500 });
    });
    vi.stubGlobal('fetch', fetchMock);

    let nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const client = new CisaKevClient({ now: () => nowMs });
    const ctx = createMockContext();

    const initial = await client.getCatalog(ctx);
    expect(initial.available).toBe(true);

    // Cross 24h boundary while upstream returns 503 -> honestly reports unavailable
    nowMs += 25 * 60 * 60 * 1000;
    mode = '503';
    const duringOutage = await client.getCatalog(ctx);
    expect(duringOutage).toEqual({ available: false });
    expect(seenIms[1]).toBe('Wed, 23 Dec 2026 17:48:04 GMT');

    // Upstream recovers 1 minute later -> still sends If-Modified-Since and succeeds on 0-byte 304!
    nowMs += 60 * 1000;
    mode = '304';
    const recovered = await client.getCatalog(ctx);
    expect(recovered.available).toBe(true);
    if (!recovered.available) return;
    expect(recovered.entries.get('CVE-2021-44228')).toBe('2021-12-10');
    expect(seenIms[2]).toBe('Wed, 23 Dec 2026 17:48:04 GMT');

    // Refreshed entry is now fresh for another 24h -> 0 fetches
    nowMs += 60 * 1000;
    const cachedAgain = await client.getCatalog(ctx);
    expect(cachedAgain.available).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('preserves Last-Modified on solo caller abort during 24h refresh and isolates sibling waiters', async () => {
    const trimmed = loadTrimmedKevCatalog();
    const reason = new DOMException('Caller cancelled', 'AbortError');
    let call = 0;
    let soloRefreshAborted = false;
    let sharedRefreshAborted = false;
    const soloEntered = Promise.withResolvers<void>();
    const sharedEntered = Promise.withResolvers<void>();
    const sharedRelease = Promise.withResolvers<Response>();
    const seenIms: Array<string | null> = [];

    const fetchMock = vi.fn((_url: string | URL, init?: RequestInit) => {
      call++;
      const headers = new Headers(init?.headers);
      seenIms.push(headers.get('if-modified-since'));
      if (call === 1) {
        return Promise.resolve(
          new Response(JSON.stringify(trimmed), {
            status: 200,
            headers: {
              'Content-Type': 'application/json',
              'Last-Modified': 'Wed, 23 Dec 2026 17:48:04 GMT',
            },
          }),
        );
      }
      if (call === 2) {
        soloEntered.resolve();
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener(
            'abort',
            () => {
              soloRefreshAborted = true;
              reject(init.signal?.reason);
            },
            { once: true },
          );
        });
      }
      if (call === 3) {
        sharedEntered.resolve();
        init?.signal?.addEventListener(
          'abort',
          () => {
            sharedRefreshAborted = true;
          },
          { once: true },
        );
        return sharedRelease.promise;
      }
      throw new Error(`Unexpected fetch #${call}`);
    });
    vi.stubGlobal('fetch', fetchMock);

    let nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const client = new CisaKevClient({ now: () => nowMs, timeoutMs: 5_000 });
    expect((await client.getCatalog(createMockContext())).available).toBe(true);

    // 1. Solo Caller aborts mid-24h-refresh -> upstream aborts, cached Last-Modified survives!
    nowMs += 25 * 60 * 60 * 1000;
    const cSolo = new AbortController();
    const pSolo = client.getCatalog(createMockContext({ signal: cSolo.signal }));
    await soloEntered.promise;
    cSolo.abort(reason);
    await expect(pSolo).rejects.toBe(reason);
    expect(soloRefreshAborted).toBe(true);
    expect(seenIms[1]).toBe('Wed, 23 Dec 2026 17:48:04 GMT');

    // 2. Concurrent Caller 1 + Caller 2 after the solo abort:
    //    Still sends If-Modified-Since! Cancelling Caller 1 rejects Caller 1 without aborting Caller 2.
    nowMs += 1_000;
    const c1 = new AbortController();
    const c2 = new AbortController();
    const p1 = client.getCatalog(createMockContext({ signal: c1.signal }));
    const p2 = client.getCatalog(createMockContext({ signal: c2.signal }));
    await sharedEntered.promise;
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(seenIms[2]).toBe('Wed, 23 Dec 2026 17:48:04 GMT');

    c1.abort(reason);
    await expect(p1).rejects.toBe(reason);
    expect(sharedRefreshAborted).toBe(false);

    sharedRelease.resolve(
      new Response(null, {
        status: 304,
        headers: { 'Last-Modified': 'Wed, 23 Dec 2026 17:48:04 GMT' },
      }),
    );
    const res2 = await p2;
    expect(res2.available).toBe(true);
    if (!res2.available) return;
    expect(res2.entries.get('CVE-2021-44228')).toBe('2021-12-10');
  });

  it('coalesces concurrent cold-start and 24h-refresh callers into one singleflight fetch', async () => {
    const trimmed = loadTrimmedKevCatalog();
    let gate = Promise.withResolvers<Response>();
    const fetchMock = vi.fn(() => gate.promise);
    vi.stubGlobal('fetch', fetchMock);

    let nowMs = Date.UTC(2026, 11, 28, 12, 0, 0);
    const client = new CisaKevClient({ now: () => nowMs });

    const coldPending = Promise.all(
      Array.from({ length: 5 }, () => client.getCatalog(createMockContext())),
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    gate.resolve(
      new Response(JSON.stringify(trimmed), {
        status: 200,
        headers: { 'Last-Modified': 'Wed, 23 Dec 2026 17:48:04 GMT' },
      }),
    );
    const coldResults = await coldPending;
    expect(coldResults.every((r) => r.available && r.entries.size === 12)).toBe(true);

    // Advance past 24h and fire 5 concurrent callers -> still only 1 refresh fetch!
    nowMs += 25 * 60 * 60 * 1000;
    gate = Promise.withResolvers<Response>();
    const refreshPending = Promise.all(
      Array.from({ length: 5 }, () => client.getCatalog(createMockContext())),
    );
    expect(fetchMock).toHaveBeenCalledTimes(2);
    gate.resolve(new Response(null, { status: 304 }));
    const refreshResults = await refreshPending;
    expect(refreshResults.every((r) => r.available && r.entries.size === 12)).toBe(true);
  });

  it('degrades to unavailable on HTTP errors, network errors, malformed JSON/schema, and stalled streams without caching failures', async () => {
    const scenarios: Array<{ name: string; responder: () => Promise<Response> }> = [
      { name: 'HTTP 503', responder: async () => new Response('down', { status: 503 }) },
      { name: 'network error', responder: async () => Promise.reject(new TypeError('ECONNRESET')) },
      { name: 'malformed JSON', responder: async () => new Response('{not-json', { status: 200 }) },
      {
        name: 'invalid schema',
        responder: async () => Response.json({ vulnerabilities: [{ cveID: '' }] }),
      },
      {
        name: 'stalled body stream',
        responder: async () => new Response(new ReadableStream({ start() {} }), { status: 200 }),
      },
    ];

    for (const scenario of scenarios) {
      let calls = 0;
      const trimmed = loadTrimmedKevCatalog();
      vi.stubGlobal(
        'fetch',
        vi.fn(async () => {
          calls++;
          if (calls === 1) return await scenario.responder();
          return Response.json(trimmed);
        }),
      );
      const client = new CisaKevClient({ timeoutMs: 40 });
      const failed = await client.getCatalog(createMockContext());
      expect(failed, scenario.name).toEqual({ available: false });

      // Failure is not cached: subsequent call recovers immediately
      const recovered = await client.getCatalog(createMockContext());
      expect(recovered.available, scenario.name).toBe(true);
      expect(calls).toBe(2);
    }
  });

  it('propagates caller ctx.signal aborts immediately and isolates sibling singleflight waiters', async () => {
    const reason = new DOMException('Caller cancelled', 'AbortError');
    let upstreamAborted = false;
    const entered = Promise.withResolvers<void>();
    const release = Promise.withResolvers<Response>();

    vi.stubGlobal(
      'fetch',
      vi.fn((_url: string | URL, init?: RequestInit) => {
        entered.resolve();
        init?.signal?.addEventListener(
          'abort',
          () => {
            upstreamAborted = true;
          },
          { once: true },
        );
        return release.promise;
      }),
    );

    const client = new CisaKevClient({ timeoutMs: 5_000 });
    const c1 = new AbortController();
    const c2 = new AbortController();
    const p1 = client.getCatalog(createMockContext({ signal: c1.signal }));
    const p2 = client.getCatalog(createMockContext({ signal: c2.signal }));
    await entered.promise;

    // Cancelling c1 rejects p1 without aborting the shared upstream fetch for p2
    c1.abort(reason);
    await expect(p1).rejects.toBe(reason);
    expect(upstreamAborted).toBe(false);

    // Cancelling the last waiter c2 aborts the upstream fetch immediately
    c2.abort(reason);
    await expect(p2).rejects.toBe(reason);
    expect(upstreamAborted).toBe(true);
  });

  it('skips cold fetch when skipFetch is true while still returning a fresh cached catalog', async () => {
    const trimmed = loadTrimmedKevCatalog();
    const fetchMock = vi.fn(async () => Response.json(trimmed));
    vi.stubGlobal('fetch', fetchMock);

    const client = new CisaKevClient();
    const coldSkipped = await client.getCatalog(createMockContext(), { skipFetch: true });
    expect(coldSkipped).toEqual({ available: false });
    expect(fetchMock).toHaveBeenCalledTimes(0);

    // Warm the cache
    const warm = await client.getCatalog(createMockContext());
    expect(warm.available).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // skipFetch still serves fresh cached entries with 0 fetches
    const cached = await client.getCatalog(createMockContext(), { skipFetch: true });
    expect(cached.available).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('records http.client.request.duration once per request with server.address www.cisa.gov', async () => {
    const trimmed = loadTrimmedKevCatalog();
    vi.resetModules();
    const recorded: Array<{ name: string; value: number; attrs: Record<string, unknown> }> = [];
    const otel = await import('@opentelemetry/api');
    vi.spyOn(otel.metrics, 'getMeterProvider').mockReturnValue({
      getMeter: () => ({
        createHistogram: (name: string) => ({
          record: (value: number, attrs: Record<string, unknown>) =>
            recorded.push({ name, value, attrs }),
        }),
      }),
    } as unknown as ReturnType<typeof otel.metrics.getMeterProvider>);

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Response.json(trimmed)),
    );
    const { CisaKevClient: FreshClient } = await import('@/services/osv-api/cisa-kev.js');
    const client = new FreshClient();
    const res = await client.getCatalog(createMockContext());
    expect(res.available).toBe(true);

    const httpRecords = recorded.filter((r) => r.name === 'http.client.request.duration');
    expect(httpRecords).toHaveLength(1);
    expect(httpRecords[0]?.attrs).toMatchObject({
      'http.request.method': 'GET',
      'server.address': 'www.cisa.gov',
      'http.response.status_code': 200,
    });
  });
});
