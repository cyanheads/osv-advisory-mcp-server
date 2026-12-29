/**
 * @fileoverview Unit tests for DepsDevService: v3 GET, chunked v3alpha/versionbatch,
 * v3 GET fallback, BoundedCache TTLs and coalescing, stalled-stream timeout isolation,
 * caller cancellation propagation, and OTel duration metrics (#97).
 * @module tests/services/deps-dev-service.test
 */

import { readFileSync } from 'node:fs';
import { createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { metrics } from '@opentelemetry/api';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DepsDevService } from '@/services/deps-dev/deps-dev-service.js';

function loadFixture(file: string): Record<string, unknown> {
  return JSON.parse(
    readFileSync(new URL(`../fixtures/deps-dev/${file}`, import.meta.url), 'utf8'),
  ) as Record<string, unknown>;
}

function loadRubyGemsFixture(file: string): Record<string, unknown> {
  return JSON.parse(
    readFileSync(new URL(`../fixtures/rubygems/${file}`, import.meta.url), 'utf8'),
  ) as Record<string, unknown>;
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('DepsDevService single lookups (v3 GET)', () => {
  it.each([
    [
      { ecosystem: 'npm', name: '@babel/core', version: '7.24.0' },
      'get-npm-scoped-babel-core-7.24.0.json',
      '/v3/systems/NPM/packages/%40babel%2Fcore/versions/7.24.0',
      { status: 'found', publishedAt: '2024-02-28T11:47:48Z' },
    ],
    [
      { ecosystem: 'PyPI', name: 'torch', version: '2.1.0+cu118' },
      'get-pypi-torch-2.1.0.json',
      '/v3/systems/PYPI/packages/torch/versions/2.1.0',
      { status: 'found', publishedAt: '2023-10-04T16:47:38Z' },
    ],
    [
      { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core', version: '2.14.1' },
      'get-maven-log4j-core-2.14.1.json',
      '/v3/systems/MAVEN/packages/org.apache.logging.log4j%3Alog4j-core/versions/2.14.1',
      { status: 'found', publishedAt: '2021-03-07T05:12:31Z' },
    ],
    [
      { ecosystem: 'Go', name: 'github.com/docker/docker', version: '24.0.7+incompatible' },
      'get-go-docker-incompatible.json',
      '/v3/systems/GO/packages/github.com%2Fdocker%2Fdocker/versions/v24.0.7%2Bincompatible',
      { status: 'found', publishedAt: '2023-10-26T07:51:05Z' },
    ],
    [
      { ecosystem: 'crates.io', name: 'serde', version: 'v1.0.229' },
      'get-cargo-serde-1.0.229.json',
      '/v3/systems/CARGO/packages/serde/versions/1.0.229',
      {
        status: 'found',
        publishedAt: '2026-07-18T23:05:13Z',
        deprecated: true,
        deprecatedReason: 'yanked',
      },
    ],
    [
      { ecosystem: 'NuGet', name: 'WindowsAzure.Storage', version: '9.3.3' },
      'get-nuget-WindowsAzure.Storage-9.3.3.json',
      '/v3/systems/NUGET/packages/windowsazure.storage/versions/9.3.3',
      {
        status: 'found',
        publishedAt: '2018-11-27T00:08:28Z',
        deprecated: true,
        deprecatedReason: 'Legacy',
      },
    ],
    [
      { ecosystem: 'RubyGems', name: 'grpc', version: '1.54.0-x86_64-linux' },
      'get-rubygems-grpc-1.54.0.json',
      '/v3/systems/RUBYGEMS/packages/grpc/versions/1.54.0',
      { status: 'found', publishedAt: '2023-04-18T17:48:28Z' },
    ],
  ])('queries %j via encoded GET path %s', async (target, fixture, expectedPath, expected) => {
    const fetchMock = vi.fn(async (url: string | URL) => {
      const parsed = new URL(String(url));
      expect(parsed.hostname).toBe('api.deps.dev');
      expect(parsed.pathname).toBe(expectedPath);
      return Response.json(loadFixture(fixture));
    });
    vi.stubGlobal('fetch', fetchMock);

    const service = new DepsDevService();
    const result = await service.verifyRelease(target, createMockContext());
    expect(result).toEqual(expected);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('sets deprecated: true even when deprecatedReason is empty or whitespace, and trims non-empty reasons', async () => {
    const service = new DepsDevService();
    const cases: Array<[Record<string, unknown>, Record<string, unknown>]> = [
      [
        {
          versionKey: { system: 'NPM', name: 'empty-reason', version: '1.0.0' },
          isDeprecated: true,
          deprecatedReason: '',
        },
        { status: 'found', deprecated: true },
      ],
      [
        {
          versionKey: { system: 'NPM', name: 'ws-reason', version: '1.0.0' },
          isDeprecated: true,
          deprecatedReason: '   \t\n ',
        },
        { status: 'found', deprecated: true },
      ],
      [
        {
          versionKey: { system: 'NPM', name: 'padded-reason', version: '1.0.0' },
          publishedAt: '2024-01-01T00:00:00Z',
          isDeprecated: true,
          deprecatedReason: '  Use v2 instead  ',
        },
        {
          status: 'found',
          publishedAt: '2024-01-01T00:00:00Z',
          deprecated: true,
          deprecatedReason: 'Use v2 instead',
        },
      ],
      [
        {
          versionKey: { system: 'NPM', name: 'not-deprecated', version: '1.0.0' },
          isDeprecated: false,
          deprecatedReason: 'ignored',
        },
        { status: 'found' },
      ],
    ];
    for (const [payload, expected] of cases) {
      const name = (payload.versionKey as { name: string }).name;
      vi.stubGlobal(
        'fetch',
        vi.fn(async () => Response.json(payload)),
      );
      const result = await service.verifyRelease(
        { ecosystem: 'npm', name, version: '1.0.0' },
        createMockContext(),
      );
      expect(result).toEqual(expected);
      if (!('deprecatedReason' in expected)) expect(result).not.toHaveProperty('deprecatedReason');
      if (!('publishedAt' in expected)) expect(result).not.toHaveProperty('publishedAt');
    }
  });

  it('maps 404 to not_found and 400/429/5xx/malformed/network errors to unchecked', async () => {
    const service = new DepsDevService();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('version not found', { status: 404 })),
    );
    expect(
      await service.verifyRelease(
        { ecosystem: 'npm', name: 'missing-pkg', version: '1.0.0' },
        createMockContext(),
      ),
    ).toEqual({ status: 'not_found' });

    const errorResponses: Array<() => Promise<Response>> = [
      async () => new Response('Bad Request', { status: 400 }),
      async () => new Response('Too Many Requests', { status: 429 }),
      async () => new Response('Internal Server Error', { status: 500 }),
      async () => new Response('Service Unavailable', { status: 503 }),
      async () => new Response('not-json', { status: 200 }),
      async () => Response.json({}), // missing versionKey -> malformed
      async () => {
        throw new TypeError('network down');
      },
    ];
    for (const [i, responder] of errorResponses.entries()) {
      vi.stubGlobal('fetch', vi.fn(responder));
      expect(
        await service.verifyRelease(
          { ecosystem: 'npm', name: `err-${i}`, version: '1.0.0' },
          createMockContext(),
        ),
      ).toEqual({ status: 'unchecked' });
    }
  });

  it('skips ineligible ecosystems and Go stdlib/toolchain with zero HTTP calls', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const service = new DepsDevService();
    for (const target of [
      { ecosystem: 'Maven:https://repo.example.com', name: 'g:a', version: '1.0.0' },
      { ecosystem: 'Echo:PyPI', name: 'requests', version: '2.31.0' },
      { ecosystem: 'Go', name: 'stdlib', version: '1.23.4' },
      { ecosystem: 'Go', name: 'toolchain', version: 'go1.23.4' },
    ]) {
      expect(await service.verifyRelease(target, createMockContext())).toBeUndefined();
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('records http.client.request.duration with server.address api.deps.dev', async () => {
    const recorded: Array<{ value: number; attributes: Record<string, unknown> }> = [];
    const fakeHistogram = {
      record: vi.fn((value: number, attributes: Record<string, unknown>) => {
        recorded.push({ value, attributes });
      }),
    };
    vi.spyOn(metrics, 'getMeterProvider').mockReturnValue({
      getMeter: () => ({
        createHistogram: () => fakeHistogram,
      }),
    } as unknown as ReturnType<typeof metrics.getMeterProvider>);

    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValueOnce(Response.json(loadFixture('get-NPM-lodash-4.17.21.json')))
        .mockRejectedValueOnce(new TypeError('offline')),
    );
    const service = new DepsDevService();
    await service.verifyRelease(
      { ecosystem: 'npm', name: 'lodash', version: '4.17.21' },
      createMockContext(),
    );
    await service.verifyRelease(
      { ecosystem: 'npm', name: 'offline-pkg', version: '1.0.0' },
      createMockContext(),
    );

    expect(recorded).toHaveLength(2);
    expect(recorded[0]?.attributes).toEqual({
      'http.request.method': 'GET',
      'server.address': 'api.deps.dev',
      'http.response.status_code': 200,
    });
    expect(recorded[1]?.attributes).toEqual({
      'http.request.method': 'GET',
      'server.address': 'api.deps.dev',
    });
  });
});

describe('DepsDevService batch lookups (v3alpha/versionbatch + v3 GET fallback)', () => {
  it('deduplicates normalized keys and chunks >100 keys into <=100-key versionbatch slices', async () => {
    const batchSizes: number[] = [];
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit) => {
      expect(new URL(String(url)).pathname).toBe('/v3alpha/versionbatch');
      const body = JSON.parse(String(init?.body)) as {
        requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
      };
      batchSizes.push(body.requests.length);
      for (const req of body.requests) {
        expect(req.versionKey.version.trim().length).toBeGreaterThan(0);
      }
      return Response.json({
        responses: body.requests.map((request) => ({
          request,
          version: request.versionKey.name.endsWith('missing')
            ? undefined
            : {
                versionKey: request.versionKey,
                publishedAt: '2024-05-01T00:00:00Z',
                isDeprecated: false,
                deprecatedReason: '',
              },
        })),
        nextPageToken: '',
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    // 250 rows: 120 unique npm packages (each repeated twice) + 5 normalized duplicates + 5 ineligible
    const targets = [
      ...Array.from({ length: 120 }, (_, i) => ({
        ecosystem: 'npm',
        name: i === 119 ? 'pkg-missing' : `pkg-${i}`,
        version: '1.0.0',
      })),
      ...Array.from({ length: 120 }, (_, i) => ({
        ecosystem: 'npm',
        name: i === 119 ? 'pkg-missing' : `pkg-${i}`,
        version: 'v1.0.0', // normalizes to same key as 1.0.0!
      })),
      { ecosystem: 'PyPI', name: 'torch', version: '2.1.0' },
      { ecosystem: 'PyPI', name: 'torch', version: '2.1.0+cu118' },
      { ecosystem: 'Go', name: 'github.com/gin-gonic/gin', version: '1.9.1' },
      { ecosystem: 'Go', name: 'github.com/gin-gonic/gin', version: 'v1.9.1' },
      { ecosystem: 'RubyGems', name: 'grpc', version: '1.54.0-x86_64-linux' },
      { ecosystem: 'Go', name: 'stdlib', version: '1.23.4' },
      { ecosystem: 'Maven:central', name: 'g:a', version: '1.0.0' },
      { ecosystem: 'Ubuntu:22.04:LTS', name: 'openssl', version: '3.0.2' },
      { ecosystem: 'npm', name: 'blank-ver', version: '' },
      { ecosystem: 'Go', name: 'toolchain', version: 'go1.23.4' },
    ];

    const service = new DepsDevService();
    const results = await service.verifyBatch(targets, createMockContext());

    // 123 unique eligible keys -> 2 chunks (100 + 23), never 250!
    expect(batchSizes.sort((a, b) => b - a)).toEqual([100, 23]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(results).toHaveLength(targets.length);
    expect(results[0]).toEqual({ status: 'found', publishedAt: '2024-05-01T00:00:00Z' });
    expect(results[119]).toEqual({ status: 'not_found' });
    expect(results[239]).toEqual({ status: 'not_found' });
    expect(results[240]).toEqual(results[241]); // torch 2.1.0 & 2.1.0+cu118
    expect(results[242]).toEqual(results[243]); // gin 1.9.1 & v1.9.1
    for (let i = 245; i < 250; i++) expect(results[i]).toBeUndefined();
  });

  it('canonicalizes equivalent PyPI, crates.io, and NuGet keys before versionbatch so 1 POST and 0 GET fallbacks run and cache hits share across spellings', async () => {
    let batchPosts = 0;
    let singleGets = 0;
    let submittedKeys: Array<{ system: string; name: string; version: string }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === '/v3alpha/versionbatch') {
          batchPosts++;
          const body = JSON.parse(String(init?.body)) as {
            requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
          };
          submittedKeys = body.requests.map((r) => r.versionKey);
          // Simulate live api.deps.dev behavior: canonically equivalent keys echo the first request!
          const firstByCanonical = new Map<
            string,
            { system: string; name: string; version: string }
          >();
          const canonicalOf = (k: { system: string; name: string; version: string }) => {
            if (k.system === 'PYPI')
              return `PYPI:${k.name.toLowerCase().replace(/[-_.]+/g, '-')}:${k.version}`;
            if (k.system === 'CARGO')
              return `CARGO:${k.name.toLowerCase().replaceAll('_', '-')}:${k.version}`;
            if (k.system === 'NUGET')
              return `NUGET:${k.name.toLowerCase()}:${k.version.replace(/^(\d+\.\d+\.\d+)\.0$/, '$1')}`;
            return `${k.system}:${k.name}:${k.version}`;
          };
          return Response.json({
            responses: body.requests.map((req) => {
              const canon = canonicalOf(req.versionKey);
              const echoed = firstByCanonical.get(canon) ?? req.versionKey;
              firstByCanonical.set(canon, echoed);
              return {
                request: { versionKey: echoed },
                version: {
                  versionKey: echoed,
                  publishedAt: '2024-08-06T20:32:53Z',
                  isDeprecated: false,
                },
              };
            }),
            nextPageToken: '',
          });
        }
        singleGets++;
        return Response.json({
          versionKey: { system: 'PYPI', name: 'pyyaml', version: '6.0.2' },
          publishedAt: '2024-08-06T20:32:53Z',
        });
      }),
    );

    const service = new DepsDevService();
    const ctx = createMockContext();
    const results = await service.verifyBatch(
      [
        { ecosystem: 'PyPI', name: 'PyYAML', version: '6.0.2' },
        { ecosystem: 'PyPI', name: 'pyyaml', version: '6.0.2' },
        { ecosystem: 'PyPI', name: 'typing_extensions', version: '4.12.2' },
        { ecosystem: 'PyPI', name: 'Typing.Extensions', version: '4.12.2' },
        { ecosystem: 'crates.io', name: 'unicode-ident', version: '1.0.14' },
        { ecosystem: 'crates.io', name: 'unicode_ident', version: '1.0.14' },
        { ecosystem: 'crates.io', name: 'Serde_JSON', version: '1.0.133' },
        { ecosystem: 'crates.io', name: 'serde-json', version: '1.0.133' },
        { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: '13.0.3' },
        { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: '13.0.3.0' },
        { ecosystem: 'NuGet', name: 'newtonsoft.json', version: '13.0.3' },
      ],
      ctx,
    );

    expect(batchPosts).toBe(1);
    expect(singleGets).toBe(0);
    expect(submittedKeys).toEqual([
      { system: 'PYPI', name: 'pyyaml', version: '6.0.2' },
      { system: 'PYPI', name: 'typing-extensions', version: '4.12.2' },
      { system: 'CARGO', name: 'unicode-ident', version: '1.0.14' },
      { system: 'CARGO', name: 'serde-json', version: '1.0.133' },
      { system: 'NUGET', name: 'newtonsoft.json', version: '13.0.3' },
    ]);
    expect(results.every((r) => r?.status === 'found')).toBe(true);

    // Subsequent single lookups with alternative spellings hit the shared cache (0 new HTTP calls!).
    for (const target of [
      { ecosystem: 'PyPI', name: 'PYYAML', version: '6.0.2' },
      { ecosystem: 'crates.io', name: 'UNICODE_IDENT', version: '1.0.14' },
      { ecosystem: 'NuGet', name: 'NEWTONSOFT.JSON', version: '013.0.3.00' },
    ]) {
      expect(await service.verifyRelease(target, ctx)).toEqual({
        status: 'found',
        publishedAt: '2024-08-06T20:32:53Z',
      });
    }
    expect(batchPosts).toBe(1);
    expect(singleGets).toBe(0);
  });

  it.each([
    ['HTTP 404', () => new Response('404 page not found', { status: 404 })],
    ['HTTP 405', () => new Response('Method Not Allowed', { status: 405 })],
    ['HTTP 501', () => new Response('Not Implemented', { status: 501 })],
    ['invalid JSON', () => new Response('<html>oops</html>', { status: 200 })],
    ['schema mismatch', () => Response.json({ wrong: true })],
    ['length mismatch', () => Response.json({ responses: [] })],
    [
      'non-empty nextPageToken',
      () =>
        Response.json({
          responses: [
            { request: { versionKey: { system: 'NPM', name: 'lodash', version: '4.17.21' } } },
            { request: { versionKey: { system: 'NPM', name: 'missing', version: '1.0.0' } } },
          ],
          nextPageToken: 'page-2',
        }),
    ],
    [
      'misaligned request.versionKey',
      () =>
        Response.json({
          responses: [
            { request: { versionKey: { system: 'NPM', name: 'missing', version: '1.0.0' } } },
            { request: { versionKey: { system: 'NPM', name: 'lodash', version: '4.17.21' } } },
          ],
          nextPageToken: '',
        }),
    ],
  ])('falls back to v3 GET on versionbatch %s', async (_label, batchResponse) => {
    const lodashFixture = loadFixture('get-NPM-lodash-4.17.21.json');
    const getPaths: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === '/v3alpha/versionbatch') return batchResponse();
        getPaths.push(parsed.pathname);
        if (parsed.pathname.includes('/lodash/')) return Response.json(lodashFixture);
        return new Response('version not found', { status: 404 });
      }),
    );

    const service = new DepsDevService();
    const results = await service.verifyBatch(
      [
        { ecosystem: 'npm', name: 'lodash', version: '4.17.21' },
        { ecosystem: 'npm', name: 'missing', version: '1.0.0' },
      ],
      createMockContext(),
    );
    expect(results).toEqual([
      { status: 'found', publishedAt: '2021-02-20T15:42:16Z' },
      { status: 'not_found' },
    ]);
    expect(getPaths.sort()).toEqual([
      '/v3/systems/NPM/packages/lodash/versions/4.17.21',
      '/v3/systems/NPM/packages/missing/versions/1.0.0',
    ]);
  });

  it('caps concurrency during multi-chunk v3 GET fallback and skips further versionbatch POSTs after 404', async () => {
    let active = 0;
    let peak = 0;
    let batchPosts = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === '/v3alpha/versionbatch') {
          batchPosts++;
          return new Response('not found', { status: 404 });
        }
        active++;
        peak = Math.max(peak, active);
        await new Promise((resolve) => setTimeout(resolve, 2));
        active--;
        return Response.json({
          versionKey: { system: 'NPM', name: 'pkg', version: '1.0.0' },
          publishedAt: '2024-01-01T00:00:00Z',
        });
      }),
    );

    const targets = Array.from({ length: 205 }, (_, i) => ({
      ecosystem: 'npm',
      name: `pkg-${i}`,
      version: '1.0.0',
    }));
    const service = new DepsDevService({ batchConcurrency: 2 });
    const results = await service.verifyBatch(targets, createMockContext());
    expect(results.every((r) => r?.status === 'found')).toBe(true);
    // 3 chunks with concurrency 2: at most 2 versionbatch POSTs before chunk 3 sees batchEndpointUnsupported.
    expect(batchPosts).toBeLessThanOrEqual(2);
    expect(peak).toBeLessThanOrEqual(2);
  });

  it('degrades to unchecked without caching on versionbatch 400/429/500', async () => {
    const service = new DepsDevService();
    for (const status of [400, 429, 500]) {
      const fetchMock = vi.fn(async () => new Response('err', { status }));
      vi.stubGlobal('fetch', fetchMock);
      const result = await service.verifyBatch(
        [{ ecosystem: 'npm', name: 'lodash', version: '4.17.21' }],
        createMockContext(),
      );
      expect(result).toEqual([{ status: 'unchecked' }]);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    }
  });
});

describe('DepsDevService caching, coalescing, deadlines, and cancellation', () => {
  it('enforces 1h TTL for found, 5m TTL for not_found, and 0 (uncached) for unchecked', async () => {
    let clock = 1_000_000;
    const service = new DepsDevService({ now: () => clock });
    const ctx = createMockContext();

    // 1. found -> 1 hour (3_600_000 ms)
    const foundFetch = vi.fn(async () => Response.json(loadFixture('get-NPM-lodash-4.17.21.json')));
    vi.stubGlobal('fetch', foundFetch);
    expect(
      await service.verifyRelease({ ecosystem: 'npm', name: 'lodash', version: '4.17.21' }, ctx),
    ).toEqual({ status: 'found', publishedAt: '2021-02-20T15:42:16Z' });
    clock += 3_599_999;
    expect(
      await service.verifyRelease({ ecosystem: 'npm', name: 'lodash', version: '4.17.21' }, ctx),
    ).toEqual({ status: 'found', publishedAt: '2021-02-20T15:42:16Z' });
    expect(foundFetch).toHaveBeenCalledTimes(1);
    clock += 1;
    expect(
      await service.verifyRelease({ ecosystem: 'npm', name: 'lodash', version: '4.17.21' }, ctx),
    ).toEqual({ status: 'found', publishedAt: '2021-02-20T15:42:16Z' });
    expect(foundFetch).toHaveBeenCalledTimes(2);

    // 2. not_found -> 5 minutes (300_000 ms)
    const notFoundFetch = vi.fn(async () => new Response('version not found', { status: 404 }));
    vi.stubGlobal('fetch', notFoundFetch);
    expect(
      await service.verifyRelease({ ecosystem: 'npm', name: 'ghost', version: '1.0.0' }, ctx),
    ).toEqual({ status: 'not_found' });
    clock += 299_999;
    expect(
      await service.verifyRelease({ ecosystem: 'npm', name: 'ghost', version: '1.0.0' }, ctx),
    ).toEqual({ status: 'not_found' });
    expect(notFoundFetch).toHaveBeenCalledTimes(1);
    clock += 1;
    expect(
      await service.verifyRelease({ ecosystem: 'npm', name: 'ghost', version: '1.0.0' }, ctx),
    ).toEqual({ status: 'not_found' });
    expect(notFoundFetch).toHaveBeenCalledTimes(2);

    // 3. unchecked -> 0 (never cached)
    const uncheckedFetch = vi.fn(async () => new Response('down', { status: 503 }));
    vi.stubGlobal('fetch', uncheckedFetch);
    expect(
      await service.verifyRelease({ ecosystem: 'npm', name: 'flaky', version: '1.0.0' }, ctx),
    ).toEqual({ status: 'unchecked' });
    expect(
      await service.verifyRelease({ ecosystem: 'npm', name: 'flaky', version: '1.0.0' }, ctx),
    ).toEqual({ status: 'unchecked' });
    expect(uncheckedFetch).toHaveBeenCalledTimes(2);
  });

  it('coalesces concurrent single and batch requests and isolates single-caller cancellation', async () => {
    const release = Promise.withResolvers<Response>();
    const fetchMock = vi.fn(() => release.promise);
    vi.stubGlobal('fetch', fetchMock);

    const service = new DepsDevService();
    const callerA = new AbortController();
    const callerB = new AbortController();
    const reasonA = new DOMException('Caller cancelled', 'AbortError');

    const batchA = service.verifyBatch(
      [
        { ecosystem: 'npm', name: 'lodash', version: '4.17.21' },
        { ecosystem: 'npm', name: 'only-a', version: '1.0.0' },
      ],
      createMockContext({ signal: callerA.signal }),
    );
    // Joins lodash in-flight from batchA instead of starting a second request.
    const singleB = service.verifyRelease(
      { ecosystem: 'npm', name: 'lodash', version: '4.17.21' },
      createMockContext({ signal: callerB.signal }),
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Caller A cancels: rejects immediately, while Caller B's shared fetch completes cleanly.
    const aRejected = expect(batchA).rejects.toBe(reasonA);
    callerA.abort(reasonA);
    await aRejected;

    release.resolve(
      Response.json({
        responses: [
          {
            request: { versionKey: { system: 'NPM', name: 'lodash', version: '4.17.21' } },
            version: loadFixture('get-NPM-lodash-4.17.21.json'),
          },
          { request: { versionKey: { system: 'NPM', name: 'only-a', version: '1.0.0' } } },
        ],
        nextPageToken: '',
      }),
    );
    expect(await singleB).toEqual({ status: 'found', publishedAt: '2021-02-20T15:42:16Z' });
  });

  it('degrades stalled headers and stalled 200 streams to unchecked on timeout without hanging', async () => {
    vi.useFakeTimers();

    // 1. Stalled before headers
    let abortedBeforeHeaders = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (_url: string | URL, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener(
              'abort',
              () => {
                abortedBeforeHeaders = true;
                reject(init.signal?.reason);
              },
              { once: true },
            );
          }),
      ),
    );
    const service = new DepsDevService({ requestTimeoutMs: 500 });
    const p1 = service.verifyRelease(
      { ecosystem: 'npm', name: 'slow-headers', version: '1.0.0' },
      createMockContext(),
    );
    await vi.advanceTimersByTimeAsync(500);
    expect(await p1).toEqual({ status: 'unchecked' });
    expect(abortedBeforeHeaders).toBe(true);

    // 2. Stalled 200 response stream (synthetic ReadableStream not wired to fetch's AbortSignal)
    let streamCancelled = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        const stream = new ReadableStream<Uint8Array>({
          start() {
            // Never enqueues or closes.
          },
          cancel() {
            streamCancelled = true;
          },
        });
        return new Response(stream, { status: 200 });
      }),
    );
    const p2 = service.verifyRelease(
      { ecosystem: 'npm', name: 'slow-body', version: '1.0.0' },
      createMockContext(),
    );
    await vi.advanceTimersByTimeAsync(500);
    expect(await p2).toEqual({ status: 'unchecked' });
    expect(streamCancelled).toBe(true);
  });

  it('enforces the independent batchBudgetMs ceiling during slow multi-chunk fallback', async () => {
    vi.useFakeTimers();
    let getCalls = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        if (new URL(String(url)).pathname === '/v3alpha/versionbatch') {
          return new Response('not found', { status: 404 });
        }
        getCalls++;
        if (getCalls === 1) {
          return new Promise<Response>((resolve) =>
            setTimeout(
              () =>
                resolve(
                  Response.json({
                    versionKey: { system: 'NPM', name: 'p0', version: '1.0.0' },
                    publishedAt: '2024-01-01T00:00:00Z',
                  }),
                ),
              600,
            ),
          );
        }
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), {
            once: true,
          });
        });
      }),
    );

    const service = new DepsDevService({
      requestTimeoutMs: 5_000,
      batchBudgetMs: 1_000,
      batchConcurrency: 1,
    });
    const pending = service.verifyBatch(
      [
        { ecosystem: 'npm', name: 'p0', version: '1.0.0' },
        { ecosystem: 'npm', name: 'p1', version: '1.0.0' },
        { ecosystem: 'npm', name: 'p2', version: '1.0.0' },
      ],
      createMockContext(),
    );
    await vi.advanceTimersByTimeAsync(1_000);
    const results = await pending;
    expect(results).toEqual([
      { status: 'found', publishedAt: '2024-01-01T00:00:00Z' },
      { status: 'unchecked' },
      { status: 'unchecked' },
    ]);
    // p2 never even issued an HTTP call once budget expired.
    expect(getCalls).toBe(2);
  });

  it('aborts upstream immediately and rethrows caller cancellation on single and batch calls (headers and stalled stream)', async () => {
    const reason = new DOMException('Caller cancelled', 'AbortError');
    const service = new DepsDevService({ requestTimeoutMs: 30_000, batchBudgetMs: 30_000 });

    // Single headers abort
    let singleAborted = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (_url: string | URL, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener(
              'abort',
              () => {
                singleAborted = true;
                reject(init.signal?.reason);
              },
              { once: true },
            );
          }),
      ),
    );
    const c1 = new AbortController();
    const p1 = service.verifyRelease(
      { ecosystem: 'npm', name: 'cancel-single', version: '1.0.0' },
      createMockContext({ signal: c1.signal }),
    );
    const r1 = expect(p1).rejects.toBe(reason);
    c1.abort(reason);
    await r1;
    expect(singleAborted).toBe(true);

    // Single stalled-stream abort
    let streamCancelled = false;
    const streamEntered = Promise.withResolvers<void>();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        const stream = new ReadableStream<Uint8Array>({
          start() {
            streamEntered.resolve();
          },
          cancel() {
            streamCancelled = true;
          },
        });
        return new Response(stream, { status: 200 });
      }),
    );
    const c2 = new AbortController();
    const p2 = service.verifyRelease(
      { ecosystem: 'npm', name: 'cancel-stream', version: '1.0.0' },
      createMockContext({ signal: c2.signal }),
    );
    const r2 = expect(p2).rejects.toBe(reason);
    await streamEntered.promise;
    c2.abort(reason);
    await r2;
    expect(streamCancelled).toBe(true);

    // Batch headers abort
    let batchAborted = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (_url: string | URL, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener(
              'abort',
              () => {
                batchAborted = true;
                reject(init.signal?.reason);
              },
              { once: true },
            );
          }),
      ),
    );
    const c3 = new AbortController();
    const p3 = service.verifyBatch(
      [{ ecosystem: 'npm', name: 'cancel-batch', version: '1.0.0' }],
      createMockContext({ signal: c3.signal }),
    );
    const r3 = expect(p3).rejects.toBe(reason);
    c3.abort(reason);
    await r3;
    expect(batchAborted).toBe(true);
  });
});

describe('DepsDevService RubyGems v2 platform fallback (#103)', () => {
  it('settles deps.dev not_found for platform-only gems via RubyGems v2, validates echoes, maps yanked/timestamps, and records OTel metrics', async () => {
    const recorded: Array<{ value: number; attributes: Record<string, unknown> }> = [];
    const fakeHistogram = {
      record: vi.fn((value: number, attributes: Record<string, unknown>) => {
        recorded.push({ value, attributes });
      }),
    };
    vi.spyOn(metrics, 'getMeterProvider').mockReturnValue({
      getMeter: () => ({ createHistogram: () => fakeHistogram }),
    } as unknown as ReturnType<typeof metrics.getMeterProvider>);

    const sorbetLinux = loadRubyGemsFixture('get-sorbet-static-0.6.13793-x86_64-linux.json');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev') return new Response('not found', { status: 404 });
        if (parsed.hostname === 'rubygems.org') {
          if (
            parsed.pathname === '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json' &&
            parsed.searchParams.get('platform') === 'x86_64-linux'
          ) {
            return Response.json(sorbetLinux);
          }
          if (
            parsed.pathname === '/api/v2/rubygems/yanked-gem/versions/1.0.0.json' &&
            parsed.searchParams.get('platform') === 'java'
          ) {
            // Sparse payload: omits version_created_at and version, supplies number + created_at + yanked: true
            return Response.json({
              name: 'yanked-gem',
              number: '1.0.0',
              platform: 'java',
              created_at: '2024-02-03T04:05:06Z',
              yanked: true,
            });
          }
          return new Response('This version could not be found.', { status: 404 });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    const service = new DepsDevService();
    const ctx = createMockContext();

    expect(
      await service.verifyRelease(
        { ecosystem: 'RubyGems', name: 'sorbet-static', version: '0.6.13793-X86_64-LINUX' },
        ctx,
      ),
    ).toEqual({ status: 'found', publishedAt: '2026-12-18T06:39:07.986Z' });

    expect(
      await service.verifyRelease(
        { ecosystem: 'RubyGems', name: 'yanked-gem', version: '1.0.0-java' },
        ctx,
      ),
    ).toEqual({
      status: 'found',
      publishedAt: '2024-02-03T04:05:06Z',
      deprecated: true,
      deprecatedReason: 'yanked',
    });

    expect(
      await service.verifyRelease(
        { ecosystem: 'RubyGems', name: 'sorbet-static', version: '0.6.13793-arm64-darwin' },
        ctx,
      ),
    ).toEqual({ status: 'not_found' });

    expect(recorded).toContainEqual(
      expect.objectContaining({
        attributes: {
          'http.request.method': 'GET',
          'server.address': 'rubygems.org',
          'http.response.status_code': 200,
        },
      }),
    );
    expect(recorded).toContainEqual(
      expect.objectContaining({
        attributes: {
          'http.request.method': 'GET',
          'server.address': 'rubygems.org',
          'http.response.status_code': 404,
        },
      }),
    );
  });

  it('uses platform-scoped cache TTLs (1h found, 5m not_found, 0 unchecked) and skips 5m deps.dev 404s on warm platform found hits', async () => {
    let clock = 1_000_000;
    const service = new DepsDevService({ now: () => clock });
    const ctx = createMockContext();
    let depsCalls = 0;
    let rgCalls = 0;
    const sorbetLinux = loadRubyGemsFixture('get-sorbet-static-0.6.13793-x86_64-linux.json');

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev') {
          depsCalls++;
          return new Response('not found', { status: 404 });
        }
        if (parsed.hostname === 'rubygems.org') {
          rgCalls++;
          if (parsed.searchParams.get('platform') === 'x86_64-linux') {
            return Response.json(sorbetLinux);
          }
          return new Response('This version could not be found.', { status: 404 });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    const validTarget = {
      ecosystem: 'RubyGems',
      name: 'sorbet-static',
      version: '0.6.13793-x86_64-linux',
    };
    expect(await service.verifyRelease(validTarget, ctx)).toEqual({
      status: 'found',
      publishedAt: '2026-12-18T06:39:07.986Z',
    });
    expect(depsCalls).toBe(1);
    expect(rgCalls).toBe(1);

    // At +6 min: deps.dev 5m not_found expired, but 1h platform found is still warm -> 0 deps.dev & 0 RubyGems calls!
    clock += 360_000;
    expect(await service.verifyRelease(validTarget, ctx)).toEqual({
      status: 'found',
      publishedAt: '2026-12-18T06:39:07.986Z',
    });
    expect(depsCalls).toBe(1);
    expect(rgCalls).toBe(1);

    // At +1 h total: platform found expired -> re-fetches both.
    clock += 3_240_000;
    expect(await service.verifyRelease(validTarget, ctx)).toEqual({
      status: 'found',
      publishedAt: '2026-12-18T06:39:07.986Z',
    });
    expect(depsCalls).toBe(2);
    expect(rgCalls).toBe(2);

    // Platform not_found caches for 5 min (300_000 ms) without poisoning valid platform.
    const badPlat = {
      ecosystem: 'RubyGems',
      name: 'sorbet-static',
      version: '0.6.13793-mswin64',
    };
    expect(await service.verifyRelease(badPlat, ctx)).toEqual({ status: 'not_found' });
    expect(depsCalls).toBe(2); // reused cached deps.dev not_found!
    expect(rgCalls).toBe(3);

    clock += 299_999;
    expect(await service.verifyRelease(badPlat, ctx)).toEqual({ status: 'not_found' });
    expect(rgCalls).toBe(3);

    clock += 1;
    expect(await service.verifyRelease(badPlat, ctx)).toEqual({ status: 'not_found' });
    expect(depsCalls).toBe(3);
    expect(rgCalls).toBe(4);
  });

  it('degrades to unchecked without caching on RubyGems 429/5xx, echo mismatches, malformed JSON, >5 redirects, >2 MiB bodies, and timeouts', async () => {
    const service = new DepsDevService({ requestTimeoutMs: 500 });
    const ctx = createMockContext();

    const failCases: Array<[string, (name: string) => Promise<Response>]> = [
      ['429', async () => new Response('rate limited', { status: 429 })],
      ['500', async () => new Response('server error', { status: 500 })],
      ['invalid JSON', async () => new Response('not-json', { status: 200 })],
      [
        'name mismatch',
        async () =>
          Response.json({
            name: 'other-gem',
            version: '1.0.0',
            number: '1.0.0',
            platform: 'java',
          }),
      ],
      [
        'version mismatch',
        async (name) =>
          Response.json({
            name,
            version: '1.0.1',
            number: '1.0.1',
            platform: 'java',
          }),
      ],
      [
        'number vs version mismatch',
        async (name) =>
          Response.json({
            name,
            version: '1.0.0',
            number: '9.9.9',
            platform: 'java',
          }),
      ],
      ['missing version and number', async (name) => Response.json({ name, platform: 'java' })],
      [
        'platform mismatch (arbitrary build)',
        async (name) =>
          Response.json({
            name,
            version: '1.0.0',
            number: '1.0.0',
            platform: 'x86_64-linux',
          }),
      ],
      [
        '>2 MiB response body',
        async (name) =>
          new Response(
            JSON.stringify({
              name,
              version: '1.0.0',
              platform: 'java',
              info: 'x'.repeat(2 * 1024 * 1024 + 1024),
            }),
            { status: 200 },
          ),
      ],
      [
        '>5 redirects',
        async () =>
          new Response(null, {
            status: 302,
            headers: { location: 'https://rubygems.org/redirect-loop' },
          }),
      ],
      [
        'network error',
        async () => {
          throw new TypeError('offline');
        },
      ],
    ];

    for (const [index, [, rgResponder]] of failCases.entries()) {
      let rgHits = 0;
      const name = `fail-${index}`;
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string | URL) => {
          const parsed = new URL(String(url));
          if (parsed.hostname === 'api.deps.dev') return new Response('not found', { status: 404 });
          rgHits++;
          return rgResponder(name);
        }),
      );
      const target = { ecosystem: 'RubyGems', name, version: '1.0.0-java' };
      expect(await service.verifyRelease(target, ctx)).toEqual({ status: 'unchecked' });
      const firstHits = rgHits;
      // Second call must hit RubyGems again because unchecked is never cached.
      expect(await service.verifyRelease(target, ctx)).toEqual({ status: 'unchecked' });
      expect(rgHits).toBeGreaterThan(firstHits);
    }

    // Never calls RubyGems when deps.dev itself degraded to unchecked (503).
    let rgCalledOnDepsDown = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev') return new Response('down', { status: 503 });
        rgCalledOnDepsDown++;
        return Response.json({});
      }),
    );
    expect(
      await service.verifyRelease(
        { ecosystem: 'RubyGems', name: 'sorbet-static', version: '0.6.13793-x86_64-linux' },
        ctx,
      ),
    ).toEqual({ status: 'unchecked' });
    expect(rgCalledOnDepsDown).toBe(0);
  });

  it('caps batch RubyGems fallback at <=20 uncached GETs, concurrency <=4, and short-circuits immediately on HTTP 429', async () => {
    let active = 0;
    let peak = 0;
    let rgCalls = 0;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev' && parsed.pathname === '/v3alpha/versionbatch') {
          const { requests } = JSON.parse(String(init?.body)) as {
            requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
          };
          return Response.json({
            responses: requests.map((request) => ({ request })),
            nextPageToken: '',
          });
        }
        if (parsed.hostname === 'rubygems.org') {
          rgCalls++;
          active++;
          peak = Math.max(peak, active);
          await new Promise((resolve) => setTimeout(resolve, 2));
          active--;
          const match = /^\/api\/v2\/rubygems\/([^/]+)\/versions\/([^/]+)\.json$/.exec(
            parsed.pathname,
          );
          return Response.json({
            name: decodeURIComponent(match?.[1] ?? ''),
            version: decodeURIComponent(match?.[2] ?? ''),
            number: decodeURIComponent(match?.[2] ?? ''),
            platform: parsed.searchParams.get('platform') ?? '',
            version_created_at: '2026-01-01T00:00:00Z',
            yanked: false,
          });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    // 25 unique uncached platform-only gems (plus 5 duplicates -> still 25 unique)
    const service = new DepsDevService({ batchConcurrency: 10 });
    const targets = [
      ...Array.from({ length: 25 }, (_, i) => ({
        ecosystem: 'RubyGems',
        name: `gem-${i}`,
        version: '1.0.0-x86_64-linux',
      })),
      ...Array.from({ length: 5 }, (_, i) => ({
        ecosystem: 'RubyGems',
        name: `gem-${i}`,
        version: '1.0.0-x86_64-linux',
      })),
    ];

    const results = await service.verifyBatch(targets, createMockContext());
    expect(rgCalls).toBe(20);
    expect(peak).toBeLessThanOrEqual(4);
    expect(results.slice(0, 20).every((r) => r?.status === 'found')).toBe(true);
    expect(results.slice(20, 25).every((r) => r?.status === 'unchecked')).toBe(true);
    expect(results.slice(25, 30).every((r) => r?.status === 'found')).toBe(true);

    // HTTP 429 short-circuits the rest of the batch immediately.
    let rg429Calls = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev' && parsed.pathname === '/v3alpha/versionbatch') {
          const { requests } = JSON.parse(String(init?.body)) as {
            requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
          };
          return Response.json({
            responses: requests.map((request) => ({ request })),
            nextPageToken: '',
          });
        }
        if (parsed.hostname === 'rubygems.org') {
          rg429Calls++;
          return new Response('Too Many Requests', { status: 429 });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    const rateLimitedService = new DepsDevService();
    const rateLimitedTargets = Array.from({ length: 15 }, (_, i) => ({
      ecosystem: 'RubyGems',
      name: `rl-gem-${i}`,
      version: '1.0.0-java',
    }));
    const rlResults = await rateLimitedService.verifyBatch(rateLimitedTargets, createMockContext());
    expect(rlResults.every((r) => r?.status === 'unchecked')).toBe(true);
    // At most the initial concurrency wave (<= 4) could be in-flight before 429 short-circuits the rest.
    expect(rg429Calls).toBeLessThanOrEqual(4);
  });

  it('serves cached platform hits without counting against the 20-GET cap, skips deps.dev on warm batch found hits, and handles explicit platform/sparse payloads/5 redirects', async () => {
    let clock = 1_000_000;
    const service = new DepsDevService({ now: () => clock });
    const ctx = createMockContext();
    let depsCalls = 0;
    let rgCalls = 0;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev') {
          depsCalls++;
          if (parsed.pathname === '/v3alpha/versionbatch') {
            const { requests } = JSON.parse(String(init?.body)) as {
              requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
            };
            return Response.json({
              responses: requests.map((request) => ({ request })),
              nextPageToken: '',
            });
          }
          return new Response('not found', { status: 404 });
        }
        if (parsed.hostname === 'rubygems.org') {
          rgCalls++;
          if (parsed.pathname === '/api/v2/rubygems/RedCloth/versions/4.3.2.json') {
            // Sparse payload with no timestamps and no yanked flag
            return Response.json({
              name: 'RedCloth',
              version: '4.3.2',
              platform: 'x86_64-linux',
            });
          }
          if (parsed.pathname === '/api/v2/rubygems/redir-gem/versions/1.0.0.json') {
            return new Response(null, {
              status: 302,
              headers: { location: 'https://rubygems.org/redir-hop/1' },
            });
          }
          const hop = /^\/redir-hop\/(\d+)$/.exec(parsed.pathname);
          if (hop) {
            const n = Number(hop[1]);
            if (n < 5) {
              return new Response(null, {
                status: 302,
                headers: { location: `https://rubygems.org/redir-hop/${n + 1}` },
              });
            }
            return Response.json({
              name: 'redir-gem',
              version: '1.0.0',
              number: '1.0.0',
              platform: 'java',
            });
          }
          const match = /^\/api\/v2\/rubygems\/([^/]+)\/versions\/([^/]+)\.json$/.exec(
            parsed.pathname,
          );
          const name = decodeURIComponent(match?.[1] ?? '');
          if (name.startsWith('cached-nf-')) {
            return new Response('not found', { status: 404 });
          }
          return Response.json({
            name,
            version: decodeURIComponent(match?.[2] ?? ''),
            number: decodeURIComponent(match?.[2] ?? ''),
            platform: parsed.searchParams.get('platform') ?? '',
            version_created_at: '2026-01-01T00:00:00Z',
          });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    // 1. Explicit platform + case-sensitive gem name + sparse payload (omits publishedAt/deprecated)
    expect(
      await service.verifyRelease(
        { ecosystem: 'RubyGems', name: 'RedCloth', version: '4.3.2', platform: 'X86_64-LINUX' },
        ctx,
      ),
    ).toEqual({ status: 'found' });

    // 2. Exactly 5 redirects succeeds
    expect(
      await service.verifyRelease(
        { ecosystem: 'RubyGems', name: 'redir-gem', version: '1.0.0', platform: 'java' },
        ctx,
      ),
    ).toEqual({ status: 'found' });

    // 3. Dot-segment gem name guard avoids path collapse on rubygems.org (0 RubyGems calls)
    const beforeDot = rgCalls;
    expect(
      await service.verifyRelease(
        { ecosystem: 'RubyGems', name: '..', version: '1.0.0', platform: 'java' },
        ctx,
      ),
    ).toEqual({ status: 'not_found' });
    expect(rgCalls).toBe(beforeDot);

    // 4. Warm platform `found` hit in verifyBatch skips deps.dev after 5-min deps.dev TTL expires
    clock += 360_000;
    const beforeWarmBatchDeps = depsCalls;
    const beforeWarmBatchRg = rgCalls;
    expect(
      await service.verifyBatch(
        [{ ecosystem: 'RubyGems', name: 'RedCloth', version: '4.3.2', platform: 'x86_64-linux' }],
        ctx,
      ),
    ).toEqual([{ status: 'found' }]);
    expect(depsCalls).toBe(beforeWarmBatchDeps);
    expect(rgCalls).toBe(beforeWarmBatchRg);

    // 5. Warm cached not_found entries do NOT consume the 20-GET uncached batch cap
    for (let i = 0; i < 3; i++) {
      expect(
        await service.verifyRelease(
          { ecosystem: 'RubyGems', name: `cached-nf-${i}`, version: '1.0.0-java' },
          ctx,
        ),
      ).toEqual({ status: 'not_found' });
    }
    const beforeCapBatchRg = rgCalls;
    const capTargets = [
      ...Array.from({ length: 3 }, (_, i) => ({
        ecosystem: 'RubyGems',
        name: `cached-nf-${i}`,
        version: '1.0.0-java',
      })),
      ...Array.from({ length: 22 }, (_, i) => ({
        ecosystem: 'RubyGems',
        name: `fresh-gem-${i}`,
        version: '1.0.0-java',
      })),
    ];
    const capResults = await service.verifyBatch(capTargets, ctx);
    expect(rgCalls - beforeCapBatchRg).toBe(20);
    expect(capResults.slice(0, 3)).toEqual([
      { status: 'not_found' },
      { status: 'not_found' },
      { status: 'not_found' },
    ]);
    expect(capResults.slice(3, 23).every((r) => r?.status === 'found')).toBe(true);
    expect(capResults.slice(23, 25)).toEqual([{ status: 'unchecked' }, { status: 'unchecked' }]);
  });

  it('coalesces concurrent RubyGems fallback loads across batch and single calls, isolates caller abort, and enforces stalled-stream timeout and shared batchBudgetMs', async () => {
    const sorbetLinux = loadRubyGemsFixture('get-sorbet-static-0.6.13793-x86_64-linux.json');
    const rgEntered = Promise.withResolvers<void>();
    const rgGate = Promise.withResolvers<Response>();
    let rgFetches = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev') {
          if (parsed.pathname === '/v3alpha/versionbatch') {
            const { requests } = JSON.parse(String(init?.body)) as {
              requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
            };
            return Response.json({
              responses: requests.map((request) => ({ request })),
              nextPageToken: '',
            });
          }
          return new Response('not found', { status: 404 });
        }
        rgFetches++;
        rgEntered.resolve();
        return rgGate.promise;
      }),
    );

    const service = new DepsDevService();
    const callerA = new AbortController();
    const callerB = new AbortController();
    const reasonA = new DOMException('Caller A cancelled', 'AbortError');

    const batchA = service.verifyBatch(
      [{ ecosystem: 'RubyGems', name: 'sorbet-static', version: '0.6.13793-x86_64-linux' }],
      createMockContext({ signal: callerA.signal }),
    );
    await rgEntered.promise;
    const singleB = service.verifyRelease(
      {
        ecosystem: 'RubyGems',
        name: 'sorbet-static',
        version: '0.6.13793',
        platform: 'x86_64-linux',
      },
      createMockContext({ signal: callerB.signal }),
    );
    // Let singleB finish its cached deps.dev read and attach to the in-flight RubyGems load.
    for (let i = 0; i < 4; i++) await Promise.resolve();
    expect(rgFetches).toBe(1);

    const aRejected = expect(batchA).rejects.toBe(reasonA);
    callerA.abort(reasonA);
    await aRejected;

    rgGate.resolve(Response.json(sorbetLinux));
    expect(await singleB).toEqual({
      status: 'found',
      publishedAt: '2026-12-18T06:39:07.986Z',
    });

    // Stalled RubyGems 200 stream degrades to unchecked on requestTimeoutMs and cancels the stream
    vi.useFakeTimers();
    let streamCancelled = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev') return new Response('not found', { status: 404 });
        const stream = new ReadableStream<Uint8Array>({
          start() {},
          cancel() {
            streamCancelled = true;
          },
        });
        return new Response(stream, { status: 200 });
      }),
    );
    const timeoutService = new DepsDevService({ requestTimeoutMs: 400 });
    const stalled = timeoutService.verifyRelease(
      { ecosystem: 'RubyGems', name: 'stalled-rg', version: '1.0.0-java' },
      createMockContext(),
    );
    await vi.advanceTimersByTimeAsync(400);
    expect(await stalled).toEqual({ status: 'unchecked' });
    expect(streamCancelled).toBe(true);

    // Shared batchBudgetMs: slow deps.dev consumes budget -> RubyGems degrades to unchecked within shared ceiling
    let rgBudgetCalls = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev') {
          const { requests } = JSON.parse(String(init?.body)) as {
            requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
          };
          return new Promise<Response>((resolve) =>
            setTimeout(
              () =>
                resolve(
                  Response.json({
                    responses: requests.map((request) => ({ request })),
                    nextPageToken: '',
                  }),
                ),
              900,
            ),
          );
        }
        rgBudgetCalls++;
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), {
            once: true,
          });
        });
      }),
    );
    const budgetService = new DepsDevService({ requestTimeoutMs: 5_000, batchBudgetMs: 1_000 });
    const budgetPending = budgetService.verifyBatch(
      [{ ecosystem: 'RubyGems', name: 'budget-rg', version: '1.0.0-java' }],
      createMockContext(),
    );
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await budgetPending).toEqual([{ status: 'unchecked' }]);
    expect(rgBudgetCalls).toBe(1);
  });

  it('clones cached ReleaseVerification objects so caller mutations never poison the cache', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev') {
          if (parsed.pathname === '/v3alpha/versionbatch') {
            return Promise.resolve(
              Response.json({
                responses: [
                  {
                    request: {
                      versionKey: { system: 'RUBYGEMS', name: 'iso-gem', version: '1.0.0' },
                    },
                  },
                ],
              }),
            );
          }
          return Promise.resolve(new Response('not found', { status: 404 }));
        }
        return Promise.resolve(
          Response.json({
            name: 'iso-gem',
            version: '1.0.0',
            platform: 'x86_64-linux',
            version_created_at: '2026-03-03T00:00:00Z',
          }),
        );
      }),
    );

    const svc = new DepsDevService();
    const first = await svc.verifyRelease(
      { ecosystem: 'RubyGems', name: 'iso-gem', version: '1.0.0-x86_64-linux' },
      createMockContext(),
    );
    expect(first).toEqual({ status: 'found', publishedAt: '2026-03-03T00:00:00Z' });
    if (first) {
      first.status = 'not_found';
      first.publishedAt = 'MUTATED';
    }

    const second = await svc.verifyRelease(
      { ecosystem: 'RubyGems', name: 'iso-gem', version: '1.0.0-x86_64-linux' },
      createMockContext(),
    );
    expect(second).toEqual({ status: 'found', publishedAt: '2026-03-03T00:00:00Z' });

    const batch = await svc.verifyBatch(
      [
        { ecosystem: 'RubyGems', name: 'iso-gem', version: '1.0.0-x86_64-linux' },
        { ecosystem: 'RubyGems', name: 'iso-gem', version: '1.0.0-x86_64-linux' },
      ],
      createMockContext(),
    );
    expect(batch).toEqual([
      { status: 'found', publishedAt: '2026-03-03T00:00:00Z' },
      { status: 'found', publishedAt: '2026-03-03T00:00:00Z' },
    ]);
    expect(batch[0]).not.toBe(batch[1]);
  });
});
