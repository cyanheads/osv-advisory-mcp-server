/**
 * @fileoverview Ubuntu package resolution through the real tool and fetch boundary.
 * @module tests/tools/osv-ubuntu-resolution.test
 */

import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { createMockContext, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, expect, it, vi } from 'vitest';
import { osvQueryBatch } from '@/mcp-server/tools/definitions/osv-query-batch.tool.js';
import { osvQueryPackage } from '@/mcp-server/tools/definitions/osv-query-package.tool.js';
import { initOsvApiService, OsvApiService } from '@/services/osv-api/osv-api-service.js';
import { packageBody } from '@/services/osv-api/package-identifier.js';
import { encodeQueryCursor, encodeSourceCursor } from '@/services/osv-api/query-cursor.js';
import { contentText } from '../helpers/markdown.js';
import { defaultCisaKevResponse, loadOsvRecord } from '../helpers/osv-fixtures.js';

const binary = { name: 'libssl3', ecosystem: 'Ubuntu:22.04:LTS', version: '3.0.2-0ubuntu1' };
const source = { ...binary, name: 'openssl' };

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it('resumes an existing Ubuntu source cursor using its original query body', async () => {
  initOsvApiService();
  const body = {
    package: { name: source.name, ecosystem: source.ecosystem },
    version: source.version,
  };
  const fetch = vi.fn().mockResolvedValueOnce(Response.json({}));
  vi.stubGlobal('fetch', fetch);
  const response = await runToolContract(osvQueryPackage, {
    ...source,
    cursor: encodeQueryCursor(body, 'next'),
  });
  expect(response.structuredContent).toMatchObject({
    truncated: false,
    continuationExhausted: true,
  });
  expect(contentText(response)).toContain('exhausted');
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(JSON.parse(fetch.mock.calls[0]?.[1].body)).toEqual({ ...body, page_token: 'next' });
});

it.each([
  { purl: 'pkg:deb/ubuntu/linux@5.15.0-25.25?distro=ubuntu-22.04' },
  { purl: 'pkg:deb/ubuntu/linux?distro=ubuntu-22.04', version: '5.15.0-25.25' },
])('gives restart guidance for a v0.5.1 Ubuntu PURL cursor ($purl)', async (input) => {
  initOsvApiService();
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);
  const oldBody = {
    package: { purl: input.purl },
    ...(input.version === undefined ? {} : { version: input.version }),
  };
  const cursor = encodeQueryCursor(oldBody, 'old-page');
  for (const page of [undefined, { advisoryId: 'UBUNTU-test', path: '/fixedVersions' }]) {
    const response = await runToolContract(osvQueryPackage, { ...input, cursor, page });
    const hint =
      'Omit cursor and repeat the original Ubuntu PURL query to start over with the requested release.';
    expect(response.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor', recovery: { hint } } },
    });
    expect(contentText(response)).toContain(hint);
  }
  expect(fetch).not.toHaveBeenCalled();
});

it('queries the mapped source while echoing the original package on both output surfaces', async () => {
  initOsvApiService();
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ results: [{ source_names: ['openssl'] }] }))
    .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'UBUNTU-mapped' }] }));
  vi.stubGlobal('fetch', fetch);
  const response = await runToolContract(osvQueryPackage, binary);
  expect(response.structuredContent).toMatchObject({
    queryMeta: { package: binary.name, sourceNames: ['openssl'] },
    vulns: [{ id: 'UBUNTU-mapped' }],
  });
  expect(contentText(response)).toContain('openssl');
  expect(contentText(response)).toContain(binary.name);
  expect(fetch.mock.calls.map(([, init]) => JSON.parse(init.body))).toEqual([
    { ecosystem: 'Ubuntu:22.04', binary_names: ['libssl3'] },
    { package: { name: source.name, ecosystem: binary.ecosystem }, version: binary.version },
  ]);
});

it('deduplicates batch names by release and keeps one row per input across source lookups', async () => {
  initOsvApiService();
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({ results: [{ source_names: ['openssl', 'openssl-fips'] }] }),
    )
    .mockResolvedValueOnce(
      Response.json({
        results: [
          { vulns: [{ id: 'UBUNTU-mapped' }] },
          { vulns: [{ id: 'UBUNTU-mapped' }] },
          {},
          {},
        ],
      }),
    )
    .mockResolvedValueOnce(Response.json({ id: 'UBUNTU-mapped' }));
  vi.stubGlobal('fetch', fetch);
  const pro = { ...binary, ecosystem: 'Ubuntu:Pro:22.04:LTS' };
  const response = await runToolContract(osvQueryBatch, { packages: [binary, pro] });
  expect(response.structuredContent).toMatchObject({
    results: [
      {
        name: binary.name,
        sourceNames: ['openssl', 'openssl-fips'],
        vulns: [{ id: 'UBUNTU-mapped' }],
      },
      {
        name: pro.name,
        ecosystem: pro.ecosystem,
        sourceNames: ['openssl', 'openssl-fips'],
        vulns: [],
      },
    ],
    summary: { cleanCount: 1, vulnerableRows: [0] },
  });
  expect(contentText(response)).toContain('openssl-fips');
  expect(fetch).toHaveBeenCalledTimes(3);
  expect(JSON.parse(fetch.mock.calls[0]?.[1].body)).toEqual({
    ecosystem: 'Ubuntu:22.04',
    binary_names: ['libssl3'],
  });
  expect(JSON.parse(fetch.mock.calls[1]?.[1].body)).toMatchObject({
    queries: [binary.ecosystem, 'Ubuntu:22.04'].flatMap((ecosystem) =>
      ['openssl', 'openssl-fips'].map((name) => ({ package: { name, ecosystem } })),
    ),
  });
});

it('spends one page per original row and continues across source boundaries from a native batch', async () => {
  initOsvApiService({ maxQueryPages: 1 });
  const record = {
    id: 'UBUNTU-shared',
    affected: [
      ['openssl', binary.ecosystem, '2'],
      ['openssl-fips', binary.ecosystem, '3'],
      ['openssl', 'Ubuntu:18.04:LTS', '4'],
    ].map(([name, ecosystem, fixed]) => ({
      package: { name, ecosystem },
      ranges: [{ type: 'ECOSYSTEM', events: [{ fixed }] }],
    })),
  };
  const queries: Array<{ package: { name: string }; page_token?: string }> = [];
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    switch (new URL(url).pathname) {
      case '/v1experimental/ubuntu/binary-to-source':
        // Upstream order and duplicate names need not be stable.
        return Response.json({
          results: [{ source_names: ['openssl-fips', 'openssl', 'openssl'] }],
        });
      case '/v1/querybatch': {
        const body = JSON.parse(String(init?.body));
        expect(body.queries).toHaveLength(1);
        queries.push(...body.queries);
        return Response.json({ results: [{ next_page_token: 'openssl-token' }] });
      }
      case '/v1/query': {
        const query = JSON.parse(String(init?.body));
        queries.push(query);
        return Response.json(query.page_token ? {} : { vulns: [record] });
      }
      case '/v1/vulns/UBUNTU-shared':
        return Response.json(record);
      default:
        throw new Error('Unexpected request');
    }
  });
  vi.stubGlobal('fetch', fetch);

  const batch = await runToolContract(osvQueryBatch, { packages: [binary] });
  const firstCursor = osvQueryBatch.output.parse(batch.structuredContent).results?.[0]?.nextCursor;
  expect(batch.structuredContent).toMatchObject({ summary: { cleanCount: 0, truncatedRows: [0] } });
  expect(contentText(batch)).toContain(String(firstCursor));

  const second = await runToolContract(osvQueryPackage, { ...binary, cursor: firstCursor });
  const secondCursor = osvQueryPackage.output.parse(second.structuredContent).nextCursor;
  expect(second.structuredContent).toMatchObject({ truncated: true, vulns: [] });
  expect(contentText(second)).toContain(String(secondCursor));

  const third = await runToolContract(osvQueryPackage, { ...binary, cursor: secondCursor });
  expect(third.structuredContent).toMatchObject({
    truncated: false,
    vulns: [{ id: record.id, fixedVersions: ['2', '3'] }],
  });
  expect(contentText(third)).toContain('Fixed in 2, 3');
  expect(queries.map(({ package: { name }, page_token }) => [name, page_token])).toEqual([
    ['openssl', undefined],
    ['openssl', 'openssl-token'],
    ['openssl-fips', undefined],
  ]);

  const page = { advisoryId: record.id, path: '/fixedVersions' };
  const field = await runToolContract(osvQueryPackage, { ...binary, cursor: secondCursor, page });
  expect(field.structuredContent).toMatchObject({
    page: { entries: [{ value: '2' }, { value: '3' }] },
  });
  expect(contentText(field)).toContain('3');
  const pastEnd = await runToolContract(osvQueryPackage, {
    ...binary,
    cursor: secondCursor,
    page: { ...page, offset: 3 },
  });
  expect(pastEnd.structuredContent).toMatchObject({ page: { entries: [], nextOffset: null } });
});

it.each([false, true])(
  'rejects invented source names before advisory requests (field page: %s)',
  async (fieldPage) => {
    initOsvApiService();
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ results: [{ source_names: ['openssl'] }] }));
    vi.stubGlobal('fetch', fetch);
    const cursor = encodeSourceCursor(packageBody(binary), [{ name: 'unverified-source' }]);
    const response = await runToolContract(osvQueryPackage, {
      ...binary,
      cursor,
      ...(fieldPage ? { page: { advisoryId: 'OSV-id', path: '/fixedVersions' } } : {}),
    });
    expect(response.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor' } },
    });
    expect(contentText(response)).toContain('same effective package query');
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(String(fetch.mock.calls[0]?.[0])).toContain('/binary-to-source');
  },
);

it('rejects v2 cursors for non-Ubuntu packages without I/O', async () => {
  initOsvApiService();
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);
  const input = { name: 'demo', ecosystem: 'npm', version: '1.0.0' };
  const cursor = encodeSourceCursor(packageBody(input), [{ name: 'unverified-source' }]);
  const response = await runToolContract(osvQueryPackage, {
    ...input,
    cursor,
    page: { advisoryId: 'OSV-id', path: '/fixedVersions' },
  });
  expect(response.structuredContent).toMatchObject({
    error: { data: { reason: 'invalid_cursor' } },
  });
  expect(fetch).not.toHaveBeenCalled();
});

it('reports malformed mapping fallbacks as inconclusive on both tools', async () => {
  initOsvApiService();
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ results: [] }))
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(Response.json({ results: [] }))
    .mockResolvedValueOnce(Response.json({ results: [{}] }));
  vi.stubGlobal('fetch', fetch);
  const single = await runToolContract(osvQueryPackage, binary);
  expect(single.structuredContent).toMatchObject({
    queryMeta: { sourceNames: [binary.name], sourceResolutionUnavailable: true },
    vulns: [],
  });
  expect(contentText(single)).toContain('Ubuntu source resolution was unavailable');
  expect(contentText(single)).not.toContain('No known vulnerabilities');
  const batch = await runToolContract(osvQueryBatch, { packages: [binary] });
  expect(batch.structuredContent).toMatchObject({
    results: [{ ...binary, sourceResolutionUnavailable: true, vulnCount: 0 }],
    summary: { cleanCount: 0 },
  });
  expect(contentText(batch)).toContain(
    `\`${binary.name}\` @ \`${binary.version}\` (${binary.ecosystem}) — Ubuntu source resolution unavailable. No findings.`,
  );
  expect(contentText(batch)).toMatch(/resolution (?:was )?unavailable/i);
  expect(contentText(batch)).not.toContain('— clean');
  expect(fetch).toHaveBeenCalledTimes(4);
});

it('preserves rate-limit failure without attempting an original-name fallback', async () => {
  vi.useFakeTimers();
  initOsvApiService();
  const fetch = vi.fn(async (_url: string) => Response.json({}, { status: 429 }));
  vi.stubGlobal('fetch', fetch);
  const pending = runToolContract(osvQueryPackage, binary);
  await vi.runAllTimersAsync();
  const response = await pending;
  expect(response.structuredContent).toMatchObject({
    error: { code: JsonRpcErrorCode.RateLimited },
  });
  expect(contentText(response)).toContain('429');
  expect(fetch.mock.calls.every(([url]) => String(url).endsWith('/binary-to-source'))).toBe(true);
});

it('bounds mapping and native advisory request windows independently after source expansion', async () => {
  const mapSizes: number[] = [];
  const querySizes: number[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body));
      if (new URL(url).pathname.endsWith('/binary-to-source')) {
        mapSizes.push(body.binary_names.length);
        return Response.json({
          results: body.binary_names.map((name: string) =>
            name === 'binary-0' ? { source_names: ['source-a', 'source-b'] } : {},
          ),
        });
      }
      expect(new URL(url).pathname).toBe('/v1/querybatch');
      querySizes.push(body.queries.length);
      return Response.json({ results: body.queries.map(() => ({})) });
    }),
  );
  const packages = Array.from({ length: 1001 }, (_, index) => ({
    ...binary,
    name: `binary-${index}`,
  }));
  const rows = await new OsvApiService().queryBatch(packages, createMockContext());
  expect(mapSizes).toEqual([1000, 1]);
  expect(querySizes).toEqual([1000, 2]);
  expect(rows).toHaveLength(1001);
  expect(rows[0]).toMatchObject({
    name: 'binary-0',
    sourceNames: ['source-a', 'source-b'],
    error: null,
  });
  expect(rows.at(-1)).toMatchObject({
    name: 'binary-1000',
    sourceNames: ['binary-1000'],
    error: null,
  });
});

it('propagates cancellation during mapping without performing advisory I/O', async () => {
  initOsvApiService();
  const controller = new AbortController();
  const fetch = vi.fn(async (_url: string) => {
    controller.abort();
    return Response.json({ results: [{}] });
  });
  vi.stubGlobal('fetch', fetch);
  const response = await runToolContract(osvQueryPackage, binary, {
    context: { signal: controller.signal },
  });
  expect(response.structuredContent).toMatchObject({
    error: { code: JsonRpcErrorCode.RequestCancelled },
  });
  expect(contentText(response)).toMatch(/cancel|abort/i);
  expect(fetch).toHaveBeenCalledTimes(1);
});

it('maps exact Ubuntu named variants and pre-10 releases and scopes fixedVersions/severitySource (#89)', async () => {
  initOsvApiService();
  const fipsEco = 'Ubuntu:Pro:FIPS-updates:16.04:LTS';
  const record = {
    id: 'UBUNTU-CVE-2019-1563',
    summary: 'OpenSSL padding oracle',
    affected: [
      {
        package: { name: 'openssl', ecosystem: 'Ubuntu:16.04:LTS' },
        severity: [{ type: 'Ubuntu', score: 'low' }],
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.0.2g-other' }] }],
      },
      {
        package: { name: 'openssl', ecosystem: fipsEco },
        severity: [{ type: 'Ubuntu', score: 'high' }],
        ranges: [
          {
            type: 'ECOSYSTEM',
            events: [{ introduced: '0' }, { fixed: '1.0.2g-1ubuntu4.fips.4.13.2' }],
          },
        ],
      },
    ],
  };
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = new URL(url).pathname;
    if (path === `/v1/vulns/${record.id}`) return Response.json(record);
    const body = JSON.parse(String(init?.body));
    if (path === '/v1experimental/ubuntu/binary-to-source') {
      return Response.json({
        results: body.binary_names.map((name: string) =>
          name === 'libssl1.0.0' ? { source_names: ['openssl'] } : {},
        ),
      });
    }
    if (path === '/v1/query') return Response.json({ vulns: [record] });
    if (path === '/v1/querybatch')
      return Response.json({ results: [{ vulns: [{ id: record.id }] }] });
    throw new Error(`Unexpected request: ${url}`);
  });
  vi.stubGlobal('fetch', fetch);

  const input = {
    name: 'libssl1.0.0',
    ecosystem: 'Ubuntu:Pro:FIPS-updates:16.04',
    version: '1.0.2g-1ubuntu4.fips.4.13.1',
  };
  const single = await runToolContract(osvQueryPackage, input);
  expect(single.structuredContent).toMatchObject({
    queryMeta: {
      package: 'libssl1.0.0',
      ecosystem: fipsEco,
      sourceNames: ['openssl'],
      vulnCount: 1,
    },
    vulns: [
      {
        id: record.id,
        fixedVersions: ['1.0.2g-1ubuntu4.fips.4.13.2'],
        severityLabel: 'HIGH',
        severitySource: { type: 'Ubuntu', score: 'high' },
      },
    ],
  });
  expect(contentText(single)).toContain('Fixed in 1.0.2g-1ubuntu4.fips.4.13.2');
  expect(contentText(single)).toContain('openssl');
  expect(
    fetch.mock.calls.map(([url, init]) => [
      new URL(String(url)).pathname,
      JSON.parse(String(init?.body)),
    ]),
  ).toEqual([
    [
      '/v1experimental/ubuntu/binary-to-source',
      { ecosystem: 'Ubuntu:16.04', binary_names: ['libssl1.0.0'] },
    ],
    ['/v1/query', { package: { name: 'openssl', ecosystem: fipsEco }, version: input.version }],
  ]);

  const batch = await runToolContract(osvQueryBatch, { packages: [input] });
  expect(batch.structuredContent).toMatchObject({
    results: [
      {
        name: 'libssl1.0.0',
        ecosystem: fipsEco,
        sourceNames: ['openssl'],
        vulnerable: true,
        vulns: [
          {
            id: record.id,
            fixedVersions: ['1.0.2g-1ubuntu4.fips.4.13.2'],
            severityLabel: 'HIGH',
            severitySource: { type: 'Ubuntu', score: 'high' },
          },
        ],
      },
    ],
    summary: { vulnerableCount: 1, cleanCount: 0 },
  });
});

it('flags unverified Ubuntu variants inconclusive on both tools and keeps verified variants clean (#88)', async () => {
  initOsvApiService();
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = new URL(url).pathname;
    const body = JSON.parse(String(init?.body));
    if (path === '/v1experimental/ubuntu/binary-to-source') {
      return Response.json({ results: body.binary_names.map(() => ({})) });
    }
    if (path === '/v1/query') return Response.json({});
    if (path === '/v1/querybatch') return Response.json({ results: body.queries.map(() => ({})) });
    throw new Error(`Unexpected request: ${url}`);
  });
  vi.stubGlobal('fetch', fetch);

  const unverified = {
    name: 'openssl',
    ecosystem: 'Ubuntu:ESM:16.04',
    version: '1.0.2g-1ubuntu4.20',
  };
  const verified = {
    name: 'openssl',
    ecosystem: 'Ubuntu:Nvidia-BlueField:24.04',
    version: '3.0.13-0ubuntu3',
  };

  const single = await runToolContract(osvQueryPackage, unverified);
  expect(single.structuredContent).toMatchObject({
    vulns: [],
    queryMeta: {
      ecosystem: 'Ubuntu:ESM:16.04',
      unverifiedEcosystemSuffix: true,
      vulnCount: 0,
    },
  });
  expect(single.structuredContent).not.toHaveProperty('notice');
  expect(contentText(single)).toContain('unverified variant or variant-release stream');
  expect(contentText(single)).not.toContain('No known vulnerabilities');

  const verifiedSingle = await runToolContract(osvQueryPackage, verified);
  expect(verifiedSingle.structuredContent).toMatchObject({
    vulns: [],
    queryMeta: { ecosystem: 'Ubuntu:Nvidia-BlueField:24.04:LTS', vulnCount: 0 },
    notice: expect.stringContaining('No known vulnerabilities'),
  });
  expect((verifiedSingle.structuredContent as { queryMeta?: object }).queryMeta).not.toHaveProperty(
    'unverifiedEcosystemSuffix',
  );

  const batch = await runToolContract(osvQueryBatch, { packages: [unverified, verified] });
  expect(batch.structuredContent).toMatchObject({
    results: [
      { ecosystem: 'Ubuntu:ESM:16.04', unverifiedEcosystemSuffix: true, vulnCount: 0 },
      { ecosystem: 'Ubuntu:Nvidia-BlueField:24.04:LTS', vulnCount: 0 },
    ],
    summary: {
      cleanCount: 1,
      errorCount: 0,
      unverifiedEcosystemSuffixRowRanges: '0',
    },
  });
  expect(contentText(batch)).toContain('unverifiedEcosystemSuffixRowRanges: 0');
  expect(contentText(batch)).toContain('unverified variant or variant-release stream');
  expect(contentText(batch)).not.toMatch(/Ubuntu:ESM:16\.04\) — clean/);
  expect(contentText(batch)).toContain('(Ubuntu:Nvidia-BlueField:24.04:LTS) — clean');
});

it.each([
  ['Ubuntu:Pro:FIPS:18.04:LTS', 'Ubuntu:18.04'],
  ['Ubuntu:Pro:FIPS-updates:22.04:LTS', 'Ubuntu:22.04'],
  ['Ubuntu:Nvidia-BlueField:24.04:LTS', 'Ubuntu:24.04'],
  ['Ubuntu:6.06:LTS', 'Ubuntu:6.06'],
  ['Ubuntu:8.04:LTS', 'Ubuntu:8.04'],
  ['Ubuntu:dapper', 'Ubuntu:6.06'],
] as const)(
  'maps exact binary queries on %s via %s in 2 requests and marks unavailable mapping inconclusive (#89)',
  async (ecosystem, mappingEcosystem) => {
    initOsvApiService();
    const expectedEco = ecosystem === 'Ubuntu:dapper' ? 'Ubuntu:6.06:LTS' : ecosystem;
    const mappedFetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ results: [{ source_names: ['openssl'] }] }))
      .mockResolvedValueOnce(Response.json({}));
    vi.stubGlobal('fetch', mappedFetch);

    const input = { name: 'libssl-bin', ecosystem, version: '1.0.0-1' };
    const clean = await runToolContract(osvQueryPackage, input);
    expect(clean.structuredContent).toMatchObject({
      queryMeta: { ecosystem: expectedEco, sourceNames: ['openssl'], vulnCount: 0 },
      notice: expect.stringContaining('No known vulnerabilities'),
    });
    expect(mappedFetch).toHaveBeenCalledTimes(2);
    expect(
      mappedFetch.mock.calls.map(([url, init]) => [
        new URL(String(url)).pathname,
        JSON.parse(String(init?.body)),
      ]),
    ).toEqual([
      [
        '/v1experimental/ubuntu/binary-to-source',
        { ecosystem: mappingEcosystem, binary_names: ['libssl-bin'] },
      ],
      ['/v1/query', { package: { name: 'openssl', ecosystem: expectedEco }, version: '1.0.0-1' }],
    ]);

    const unavailableFetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ results: [] }))
      .mockResolvedValueOnce(Response.json({}))
      .mockResolvedValueOnce(Response.json({ results: [] }))
      .mockResolvedValueOnce(Response.json({ results: [{}] }));
    vi.stubGlobal('fetch', unavailableFetch);

    const singleUnavail = await runToolContract(osvQueryPackage, input);
    expect(singleUnavail.structuredContent).toMatchObject({
      queryMeta: {
        ecosystem: expectedEco,
        sourceNames: ['libssl-bin'],
        sourceResolutionUnavailable: true,
      },
      vulns: [],
    });
    expect(singleUnavail.structuredContent).not.toHaveProperty('notice');
    expect(contentText(singleUnavail)).toContain('Ubuntu source resolution was unavailable');
    expect(contentText(singleUnavail)).not.toContain('No known vulnerabilities');

    const batchUnavail = await runToolContract(osvQueryBatch, { packages: [input] });
    expect(batchUnavail.structuredContent).toMatchObject({
      results: [{ ecosystem: expectedEco, sourceResolutionUnavailable: true, vulnCount: 0 }],
      summary: { cleanCount: 0, sourceResolutionUnavailableRowRanges: '0' },
    });
    expect(contentText(batchUnavail)).not.toContain('— clean');
  },
);

it.each([
  { purl: 'pkg:deb/ubuntu/libssl0.9.8@0.9.8g-4ubuntu3?distro=ubuntu-6.06', release: 'Ubuntu:6.06' },
  { purl: 'pkg:deb/ubuntu/libssl0.9.8@0.9.8g-4ubuntu3?distro=ubuntu-8.04', release: 'Ubuntu:8.04' },
  {
    purl: 'pkg:deb/ubuntu/libssl0.9.8?distro=ubuntu-8.04',
    version: '0.9.8g-4ubuntu3',
    release: 'Ubuntu:8.04',
  },
])(
  'maps exact pre-10 numeric Ubuntu PURL ($purl) and gives legacy cursor restart guidance (#89)',
  async ({ purl, version, release }) => {
    initOsvApiService();
    const input = version === undefined ? { purl } : { purl, version };
    const oldBody = {
      package: { purl },
      ...(version === undefined ? {} : { version }),
    };
    const legacyCursor = encodeQueryCursor(oldBody, 'legacy-page');
    const noIoFetch = vi.fn();
    vi.stubGlobal('fetch', noIoFetch);
    const restart = await runToolContract(osvQueryPackage, { ...input, cursor: legacyCursor });
    const hint =
      'Omit cursor and repeat the original Ubuntu PURL query to start over with the requested release.';
    expect(restart.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor', recovery: { hint } } },
    });
    expect(contentText(restart)).toContain(hint);
    expect(noIoFetch).not.toHaveBeenCalled();

    const liveFetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ results: [{ source_names: ['openssl'] }] }))
      .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'UBUNTU-PRE10' }] }));
    vi.stubGlobal('fetch', liveFetch);
    const mapped = await runToolContract(osvQueryPackage, input);
    expect(mapped.structuredContent).toMatchObject({
      queryMeta: {
        package: 'libssl0.9.8',
        ecosystem: release,
        purl,
        sourceNames: ['openssl'],
        vulnCount: 1,
      },
      vulns: [{ id: 'UBUNTU-PRE10' }],
    });
    expect(
      liveFetch.mock.calls.map(([url, init]) => [
        new URL(String(url)).pathname,
        JSON.parse(String(init?.body)),
      ]),
    ).toEqual([
      [
        '/v1experimental/ubuntu/binary-to-source',
        { ecosystem: release, binary_names: ['libssl0.9.8'] },
      ],
      [
        '/v1/query',
        { package: { name: 'openssl', ecosystem: release }, version: '0.9.8g-4ubuntu3' },
      ],
    ]);
  },
);

it('resumes an existing v1 cursor on Ubuntu:Pro:FIPS-updates:16.04:LTS without calling binary-to-source (#89)', async () => {
  initOsvApiService();
  const input = {
    name: 'openssl',
    ecosystem: 'Ubuntu:Pro:FIPS-updates:16.04:LTS',
    version: '1.0.2g-1ubuntu4.fips.4.13.1',
  };
  const body = {
    package: { name: input.name, ecosystem: input.ecosystem },
    version: input.version,
  };
  const fetch = vi.fn().mockResolvedValueOnce(Response.json({}));
  vi.stubGlobal('fetch', fetch);
  const response = await runToolContract(osvQueryPackage, {
    ...input,
    cursor: encodeQueryCursor(body, 'v1-token'),
  });
  expect(response.structuredContent).toMatchObject({
    truncated: false,
    continuationExhausted: true,
  });
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(JSON.parse(String(fetch.mock.calls[0]?.[1]?.body))).toEqual({
    ...body,
    page_token: 'v1-token',
  });
});

it('handles unverified Ubuntu variants in combination with mapping failure, findings, advisoryId, and batch FAILED_ROW_FIELDS (#88)', async () => {
  initOsvApiService();
  const unverified = {
    name: 'libssl1.0.0',
    ecosystem: 'Ubuntu:Custom:22.04:LTS',
    version: '3.0.2-0ubuntu1',
  };
  const malformed = { name: 'openssl', ecosystem: 'Ubuntu:LTS:22.04', version: '3.0.2-0ubuntu1' };
  const verified = {
    name: 'openssl',
    ecosystem: 'Ubuntu:Pro:Realtime:22.04',
    version: '3.0.2-0ubuntu1',
  };
  const advisory = { id: 'UBUNTU-CUSTOM-1', summary: 'Custom stream advisory' };

  const singleFetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ results: [] }))
    .mockResolvedValueOnce(Response.json({ vulns: [advisory] }))
    .mockResolvedValueOnce(Response.json({ results: [] }))
    .mockResolvedValueOnce(Response.json(advisory));
  vi.stubGlobal('fetch', singleFetch);

  const combined = await runToolContract(osvQueryPackage, unverified);
  expect(combined.structuredContent).toMatchObject({
    vulns: [{ id: advisory.id }],
    queryMeta: {
      ecosystem: 'Ubuntu:Custom:22.04:LTS',
      sourceNames: ['libssl1.0.0'],
      sourceResolutionUnavailable: true,
      unverifiedEcosystemSuffix: true,
      vulnCount: 1,
    },
  });
  expect(contentText(combined)).toContain('Ubuntu source resolution was unavailable');
  expect(contentText(combined)).toContain('unverified variant or variant-release stream');
  expect(contentText(combined)).toContain(advisory.id);

  const advisoryPage = await runToolContract(osvQueryPackage, {
    ...unverified,
    page: { advisoryId: advisory.id, path: '/summary' },
  });
  expect(advisoryPage.structuredContent).toMatchObject({
    page: { text: advisory.summary },
    notice: expect.stringContaining('unverified variant or variant-release stream'),
  });
  expect(contentText(advisoryPage)).toContain('Ubuntu source resolution was unavailable');
  expect(contentText(advisoryPage)).toContain('unverified variant or variant-release stream');

  // Mixed batch: malformed suffix error row, unverified row whose advisory hydration fails, verified clean row.
  const batchFetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = new URL(url).pathname;
    if (path === '/v1/vulns/UBUNTU-FAIL') return Response.json({}, { status: 404 });
    const body = JSON.parse(String(init?.body));
    if (path === '/v1experimental/ubuntu/binary-to-source') {
      return Response.json({ results: body.binary_names.map(() => ({})) });
    }
    if (path === '/v1/querybatch') {
      return Response.json({
        results: body.queries.map((q: { package: { ecosystem: string } }) =>
          q.package.ecosystem === 'Ubuntu:Custom:22.04:LTS'
            ? { vulns: [{ id: 'UBUNTU-FAIL' }] }
            : {},
        ),
      });
    }
    throw new Error(`Unexpected request: ${url}`);
  });
  vi.stubGlobal('fetch', batchFetch);

  const packages = [malformed, unverified, verified];
  const batch = await runToolContract(osvQueryBatch, { packages });
  expect(batch.structuredContent).toMatchObject({
    results: [
      { error: expect.stringContaining('Ubuntu:22.04:LTS') },
      {
        ecosystem: 'Ubuntu:Custom:22.04:LTS',
        unverifiedEcosystemSuffix: true,
        error: 'OSV could not retrieve advisory UBUNTU-FAIL.',
      },
      { ecosystem: 'Ubuntu:Pro:Realtime:22.04:LTS', error: null, vulnCount: 0 },
    ],
    summary: {
      cleanCount: 1,
      errorCount: 2,
      errorRows: [0, 1],
      unverifiedEcosystemSuffixRowRanges: '1',
    },
  });

  // FAILED_ROW_FIELDS: /results/1/unverifiedEcosystemSuffix stays readable while /results/1/vulns throws the lookup error.
  const flagPage = await runToolContract(osvQueryBatch, {
    packages,
    page: { path: '/results/1/unverifiedEcosystemSuffix' },
  });
  expect(flagPage.isError).not.toBe(true);
  expect(flagPage.structuredContent).toMatchObject({
    page: { type: 'scalar', total: 1, entries: [{ key: '', value: true }] },
  });
  expect(contentText(flagPage)).toContain('{"key":"","value":true}');

  const vulnsPage = await runToolContract(osvQueryBatch, {
    packages,
    page: { path: '/results/1/vulns' },
  });
  expect(vulnsPage).toMatchObject({
    isError: true,
    structuredContent: {
      error: {
        code: JsonRpcErrorCode.ServiceUnavailable,
        message: 'OSV could not retrieve advisory UBUNTU-FAIL.',
      },
    },
  });
});

it('flags unpopulated named Ubuntu variant-release pairs inconclusive and keeps error hints populated (#93)', async () => {
  initOsvApiService();
  const fipsUnpop = {
    name: 'openssl',
    ecosystem: 'Ubuntu:Pro:FIPS:22.04:LTS',
    version: '3.0.2-0ubuntu1.10+Fips1',
  };
  const bluefieldUnpop = {
    name: 'linux-bluefield',
    ecosystem: 'Ubuntu:Nvidia-BlueField:20.04',
    version: '5.4.0-1023.26',
  };
  const fipsPopulated = {
    name: 'openssl',
    ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS',
    version: '3.0.2-0ubuntu1.10+Fips1',
  };

  const noIoFetch = vi.fn();
  vi.stubGlobal('fetch', noIoFetch);
  for (const [badEcosystem, expectedHint, forbiddenHint] of [
    [
      'Ubuntu:Pro:FIPS:jammy',
      'Ubuntu:Pro:FIPS-updates:22.04:LTS or Ubuntu:Pro:FIPS-preview:22.04:LTS',
      'Ubuntu:Pro:FIPS:20.04:LTS',
    ],
    ['Ubuntu:Pro:FIPS', 'Ubuntu:Pro:FIPS:20.04:LTS', 'Ubuntu:Pro:FIPS:22.04:LTS'],
    [
      'Ubuntu:Pro:FIPS:22.04:',
      'Ubuntu:Pro:FIPS-updates:22.04:LTS or Ubuntu:Pro:FIPS-preview:22.04:LTS',
      'Ubuntu:Pro:FIPS:20.04:LTS',
    ],
    ['Ubuntu:Pro:FIPS:noble', 'Ubuntu:Pro:FIPS-updates:24.04:LTS', 'Ubuntu:Pro:FIPS:20.04:LTS'],
    [
      'Ubuntu:Pro:Realtime:focal',
      'Ubuntu:20.04 or Ubuntu:Pro:20.04:LTS',
      'Ubuntu:Pro:Realtime:22.04:LTS',
    ],
    [
      'Ubuntu:Nvidia-BlueField:focal',
      'Ubuntu:20.04 or Ubuntu:Pro:20.04:LTS',
      'Ubuntu:Nvidia-BlueField:22.04:LTS',
    ],
    [
      'Ubuntu:Pro:FIPS-updates:24.10:LTS',
      'Ubuntu:24.10 for this non-LTS release',
      'Ubuntu:Pro:FIPS-updates:22.04:LTS',
    ],
    ['Ubuntu:Pro:FIPS:44.04:', 'Ubuntu:44.04', 'Ubuntu:Pro:44.04'],
    ['Ubuntu:oracular:lts', 'Ubuntu:24.10 for this non-LTS release', 'Ubuntu:22.04:LTS'],
  ] as const) {
    const err = await runToolContract(osvQueryPackage, {
      name: 'openssl',
      ecosystem: badEcosystem,
      version: '3.0.2-0ubuntu1.10+Fips1',
    });
    expect(err.isError).toBe(true);
    expect(err.structuredContent).toMatchObject({
      error: {
        message: expect.stringContaining(expectedHint),
        data: { reason: 'invalid_ecosystem_suffix' },
      },
    });
    const text = contentText(err);
    const guidance = text.slice(text.indexOf('Use '));
    expect(guidance).toContain(expectedHint);
    expect(guidance).not.toContain(forbiddenHint);
    expect(guidance).not.toContain('Ubuntu:Pro:FIPS:22.04:LTS');
  }
  expect(noIoFetch).not.toHaveBeenCalled();

  const advisory = {
    id: 'UBUNTU-UNPOP-BIG',
    summary: 'x'.repeat(24_000),
  };
  const infoAdvisory = {
    id: 'UBUNTU-UNPOP-INFO',
    summary: 'Informational advisory',
    affected: [
      {
        package: { name: 'linux-bluefield', ecosystem: 'Ubuntu:Nvidia-BlueField:20.04:LTS' },
        database_specific: { informational: 'unmaintained' },
      },
    ],
  };
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = new URL(url).pathname;
    if (path === `/v1/vulns/${advisory.id}`) return Response.json(advisory);
    if (path === `/v1/vulns/${infoAdvisory.id}`) return Response.json(infoAdvisory);
    const body = JSON.parse(String(init?.body));
    if (path === '/v1experimental/ubuntu/binary-to-source') {
      return Response.json({ results: body.binary_names.map(() => ({})) });
    }
    if (path === '/v1/query') {
      return Response.json(
        body.package.ecosystem === 'Ubuntu:Nvidia-BlueField:20.04:LTS' ? { vulns: [advisory] } : {},
      );
    }
    if (path === '/v1/querybatch') {
      return Response.json({
        results: body.queries.map((q: { package: { ecosystem: string } }) =>
          q.package.ecosystem === 'Ubuntu:Nvidia-BlueField:20.04:LTS'
            ? { vulns: [{ id: infoAdvisory.id }] }
            : {},
        ),
      });
    }
    throw new Error(`Unexpected request: ${url}`);
  });
  vi.stubGlobal('fetch', fetch);

  const single = await runToolContract(osvQueryPackage, fipsUnpop);
  expect(single.structuredContent).toMatchObject({
    vulns: [],
    queryMeta: {
      ecosystem: 'Ubuntu:Pro:FIPS:22.04:LTS',
      unverifiedEcosystemSuffix: true,
      vulnCount: 0,
    },
  });
  expect(single.structuredContent).not.toHaveProperty('notice');
  expect(contentText(single)).toContain('unverified variant or variant-release stream');
  expect(contentText(single)).not.toContain('No known vulnerabilities');

  const overflow = await runToolContract(osvQueryPackage, bluefieldUnpop);
  expect(overflow.structuredContent).toMatchObject({
    preview: {
      queryMeta: {
        ecosystem: 'Ubuntu:Nvidia-BlueField:20.04:LTS',
        unverifiedEcosystemSuffix: true,
        vulnCount: 1,
      },
    },
  });
  expect(contentText(overflow)).toContain('"unverifiedEcosystemSuffix":true');

  const field = await runToolContract(osvQueryPackage, {
    ...bluefieldUnpop,
    page: { path: '/queryMeta/unverifiedEcosystemSuffix' },
  });
  expect(field.structuredContent).toMatchObject({
    page: { type: 'scalar', entries: [{ key: '', value: true }] },
  });

  const advisoryPage = await runToolContract(osvQueryPackage, {
    ...bluefieldUnpop,
    page: { advisoryId: advisory.id, path: '/id' },
  });
  expect(advisoryPage.structuredContent).toMatchObject({
    page: { text: advisory.id },
    notice: expect.stringContaining('unverified variant or variant-release stream'),
  });
  expect(contentText(advisoryPage)).toContain('unverified variant or variant-release stream');

  const batch = await runToolContract(osvQueryBatch, {
    packages: [fipsUnpop, bluefieldUnpop, fipsPopulated],
  });
  expect(batch.structuredContent).toMatchObject({
    results: [
      { ecosystem: 'Ubuntu:Pro:FIPS:22.04:LTS', unverifiedEcosystemSuffix: true, vulnCount: 0 },
      {
        ecosystem: 'Ubuntu:Nvidia-BlueField:20.04:LTS',
        unverifiedEcosystemSuffix: true,
        vulnCount: 1,
      },
      { ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS', vulnCount: 0 },
    ],
    summary: {
      cleanCount: 1,
      informationalOnlyRows: [],
      unverifiedEcosystemSuffixRowRanges: '0-1',
    },
  });
  expect(contentText(batch)).toContain('unverifiedEcosystemSuffixRowRanges: 0-1');
  expect(contentText(batch)).not.toMatch(/Ubuntu:Pro:FIPS:22\.04:LTS\) — clean/);
  expect(contentText(batch)).toContain('(Ubuntu:Pro:FIPS-updates:22.04:LTS) — clean');
});

it('scopes and maps exact Ubuntu PURL codename, stream, padded, and uppercase numeric distros (#94)', async () => {
  initOsvApiService();
  const record = {
    id: 'UBUNTU-CVE-2022-1292',
    affected: [
      {
        package: { name: 'openssl', ecosystem: 'Ubuntu:20.04:LTS' },
        severity: [{ type: 'Ubuntu', score: 'low' }],
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.1.1f-1ubuntu2.13' }] },
        ],
      },
      {
        package: { name: 'openssl', ecosystem: 'Ubuntu:22.04:LTS' },
        severity: [{ type: 'Ubuntu', score: 'high' }],
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.2-0ubuntu1.2' }] },
        ],
      },
    ],
  };
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = new URL(url).pathname;
    if (path === `/v1/vulns/${record.id}`) return Response.json(record);
    const body = JSON.parse(String(init?.body));
    if (path === '/v1experimental/ubuntu/binary-to-source') {
      return Response.json({
        results: body.binary_names.map((name: string) =>
          name === 'libssl3' ? { source_names: ['openssl'] } : {},
        ),
      });
    }
    if (path === '/v1/query') {
      return Response.json(
        body.package.ecosystem === 'Ubuntu:22.04:LTS' || body.package.ecosystem === 'Ubuntu:22.04'
          ? { vulns: [record] }
          : {},
      );
    }
    if (path === '/v1/querybatch') {
      return Response.json({
        results: body.queries.map((q: { package: { ecosystem: string } }) =>
          q.package.ecosystem === 'Ubuntu:22.04:LTS' || q.package.ecosystem === 'Ubuntu:22.04'
            ? { vulns: [{ id: record.id }] }
            : {},
        ),
      });
    }
    throw new Error(`Unexpected request: ${url}`);
  });
  vi.stubGlobal('fetch', fetch);

  const jammyPurl = 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=jammy';
  const jammy = await runToolContract(osvQueryPackage, { purl: jammyPurl });
  expect(jammy.structuredContent).toMatchObject({
    queryMeta: {
      package: 'libssl3',
      ecosystem: 'Ubuntu:22.04:LTS',
      purl: jammyPurl,
      sourceNames: ['openssl'],
      vulnCount: 1,
    },
    vulns: [
      {
        id: record.id,
        fixedVersions: ['3.0.2-0ubuntu1.2'],
        severityLabel: 'HIGH',
      },
    ],
  });
  expect(contentText(jammy)).toContain('Ubuntu:22.04:LTS');
  expect(contentText(jammy)).toContain('Fixed in 3.0.2-0ubuntu1.2');
  expect(contentText(jammy)).not.toContain('Fixed in 1.1.1f-1ubuntu2.13');

  const upperNumPurl = 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=UBUNTU-22.04';
  const upperNum = await runToolContract(osvQueryPackage, { purl: upperNumPurl });
  expect(upperNum.structuredContent).toMatchObject({
    queryMeta: {
      package: 'libssl3',
      ecosystem: 'Ubuntu:22.04',
      purl: upperNumPurl,
      sourceNames: ['openssl'],
      vulnCount: 1,
    },
  });

  const unpopStreamPurl = 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=Pro%3AFIPS%3A22.04%3ALTS';
  const unpopStream = await runToolContract(osvQueryPackage, { purl: unpopStreamPurl });
  expect(unpopStream.structuredContent).toMatchObject({
    vulns: [],
    queryMeta: {
      package: 'libssl3',
      ecosystem: 'Ubuntu:Pro:FIPS:22.04:LTS',
      purl: unpopStreamPurl,
      sourceNames: ['openssl'],
      unverifiedEcosystemSuffix: true,
    },
  });
  expect(unpopStream.structuredContent).not.toHaveProperty('notice');
  expect(contentText(unpopStream)).toContain('unverified variant or variant-release stream');

  const paddedPurl = 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=%20jammy';
  const badPurl = 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=nonexistent';
  const batch = await runToolContract(osvQueryBatch, {
    packages: [{ purl: paddedPurl }, { purl: unpopStreamPurl }, { purl: badPurl }],
  });
  expect(batch.structuredContent).toMatchObject({
    results: [
      {
        purl: paddedPurl,
        ecosystem: 'Ubuntu:22.04:LTS',
        sourceNames: ['openssl'],
        vulnCount: 1,
        error: null,
      },
      {
        purl: unpopStreamPurl,
        ecosystem: 'Ubuntu:Pro:FIPS:22.04:LTS',
        sourceNames: ['openssl'],
        unverifiedEcosystemSuffix: true,
        vulnCount: 0,
        error: null,
      },
      {
        purl: badPurl,
        error: expect.stringContaining('Ubuntu:22.04:LTS'),
      },
    ],
    summary: {
      vulnerableCount: 1,
      cleanCount: 0,
      errorRows: [2],
      unverifiedEcosystemSuffixRowRanges: '1',
    },
  });
});

it.each([
  { purl: 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=jammy' },
  { purl: 'pkg:deb/ubuntu/libssl3?distro=jammy', version: '3.0.2-0ubuntu1' },
  { purl: 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=UBUNTU-22.04' },
  { purl: 'pkg:deb/ubuntu/openssl?distro=UBUNTU-22.04', version: '3.0.2-0ubuntu1' },
])('gives restart guidance for pre-fix exact Ubuntu PURL cursor ($purl) (#94)', async (input) => {
  initOsvApiService();
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);
  const oldBody = {
    package: { purl: input.purl },
    ...(input.version === undefined ? {} : { version: input.version }),
  };
  const cursor = encodeQueryCursor(oldBody, 'legacy-page');
  const hint =
    'Omit cursor and repeat the original Ubuntu PURL query to start over with the requested release.';
  for (const page of [undefined, { advisoryId: 'UBUNTU-test', path: '/fixedVersions' }]) {
    const response = await runToolContract(osvQueryPackage, { ...input, cursor, page });
    expect(response.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor', recovery: { hint } } },
    });
    expect(contentText(response)).toContain(hint);
  }
  expect(fetch).not.toHaveBeenCalled();
});

it('resolves Canonical slash-form Ubuntu PURLs with binary mapping, stream scoping, unverified flags, and batch error isolation (#100, #104)', async () => {
  initOsvApiService();
  const fipsRecord = {
    id: 'UBUNTU-CVE-2024-12243',
    affected: [
      {
        package: { name: 'gnutls28', ecosystem: 'Ubuntu:22.04:LTS' },
        severity: [{ type: 'Ubuntu', score: 'low' }],
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.7.3-4ubuntu1.5' }] },
        ],
      },
      {
        package: { name: 'gnutls28', ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS' },
        severity: [{ type: 'Ubuntu', score: 'high' }],
        ranges: [
          {
            type: 'ECOSYSTEM',
            events: [{ introduced: '0' }, { fixed: '3.7.3-4ubuntu1.5+Fips1' }],
          },
        ],
      },
    ],
  };
  const unpopBigAdvisory = { id: 'UBUNTU-FIPS-UNPOP-BIG', summary: 'y'.repeat(24_000) };

  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = new URL(url).pathname;
    if (path === `/v1/vulns/${fipsRecord.id}`) return Response.json(fipsRecord);
    if (path === `/v1/vulns/${unpopBigAdvisory.id}`) return Response.json(unpopBigAdvisory);
    const body = JSON.parse(String(init?.body));
    if (path === '/v1experimental/ubuntu/binary-to-source') {
      return Response.json({
        results: body.binary_names.map((name: string) =>
          name === 'libgnutls30'
            ? { source_names: ['gnutls28'] }
            : name === 'libssl1.0.0'
              ? { source_names: ['openssl'] }
              : {},
        ),
      });
    }
    if (path === '/v1/query') {
      if (body.package.ecosystem === 'Ubuntu:Pro:FIPS-updates:22.04:LTS') {
        return Response.json({ vulns: [fipsRecord] });
      }
      if (
        body.package.ecosystem === 'Ubuntu:Pro:Realtime:20.04:LTS' &&
        body.package.name === 'linux-realtime'
      ) {
        return Response.json({ vulns: [unpopBigAdvisory] });
      }
      return Response.json({});
    }
    if (path === '/v1/querybatch') {
      return Response.json({
        results: body.queries.map((q: { package: { ecosystem: string } }) =>
          q.package.ecosystem === 'Ubuntu:Pro:FIPS-updates:22.04:LTS'
            ? { vulns: [{ id: fipsRecord.id }] }
            : {},
        ),
      });
    }
    throw new Error(`Unexpected request: ${url}`);
  });
  vi.stubGlobal('fetch', fetch);

  // 1. Populated slash-form PURL (%2F) maps binary → source in 2 requests and scopes fixedVersions/severitySource.
  const fipsPurl =
    'pkg:deb/ubuntu/libgnutls30@3.7.3-4ubuntu1.4%2BFips1?distro=fips-updates%2Fjammy';
  const fipsRes = await runToolContract(osvQueryPackage, { purl: fipsPurl });
  expect(fipsRes.structuredContent).toMatchObject({
    queryMeta: {
      package: 'libgnutls30',
      ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS',
      purl: fipsPurl,
      sourceNames: ['gnutls28'],
      vulnCount: 1,
    },
    vulns: [
      {
        id: fipsRecord.id,
        fixedVersions: ['3.7.3-4ubuntu1.5+Fips1'],
        severityLabel: 'HIGH',
        severitySource: { type: 'Ubuntu', score: 'high' },
      },
    ],
  });
  expect((fipsRes.structuredContent as { queryMeta?: object }).queryMeta).not.toHaveProperty(
    'unverifiedEcosystemSuffix',
  );
  expect(contentText(fipsRes)).toContain('Fixed in 3.7.3-4ubuntu1.5+Fips1');
  expect(contentText(fipsRes)).not.toContain('Fixed in 3.7.3-4ubuntu1.5\n');
  expect(fetch).toHaveBeenCalledTimes(2);
  expect(
    fetch.mock.calls.map(([url, init]) => [
      new URL(String(url)).pathname,
      JSON.parse(String(init?.body)),
    ]),
  ).toEqual([
    [
      '/v1experimental/ubuntu/binary-to-source',
      { ecosystem: 'Ubuntu:22.04', binary_names: ['libgnutls30'] },
    ],
    [
      '/v1/query',
      {
        package: { name: 'gnutls28', ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS' },
        version: '3.7.3-4ubuntu1.4+Fips1',
      },
    ],
  ]);

  // 2. Populated clean-eligible slash-form PURL (literal /).
  const esmPurl = 'pkg:deb/ubuntu/libssl1.0.0@1.0.2g-1ubuntu4.20?distro=esm-infra/xenial';
  const esmRes = await runToolContract(osvQueryPackage, { purl: esmPurl });
  expect(esmRes.structuredContent).toMatchObject({
    queryMeta: {
      package: 'libssl1.0.0',
      ecosystem: 'Ubuntu:Pro:16.04:LTS',
      purl: esmPurl,
      sourceNames: ['openssl'],
      vulnCount: 0,
    },
    notice: expect.stringContaining('No known vulnerabilities'),
  });
  expect((esmRes.structuredContent as { queryMeta?: object }).queryMeta).not.toHaveProperty(
    'unverifiedEcosystemSuffix',
  );

  // 3. Unpopulated LTS slash-form PURL marks empty result inconclusive and preserves flag across preview, field, and advisoryId.
  const unpopFipsPurl = 'pkg:deb/ubuntu/libgnutls30@3.7.3-4ubuntu1.4%2BFips1?distro=fips/jammy';
  const unpopEmpty = await runToolContract(osvQueryPackage, { purl: unpopFipsPurl });
  expect(unpopEmpty.structuredContent).toMatchObject({
    vulns: [],
    queryMeta: {
      ecosystem: 'Ubuntu:Pro:FIPS:22.04:LTS',
      purl: unpopFipsPurl,
      sourceNames: ['gnutls28'],
      unverifiedEcosystemSuffix: true,
    },
  });
  expect(unpopEmpty.structuredContent).not.toHaveProperty('notice');
  expect(contentText(unpopEmpty)).toContain('unverified variant or variant-release stream');
  expect(contentText(unpopEmpty)).not.toContain('No known vulnerabilities');

  const unpopOverflowPurl = 'pkg:deb/ubuntu/linux-realtime@5.4.0-1?distro=realtime%2Ffocal';
  const unpopOverflow = await runToolContract(osvQueryPackage, { purl: unpopOverflowPurl });
  expect(unpopOverflow.structuredContent).toMatchObject({
    preview: {
      queryMeta: {
        ecosystem: 'Ubuntu:Pro:Realtime:20.04:LTS',
        purl: unpopOverflowPurl,
        unverifiedEcosystemSuffix: true,
        vulnCount: 1,
      },
    },
  });
  expect(contentText(unpopOverflow)).toContain('"unverifiedEcosystemSuffix":true');

  const unpopField = await runToolContract(osvQueryPackage, {
    purl: unpopOverflowPurl,
    page: { path: '/queryMeta/unverifiedEcosystemSuffix' },
  });
  expect(unpopField.structuredContent).toMatchObject({
    page: { type: 'scalar', entries: [{ key: '', value: true }] },
  });

  const unpopAdvisory = await runToolContract(osvQueryPackage, {
    purl: unpopOverflowPurl,
    page: { advisoryId: unpopBigAdvisory.id, path: '/id' },
  });
  expect(unpopAdvisory.structuredContent).toMatchObject({
    page: { text: unpopBigAdvisory.id },
    notice: expect.stringContaining('unverified variant or variant-release stream'),
  });
  expect(contentText(unpopAdvisory)).toContain('unverified variant or variant-release stream');

  // 4. Batch mixes populated, unpopulated, non-LTS slash error, unknown slash error, tuple slash error, and #104 hint isolation.
  const batch = await runToolContract(osvQueryBatch, {
    packages: [
      { purl: fipsPurl },
      { purl: esmPurl },
      { purl: unpopFipsPurl },
      { purl: 'pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?distro=esm-infra/oracular' },
      { purl: 'pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?distro=ros-esm/jammy' },
      { name: 'openssl', ecosystem: 'Ubuntu:esm-infra/xenial', version: '1.0.2g-1ubuntu4.20' },
      {
        name: 'libgnutls30',
        ecosystem: 'Ubuntu:Pro:FIPS:jammy',
        version: '3.7.3-4ubuntu1.4+Fips1',
      },
    ],
  });
  const parsedBatch = osvQueryBatch.output.parse(batch.structuredContent);
  expect(parsedBatch.results).toMatchObject([
    { ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS', vulnCount: 1, error: null },
    { ecosystem: 'Ubuntu:Pro:16.04:LTS', vulnCount: 0, error: null },
    {
      ecosystem: 'Ubuntu:Pro:FIPS:22.04:LTS',
      unverifiedEcosystemSuffix: true,
      vulnCount: 0,
      error: null,
    },
    { error: expect.stringContaining('distro=24.10 for this non-LTS release') },
    { error: expect.stringContaining('Ubuntu PURL distro qualifier "ros-esm/jammy"') },
    { error: expect.stringContaining('Ecosystem "Ubuntu:esm-infra/xenial"') },
    { error: expect.stringContaining('Ubuntu:Pro:FIPS-updates:22.04:LTS') },
  ]);
  expect(parsedBatch.results?.[3]?.error).not.toContain('Use Ubuntu:');
  expect(parsedBatch.results?.[4]?.error).not.toContain('Use Ubuntu:');
  expect(parsedBatch.results?.[6]?.error).not.toContain('Ubuntu:Pro:FIPS:20.04:LTS');
  expect(parsedBatch.summary).toMatchObject({
    vulnerableCount: 1,
    cleanCount: 1,
    errorCount: 4,
    errorRows: [3, 4, 5, 6],
    unverifiedEcosystemSuffixRowRanges: '2',
  });
  expect(contentText(batch)).toContain('unverifiedEcosystemSuffixRowRanges: 2');
});

it.each([
  { purl: 'pkg:deb/ubuntu/libssl1.0.0@1.0.2g-1ubuntu4.20?distro=esm-infra/xenial' },
  { purl: 'pkg:deb/ubuntu/libssl1.0.0@1.0.2g-1ubuntu4.20?distro=esm-infra%2Fxenial' },
  {
    purl: 'pkg:deb/ubuntu/libssl1.0.0?distro=esm-infra/xenial',
    version: '1.0.2g-1ubuntu4.20',
  },
  {
    purl: 'pkg:deb/ubuntu/libssl1.0.0@1.0.2g-1ubuntu4.20?distro=%20esm-infra%2Fxenial',
    wirePurl: 'pkg:deb/ubuntu/libssl1.0.0@1.0.2g-1ubuntu4.20?distro=esm-infra%2Fxenial',
  },
])(
  'gives restart guidance for v0.7.1 slash-form Ubuntu PURL cursor ($purl) (#100)',
  async (input) => {
    initOsvApiService();
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);
    const oldBody = {
      package: { purl: input.wirePurl ?? input.purl },
      ...(input.version === undefined ? {} : { version: input.version }),
    };
    const cursor = encodeQueryCursor(oldBody, 'v071-page');
    const hint =
      'Omit cursor and repeat the original Ubuntu PURL query to start over with the requested release.';
    const request =
      input.version === undefined
        ? { purl: input.purl }
        : { purl: input.purl, version: input.version };
    for (const page of [undefined, { advisoryId: 'UBUNTU-test', path: '/fixedVersions' }]) {
      const response = await runToolContract(osvQueryPackage, { ...request, cursor, page });
      expect(response.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_cursor', recovery: { hint } } },
      });
      expect(contentText(response)).toContain(hint);
    }
    expect(fetch).not.toHaveBeenCalled();
  },
);

it('queries Ubuntu:<MM.YY> for plain Ubuntu:Pro exact lookups, echoes Ubuntu:Pro, and populates base-release fixes and severity (#111)', async () => {
  initOsvApiService();
  const usn = loadOsvRecord('USN-6859-1');
  const lsn = loadOsvRecord('LSN-0118-1');
  const baseWithAffectedSeverity = {
    id: 'UBUNTU-BASE-SEV-1',
    summary: 'Base release advisory with affected-level severity',
    affected: [
      {
        package: { name: 'openssh', ecosystem: 'Ubuntu:22.04:LTS' },
        severity: [{ type: 'Ubuntu', score: 'low' }],
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1:8.9p1-3ubuntu0.10' }] },
        ],
      },
      {
        package: { name: 'openssh', ecosystem: 'Ubuntu:24.04:LTS' },
        severity: [{ type: 'Ubuntu', score: 'high' }],
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1:9.6p1-3ubuntu13.3' }] },
        ],
      },
      {
        package: { name: 'openssh', ecosystem: 'Ubuntu:Pro:FIPS-updates:24.04:LTS' },
        severity: [{ type: 'Ubuntu', score: 'critical' }],
        ranges: [
          {
            type: 'ECOSYSTEM',
            events: [{ introduced: '0' }, { fixed: '1:9.6p1-3ubuntu13.3+fips1' }],
          },
        ],
      },
    ],
  };

  const recordsById = new Map<string, unknown>([
    [usn.id, usn],
    [lsn.id, lsn],
    [baseWithAffectedSeverity.id, baseWithAffectedSeverity],
  ]);

  const osvCalls: Array<{ path: string; body: unknown }> = [];
  const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
    const parsed = new URL(String(url));
    if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
    if (parsed.pathname.startsWith('/v1/vulns/')) {
      const id = decodeURIComponent(parsed.pathname.slice('/v1/vulns/'.length));
      osvCalls.push({ path: parsed.pathname, body: undefined });
      return Response.json(recordsById.get(id));
    }
    const body = JSON.parse(String(init?.body));
    osvCalls.push({ path: parsed.pathname, body });
    if (parsed.pathname === '/v1experimental/ubuntu/binary-to-source') {
      return Response.json({ results: body.binary_names.map(() => ({})) });
    }
    if (parsed.pathname === '/v1/query') {
      if (body.package.name === 'openssh' && body.package.ecosystem === 'Ubuntu:24.04') {
        return Response.json({ vulns: [usn, baseWithAffectedSeverity] });
      }
      if (
        body.package.name === 'linux' &&
        (body.package.ecosystem === 'Ubuntu:20.04' || body.package.ecosystem === 'Ubuntu:25.10')
      ) {
        return Response.json({ vulns: [lsn] });
      }
      return Response.json({});
    }
    if (parsed.pathname === '/v1/querybatch') {
      return Response.json({
        results: body.queries.map((q: { package: { name: string; ecosystem: string } }) => {
          if (q.package.name === 'openssh' && q.package.ecosystem === 'Ubuntu:24.04') {
            return { vulns: [{ id: usn.id }, { id: baseWithAffectedSeverity.id }] };
          }
          if (
            q.package.name === 'linux' &&
            (q.package.ecosystem === 'Ubuntu:20.04' || q.package.ecosystem === 'Ubuntu:25.10')
          ) {
            return { vulns: [{ id: lsn.id }] };
          }
          return {};
        }),
      });
    }
    throw new Error(`Unexpected request: ${parsed.toString()}`);
  });
  vi.stubGlobal('fetch', fetch);

  // 1. esm-infra/jammy dispatches Ubuntu:22.04 with 0 extra OSV requests and echoes Ubuntu:Pro:22.04:LTS.
  const jammyPurl = 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=esm-infra/jammy';
  const jammy = await runToolContract(osvQueryPackage, { purl: jammyPurl });
  expect(jammy.structuredContent).toMatchObject({
    queryMeta: {
      package: 'openssl',
      ecosystem: 'Ubuntu:Pro:22.04:LTS',
      purl: jammyPurl,
      vulnCount: 0,
    },
    notice: expect.stringContaining('No known vulnerabilities'),
  });
  expect((jammy.structuredContent as { queryMeta?: object }).queryMeta).not.toHaveProperty(
    'unverifiedEcosystemSuffix',
  );
  expect(osvCalls).toEqual([
    {
      path: '/v1experimental/ubuntu/binary-to-source',
      body: { ecosystem: 'Ubuntu:22.04', binary_names: ['openssl'] },
    },
    {
      path: '/v1/query',
      body: {
        package: { name: 'openssl', ecosystem: 'Ubuntu:22.04' },
        version: '3.0.2-0ubuntu1',
      },
    },
  ]);

  // 2. esm-infra/noble dispatches Ubuntu:24.04 (2 OSV requests), surfaces base USN-6859-1 fixes and affected-level severity.
  osvCalls.length = 0;
  const noblePurl = 'pkg:deb/ubuntu/openssh@1:9.6p1-3ubuntu13?distro=esm-infra/noble';
  const noble = await runToolContract(osvQueryPackage, { purl: noblePurl });
  expect(noble.structuredContent).toMatchObject({
    queryMeta: {
      package: 'openssh',
      ecosystem: 'Ubuntu:Pro:24.04:LTS',
      purl: noblePurl,
      vulnCount: 2,
    },
    vulns: [
      { id: usn.id, fixedVersions: ['1:9.6p1-3ubuntu13.3'] },
      {
        id: baseWithAffectedSeverity.id,
        fixedVersions: ['1:9.6p1-3ubuntu13.3'],
        severityLabel: 'HIGH',
        severitySource: { type: 'Ubuntu', score: 'high' },
      },
    ],
  });
  expect(contentText(noble)).toContain('Ubuntu:Pro:24.04:LTS');
  expect(contentText(noble)).toContain('**Fix:** Fixed in 1:9.6p1-3ubuntu13.3\n');
  expect(contentText(noble)).not.toMatch(
    /\*\*Fix:\*\*.*(?:1:8\.9p1-3ubuntu0\.10|1:9\.6p1-3ubuntu13\.3\+fips1)/,
  );
  expect(osvCalls).toEqual([
    {
      path: '/v1experimental/ubuntu/binary-to-source',
      body: { ecosystem: 'Ubuntu:24.04', binary_names: ['openssh'] },
    },
    {
      path: '/v1/query',
      body: {
        package: { name: 'openssh', ecosystem: 'Ubuntu:24.04' },
        version: '1:9.6p1-3ubuntu13',
      },
    },
  ]);

  // 3. page.advisoryId retains base-release fixedVersions and severitySource for plain Ubuntu:Pro.
  const usnFixPage = await runToolContract(osvQueryPackage, {
    purl: noblePurl,
    page: { advisoryId: usn.id, path: '/fixedVersions' },
  });
  expect(usnFixPage.structuredContent).toMatchObject({
    page: { entries: [{ key: '0', value: '1:9.6p1-3ubuntu13.3' }] },
  });
  expect(contentText(usnFixPage)).toContain('1:9.6p1-3ubuntu13.3');

  const sevPage = await runToolContract(osvQueryPackage, {
    purl: noblePurl,
    page: { advisoryId: baseWithAffectedSeverity.id, path: '/severitySource' },
  });
  expect(sevPage.structuredContent).toMatchObject({
    page: {
      entries: [
        { key: 'type', value: 'Ubuntu' },
        { key: 'score', value: 'high' },
      ],
    },
  });
  expect(contentText(sevPage)).toContain('{"key":"score","value":"high"}');

  // 4. Ubuntu:Pro:20.04:LTS and Ubuntu:Pro:25.10 dispatch Ubuntu:20.04 / Ubuntu:25.10 and match LSN-0118-1 Pro entries.
  for (const [ecosystem, wireEcosystem, version, expectedFix] of [
    ['Ubuntu:Pro:20.04:LTS', 'Ubuntu:20.04', '5.4.0-224.244', '5.4.0-225.245'],
    ['Ubuntu:Pro:25.10', 'Ubuntu:25.10', '6.17.0-11.11', '6.17.0-12.12'],
  ] as const) {
    osvCalls.length = 0;
    const res = await runToolContract(osvQueryPackage, { name: 'linux', ecosystem, version });
    expect(res.structuredContent).toMatchObject({
      preview: {
        queryMeta: { package: 'linux', ecosystem, vulnCount: 1 },
        vulns: [{ id: lsn.id, fixedVersions: [expectedFix] }],
      },
    });
    expect(
      (res.structuredContent as { preview?: { queryMeta?: object } }).preview?.queryMeta,
    ).not.toHaveProperty('unverifiedEcosystemSuffix');
    expect(contentText(res)).toContain(expectedFix);
    expect(contentText(res)).toContain(ecosystem);
    expect(osvCalls).toEqual([
      {
        path: '/v1experimental/ubuntu/binary-to-source',
        body: { ecosystem: wireEcosystem, binary_names: ['linux'] },
      },
      {
        path: '/v1/query',
        body: { package: { name: 'linux', ecosystem: wireEcosystem }, version },
      },
    ]);
  }

  // 5. Batch uses 1 slot per source with Ubuntu:<MM.YY> on the wire while echoing Ubuntu:Pro on every row.
  osvCalls.length = 0;
  const batch = await runToolContract(osvQueryBatch, {
    packages: [
      { purl: jammyPurl },
      { purl: noblePurl },
      { name: 'linux', ecosystem: 'Ubuntu:Pro:20.04:LTS', version: '5.4.0-224.244' },
      { name: 'linux', ecosystem: 'Ubuntu:Pro:25.10', version: '6.17.0-11.11' },
    ],
  });
  expect(batch.structuredContent).toMatchObject({
    results: [
      { name: 'openssl', ecosystem: 'Ubuntu:Pro:22.04:LTS', vulnCount: 0, error: null },
      {
        name: 'openssh',
        ecosystem: 'Ubuntu:Pro:24.04:LTS',
        vulnCount: 2,
        vulns: [
          { id: usn.id, fixedVersions: ['1:9.6p1-3ubuntu13.3'] },
          {
            id: baseWithAffectedSeverity.id,
            fixedVersions: ['1:9.6p1-3ubuntu13.3'],
            severityLabel: 'HIGH',
            severitySource: { type: 'Ubuntu', score: 'high' },
          },
        ],
      },
      {
        name: 'linux',
        ecosystem: 'Ubuntu:Pro:20.04:LTS',
        vulnCount: 1,
        vulns: [{ id: lsn.id, fixedVersions: ['5.4.0-225.245'] }],
      },
      {
        name: 'linux',
        ecosystem: 'Ubuntu:Pro:25.10',
        vulnCount: 1,
        vulns: [{ id: lsn.id, fixedVersions: ['6.17.0-12.12'] }],
      },
    ],
    summary: { vulnerableCount: 3, cleanCount: 1, errorCount: 0 },
  });
  expect(contentText(batch)).toContain('(Ubuntu:Pro:22.04:LTS) — clean');
  expect(contentText(batch)).toContain('Ubuntu:Pro:24.04:LTS');
  expect(contentText(batch)).toContain('Ubuntu:Pro:25.10');
  const queryBatchCall = osvCalls.find((c) => c.path === '/v1/querybatch');
  expect(queryBatchCall?.body).toEqual({
    queries: [
      { package: { name: 'openssl', ecosystem: 'Ubuntu:22.04' }, version: '3.0.2-0ubuntu1' },
      { package: { name: 'openssh', ecosystem: 'Ubuntu:24.04' }, version: '1:9.6p1-3ubuntu13' },
      { package: { name: 'linux', ecosystem: 'Ubuntu:20.04' }, version: '5.4.0-224.244' },
      { package: { name: 'linux', ecosystem: 'Ubuntu:25.10' }, version: '6.17.0-11.11' },
    ],
  });
});

it('keeps named, passthrough, bare, and non-Pro Ubuntu ecosystems isolated and binds plain Ubuntu:Pro cursors (#111)', async () => {
  initOsvApiService();
  const cve120667 = loadOsvRecord('UBUNTU-CVE-2026-120667');
  const multiStream = {
    id: 'UBUNTU-STREAM-ISOLATION',
    summary: 'Distinct stream fixes',
    affected: [
      {
        package: { name: 'openssl', ecosystem: 'Ubuntu:22.04:LTS' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.2-base' }] }],
      },
      {
        package: { name: 'openssl', ecosystem: 'Ubuntu:Pro:22.04:LTS' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.2-pro' }] }],
      },
      {
        package: { name: 'openssl', ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.2-fips' }] }],
      },
    ],
  };

  const sentQueries: Array<{ name: string; ecosystem: string }> = [];
  const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
    const parsed = new URL(String(url));
    if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
    if (parsed.pathname === `/v1/vulns/${multiStream.id}`) return Response.json(multiStream);
    if (parsed.pathname === `/v1/vulns/${cve120667.id}`) return Response.json(cve120667);
    const body = JSON.parse(String(init?.body));
    if (parsed.pathname === '/v1experimental/ubuntu/binary-to-source') {
      return Response.json({ results: body.binary_names.map(() => ({})) });
    }
    if (parsed.pathname === '/v1/query') {
      sentQueries.push(body.package);
      if (body.package.name === 'openssl') {
        return Response.json({ vulns: [multiStream, cve120667] });
      }
      return Response.json({});
    }
    if (parsed.pathname === '/v1/querybatch') {
      for (const q of body.queries as Array<{ package: { name: string; ecosystem: string } }>) {
        sentQueries.push(q.package);
      }
      return Response.json({
        results: body.queries.map((q: { package: { name: string } }) =>
          q.package.name === 'openssl' ? { vulns: [{ id: multiStream.id }] } : {},
        ),
      });
    }
    throw new Error(`Unexpected request: ${parsed.toString()}`);
  });
  vi.stubGlobal('fetch', fetch);

  // Named variants, passthrough, bare, and non-Pro LTS keep exact wire ecosystems.
  const preservedInputs = [
    { name: 'openssl', ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS', version: '3.0.2-0ubuntu1' },
    { name: 'linux-rt', ecosystem: 'Ubuntu:Pro:Realtime:22.04:LTS', version: '5.15.0-1' },
    { name: 'linux-bf', ecosystem: 'Ubuntu:Nvidia-BlueField:22.04:LTS', version: '5.15.0-1' },
    { name: 'zlib', ecosystem: 'Ubuntu:ESM:16.04', version: '1:1.2.8' },
    { name: 'curl', ecosystem: 'Ubuntu:20.04', version: '7.68.0-1ubuntu2' },
    { name: 'curl', ecosystem: 'Ubuntu:20.04:LTS', version: '7.68.0-1ubuntu2' },
  ];
  const batch = await runToolContract(osvQueryBatch, { packages: preservedInputs });
  expect(sentQueries).toEqual(preservedInputs.map(({ name, ecosystem }) => ({ name, ecosystem })));
  // Pro:FIPS-updates receives only its own fix (isolated from base and plain Pro).
  expect(batch.structuredContent).toMatchObject({
    results: [
      {
        ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS',
        vulns: [{ id: multiStream.id, fixedVersions: ['3.0.2-fips'] }],
      },
      { ecosystem: 'Ubuntu:Pro:Realtime:22.04:LTS', vulnCount: 0 },
      { ecosystem: 'Ubuntu:Nvidia-BlueField:22.04:LTS', vulnCount: 0 },
      { ecosystem: 'Ubuntu:ESM:16.04', unverifiedEcosystemSuffix: true, vulnCount: 0 },
      { ecosystem: 'Ubuntu:20.04', vulnCount: 0 },
      { ecosystem: 'Ubuntu:20.04:LTS', vulnCount: 0 },
    ],
    summary: { vulnerableCount: 1, cleanCount: 4, unverifiedEcosystemSuffixRowRanges: '3' },
  });

  // Plain Ubuntu:Pro matches base + plain Pro fixes, excluding Pro:FIPS-updates.
  sentQueries.length = 0;
  const plainPro = await runToolContract(osvQueryPackage, {
    name: 'openssl',
    ecosystem: 'Ubuntu:Pro:22.04:LTS',
    version: '3.0.2-0ubuntu1',
  });
  expect(sentQueries).toEqual([{ name: 'openssl', ecosystem: 'Ubuntu:22.04' }]);
  expect(plainPro.structuredContent).toMatchObject({
    queryMeta: { ecosystem: 'Ubuntu:Pro:22.04:LTS', vulnCount: 2 },
    vulns: [
      { id: multiStream.id, fixedVersions: ['3.0.2-base', '3.0.2-pro'] },
      { id: cve120667.id, fixedVersions: [] },
    ],
  });
  expect(contentText(plainPro)).toContain('**Fix:** Fixed in 3.0.2-base, 3.0.2-pro\n');
  expect(contentText(plainPro)).not.toMatch(/\*\*Fix:\*\*.*3\.0\.2-fips/);

  // Pre-fix plain Ubuntu:Pro cursors (v1 and v2 without wireEcosystem) fail before I/O with restart guidance.
  const noIoFetch = vi.fn();
  vi.stubGlobal('fetch', noIoFetch);
  const proInput = {
    name: 'openssl',
    ecosystem: 'Ubuntu:Pro:22.04:LTS',
    version: '3.0.2-0ubuntu1',
  };
  const preFixV1 = encodeQueryCursor(packageBody(proInput), 'old-token');
  const preFixV2 = encodeSourceCursor(packageBody(proInput), [
    { name: 'openssl', token: 'old-token' },
  ]);
  const expectedProHint =
    'Omit cursor and repeat the original Ubuntu Pro query to start over with combined Pro and base-release results.';
  for (const cursor of [preFixV1, preFixV2]) {
    for (const page of [undefined, { advisoryId: multiStream.id, path: '/fixedVersions' }]) {
      const err = await runToolContract(osvQueryPackage, { ...proInput, cursor, page });
      expect(err.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_cursor', recovery: { hint: expectedProHint } } },
      });
      expect(contentText(err)).toContain(expectedProHint);
    }
  }
  expect(noIoFetch).not.toHaveBeenCalled();

  // Truncated plain Ubuntu:Pro cursor resumes on Ubuntu:Pro:22.04:LTS (wire Ubuntu:22.04) and cannot cross-resume on bare Ubuntu:22.04.
  initOsvApiService({ maxQueryPages: 1 });
  const resumeFetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ results: [{}] }))
    .mockResolvedValueOnce(Response.json({ next_page_token: 'pro-page-2' }))
    .mockResolvedValueOnce(Response.json({ results: [{}] }))
    .mockResolvedValueOnce(Response.json({ vulns: [multiStream] }));
  vi.stubGlobal('fetch', resumeFetch);
  const first = await runToolContract(osvQueryPackage, proInput);
  const proCursor = osvQueryPackage.output.parse(first.structuredContent).nextCursor;
  expect(proCursor).toEqual(expect.any(String));

  const crossResume = await runToolContract(osvQueryPackage, {
    ...proInput,
    ecosystem: 'Ubuntu:22.04',
    cursor: proCursor,
  });
  expect(crossResume.structuredContent).toMatchObject({
    error: { data: { reason: 'invalid_cursor' } },
  });

  const resumed = await runToolContract(osvQueryPackage, { ...proInput, cursor: proCursor });
  expect(resumed.structuredContent).toMatchObject({
    truncated: false,
    queryMeta: { ecosystem: 'Ubuntu:Pro:22.04:LTS', vulnCount: 1 },
    vulns: [{ id: multiStream.id, fixedVersions: ['3.0.2-base', '3.0.2-pro'] }],
  });
  expect(resumeFetch.mock.calls.map(([, init]) => JSON.parse(String(init?.body)))).toEqual([
    { ecosystem: 'Ubuntu:22.04', binary_names: ['openssl'] },
    { package: { name: 'openssl', ecosystem: 'Ubuntu:22.04' }, version: '3.0.2-0ubuntu1' },
    { ecosystem: 'Ubuntu:22.04', binary_names: ['openssl'] },
    {
      package: { name: 'openssl', ecosystem: 'Ubuntu:22.04' },
      version: '3.0.2-0ubuntu1',
      page_token: 'pro-page-2',
    },
  ]);
});

it('flags unpopulated Ubuntu:Pro releases inconclusive across single, overflow, field, advisoryId, and batch surfaces (#111)', async () => {
  initOsvApiService();
  const bigAdvisory = { id: 'UBUNTU-PRO-UNPOP-BIG', summary: 'z'.repeat(24_000) };
  const infoAdvisory = {
    id: 'UBUNTU-PRO-UNPOP-INFO',
    summary: 'Informational on unpopulated Pro release',
    affected: [
      {
        package: { name: 'openssl', ecosystem: 'Ubuntu:10.04:LTS' },
        database_specific: { informational: 'unmaintained' },
      },
    ],
  };

  const sentWireQueries: Array<{ name: string; ecosystem: string }> = [];
  const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
    const parsed = new URL(String(url));
    if (parsed.pathname === `/v1/vulns/${bigAdvisory.id}`) return Response.json(bigAdvisory);
    if (parsed.pathname === `/v1/vulns/${infoAdvisory.id}`) return Response.json(infoAdvisory);
    const body = JSON.parse(String(init?.body));
    if (parsed.pathname === '/v1experimental/ubuntu/binary-to-source') {
      return Response.json({ results: body.binary_names.map(() => ({})) });
    }
    if (parsed.pathname === '/v1/query') {
      sentWireQueries.push(body.package);
      if (body.package.ecosystem === 'Ubuntu:24.10') return Response.json({ vulns: [bigAdvisory] });
      return Response.json({});
    }
    if (parsed.pathname === '/v1/querybatch') {
      for (const q of body.queries as Array<{ package: { name: string; ecosystem: string } }>) {
        sentWireQueries.push(q.package);
      }
      return Response.json({
        results: body.queries.map((q: { package: { ecosystem: string } }) =>
          q.package.ecosystem === 'Ubuntu:10.04' ? { vulns: [{ id: infoAdvisory.id }] } : {},
        ),
      });
    }
    throw new Error(`Unexpected request: ${parsed.toString()}`);
  });
  vi.stubGlobal('fetch', fetch);

  // 1. Unpopulated Pro empty lookups still query Ubuntu:<MM.YY>, set unverifiedEcosystemSuffix, and suppress clean notice.
  for (const [input, expectedEco, expectedWireEco] of [
    [
      { purl: 'pkg:deb/ubuntu/openssl@1.0.1-4ubuntu5?distro=esm-infra/precise' },
      'Ubuntu:Pro:12.04:LTS',
      'Ubuntu:12.04',
    ],
    [
      { name: 'openssl', ecosystem: 'Ubuntu:Pro:12.04', version: '1.0.1-4ubuntu5' },
      'Ubuntu:Pro:12.04:LTS',
      'Ubuntu:12.04',
    ],
    [
      { name: 'openssl', ecosystem: 'Ubuntu:Pro:10.04:LTS', version: '0.9.8k-7ubuntu8' },
      'Ubuntu:Pro:10.04:LTS',
      'Ubuntu:10.04',
    ],
    [
      { name: 'openssl', ecosystem: 'Ubuntu:Pro:44.04', version: '4.0.0-1ubuntu1' },
      'Ubuntu:Pro:44.04',
      'Ubuntu:44.04',
    ],
  ] as const) {
    sentWireQueries.length = 0;
    const reply = await runToolContract(osvQueryPackage, input);
    expect(reply.structuredContent).toMatchObject({
      vulns: [],
      queryMeta: {
        ecosystem: expectedEco,
        unverifiedEcosystemSuffix: true,
        vulnCount: 0,
      },
    });
    expect(reply.structuredContent).not.toHaveProperty('notice');
    expect(contentText(reply)).toContain('unverified variant or variant-release stream');
    expect(contentText(reply)).not.toContain('No known vulnerabilities');
    expect(sentWireQueries).toEqual([{ name: 'openssl', ecosystem: expectedWireEco }]);
  }

  // 2. Overflow preview, field page, and page.advisoryId preserve unverifiedEcosystemSuffix for Ubuntu:Pro:24.10.
  const pro2410 = { name: 'openssl', ecosystem: 'Ubuntu:Pro:24.10', version: '3.3.1-2ubuntu2' };
  const overflow = await runToolContract(osvQueryPackage, pro2410);
  expect(overflow.structuredContent).toMatchObject({
    preview: {
      queryMeta: {
        ecosystem: 'Ubuntu:Pro:24.10',
        unverifiedEcosystemSuffix: true,
        vulnCount: 1,
      },
    },
  });
  expect(contentText(overflow)).toContain('"unverifiedEcosystemSuffix":true');

  const field = await runToolContract(osvQueryPackage, {
    ...pro2410,
    page: { path: '/queryMeta/unverifiedEcosystemSuffix' },
  });
  expect(field.structuredContent).toMatchObject({
    page: { type: 'scalar', entries: [{ key: '', value: true }] },
  });
  expect(contentText(field)).toContain('{"key":"","value":true}');

  const advisoryPage = await runToolContract(osvQueryPackage, {
    ...pro2410,
    page: { advisoryId: bigAdvisory.id, path: '/id' },
  });
  expect(advisoryPage.structuredContent).toMatchObject({
    page: { text: bigAdvisory.id },
    notice: expect.stringContaining('unverified variant or variant-release stream'),
  });
  expect(contentText(advisoryPage)).toContain('unverified variant or variant-release stream');

  // 3. Batch excludes unpopulated Pro rows from cleanCount and informationalOnlyRows while keeping populated Pro clean.
  sentWireQueries.length = 0;
  const batch = await runToolContract(osvQueryBatch, {
    packages: [
      { purl: 'pkg:deb/ubuntu/openssl@1.0.1-4ubuntu5?distro=esm-infra/precise' },
      { name: 'openssl', ecosystem: 'Ubuntu:Pro:10.04:LTS', version: '0.9.8k-7ubuntu8' },
      pro2410,
      { name: 'openssl', ecosystem: 'Ubuntu:Pro:44.04', version: '4.0.0-1ubuntu1' },
      { name: 'openssl', ecosystem: 'Ubuntu:Pro:22.04:LTS', version: '3.0.2-0ubuntu1' },
    ],
  });
  expect(sentWireQueries).toEqual([
    { name: 'openssl', ecosystem: 'Ubuntu:12.04' },
    { name: 'openssl', ecosystem: 'Ubuntu:10.04' },
    { name: 'openssl', ecosystem: 'Ubuntu:24.10' },
    { name: 'openssl', ecosystem: 'Ubuntu:44.04' },
    { name: 'openssl', ecosystem: 'Ubuntu:22.04' },
  ]);
  expect(batch.structuredContent).toMatchObject({
    results: [
      { ecosystem: 'Ubuntu:Pro:12.04:LTS', unverifiedEcosystemSuffix: true, vulnCount: 0 },
      { ecosystem: 'Ubuntu:Pro:10.04:LTS', unverifiedEcosystemSuffix: true, vulnCount: 1 },
      { ecosystem: 'Ubuntu:Pro:24.10', unverifiedEcosystemSuffix: true, vulnCount: 0 },
      { ecosystem: 'Ubuntu:Pro:44.04', unverifiedEcosystemSuffix: true, vulnCount: 0 },
      { ecosystem: 'Ubuntu:Pro:22.04:LTS', vulnCount: 0 },
    ],
    summary: {
      cleanCount: 1,
      vulnerableCount: 1,
      informationalOnlyRows: [],
      unverifiedEcosystemSuffixRowRanges: '0-3',
    },
  });
  expect(contentText(batch)).toContain('unverifiedEcosystemSuffixRowRanges: 0-3');
  expect(contentText(batch)).not.toMatch(/Ubuntu:Pro:12\.04:LTS\) — clean/);
  expect(contentText(batch)).not.toMatch(/Ubuntu:Pro:24\.10\) — clean/);
  expect(contentText(batch)).not.toMatch(/Ubuntu:Pro:44\.04\) — clean/);
  expect(contentText(batch)).toContain('(Ubuntu:Pro:22.04:LTS) — clean');

  // 4. Error hints never suggest unverified Ubuntu:Pro:<release> while keeping verified Pro:25.10 hints.
  const noIoFetch = vi.fn();
  vi.stubGlobal('fetch', noIoFetch);
  for (const [badEcosystem, expectedHint, forbiddenHint] of [
    ['Ubuntu:Pro:oracular:lts', 'Ubuntu:24.10 for this non-LTS release', 'Ubuntu:Pro:24.10'],
    ['Ubuntu:Pro:24.10:LTS', 'Ubuntu:24.10 for this non-LTS release', 'Ubuntu:Pro:24.10'],
    ['Ubuntu:Pro:FIPS:precise', 'Ubuntu:12.04 or Ubuntu:12.04:LTS', 'Ubuntu:Pro:12.04'],
    ['Ubuntu:Pro::12.04', 'Ubuntu:12.04 or Ubuntu:12.04:LTS', 'Ubuntu:Pro:12.04'],
    ['Ubuntu:Pro:25.10:LTS', 'Ubuntu:Pro:25.10 for this non-LTS release', 'Ubuntu:25.10:LTS'],
  ] as const) {
    const err = await runToolContract(osvQueryPackage, {
      name: 'openssl',
      ecosystem: badEcosystem,
      version: '3.0.2-0ubuntu1',
    });
    expect(err.isError).toBe(true);
    expect(err.structuredContent).toMatchObject({
      error: {
        message: expect.stringContaining(expectedHint),
        data: { reason: 'invalid_ecosystem_suffix' },
      },
    });
    const text = contentText(err);
    const guidance = text.slice(text.indexOf('Use '));
    expect(guidance).toContain(expectedHint);
    expect(guidance).not.toContain(forbiddenHint);
  }
  expect(noIoFetch).not.toHaveBeenCalled();
});
