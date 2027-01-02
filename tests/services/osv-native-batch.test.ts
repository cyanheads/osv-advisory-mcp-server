/**
 * @fileoverview Native OSV batch orchestration tested at the HTTP boundary.
 * @module tests/services/osv-native-batch.test
 */
import { createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { OsvApiService } from '@/services/osv-api/osv-api-service.js';
import type { RawOsvVulnerability } from '@/services/osv-api/types.js';
import { defaultCisaKevResponse, loadOsvRecord, stubOsvApi } from '../helpers/osv-fixtures.js';

const packages = ['a', 'b'].map((name) => ({ name, ecosystem: 'npm', version: '1.0.0' }));
const record = {
  id: 'shared',
  aliases: ['CVE-shared'],
  summary: 'Shared advisory',
  affected: [
    {
      package: { name: 'a', ecosystem: 'npm' },
      severity: [{ type: 'Ubuntu', score: 'low' }],
      ranges: [
        {
          type: 'SEMVER' as const,
          events: [{ introduced: '0' }, { fixed: '2' }, { introduced: '3' }, { fixed: '4' }],
        },
      ],
    },
    {
      package: { name: 'b', ecosystem: 'npm' },
      severity: [{ type: 'Ubuntu', score: 'critical' }],
      ranges: [{ type: 'SEMVER' as const, events: [{ introduced: '0' }, { fixed: '5' }] }],
    },
  ],
};

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('batch characterization', () => {
  it('keeps ordered intervals and package severity independent on shared advisories', async () => {
    stubOsvApi({ query: () => [record] });
    const rows = await new OsvApiService().queryBatch(packages, createMockContext());
    expect(rows.map((row) => row.vulns[0])).toEqual([
      {
        id: 'shared',
        aliases: ['CVE-shared'],
        summary: 'Shared advisory',
        severityLabel: 'LOW',
        severitySource: { type: 'Ubuntu', score: 'low' },
        fixedVersions: ['2', '4'],
      },
      {
        id: 'shared',
        aliases: ['CVE-shared'],
        summary: 'Shared advisory',
        severityLabel: 'CRITICAL',
        severitySource: { type: 'Ubuntu', score: 'critical' },
        fixedVersions: ['5'],
      },
    ]);
    expect(
      vi
        .mocked(fetch)
        .mock.calls.filter(([url]) => new URL(String(url)).hostname === 'api.osv.dev'),
    ).toHaveLength(2);
  });
});

describe('native batch', () => {
  it('reports a row error when the first page cannot hydrate before the deadline', async () => {
    vi.useFakeTimers();
    const fetch = vi.fn((url: string, init?: RequestInit) => {
      if (new URL(url).pathname === '/v1/querybatch') {
        return Promise.resolve(
          Response.json({
            results: [{ vulns: [{ id: 'blocked' }], next_page_token: 'unusable' }],
          }),
        );
      }
      return new Promise<Response>((_resolve, reject) =>
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true }),
      );
    });
    vi.stubGlobal('fetch', fetch);
    const pending = new OsvApiService({ timeoutMs: 60_000 }).queryBatch(
      packages.slice(0, 1),
      createMockContext(),
    );
    await vi.advanceTimersByTimeAsync(50_000);
    const [row] = await pending;
    expect(row).toMatchObject({
      error: expect.stringContaining('50-second deadline'),
      truncated: true,
      vulns: [],
    });
    expect(row).not.toHaveProperty('nextCursor');
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('retains the previous hydrated checkpoint when a later page cannot hydrate', async () => {
    vi.useFakeTimers();
    const fetch = vi.fn((url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path === '/v1/querybatch') {
        const token = JSON.parse(String(init?.body)).queries[0].page_token;
        return Promise.resolve(
          Response.json({
            results: [
              {
                vulns: [{ id: token ? 'blocked' : 'shared' }],
                next_page_token: token ? 'second' : 'first',
              },
            ],
          }),
        );
      }
      if (path.endsWith('/shared')) return Promise.resolve(Response.json(record));
      return new Promise<Response>((_resolve, reject) =>
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true }),
      );
    });
    vi.stubGlobal('fetch', fetch);
    const service = new OsvApiService({ timeoutMs: 60_000, maxQueryPages: 2 });
    const pending = service.queryBatch(packages.slice(0, 1), createMockContext());
    await vi.advanceTimersByTimeAsync(50_000);
    const [row] = await pending;
    expect(row).toMatchObject({
      error: null,
      truncated: true,
      nextCursor: expect.any(String),
      vulns: [{ id: 'shared' }],
    });
    expect(
      fetch.mock.calls.filter(([url]) => new URL(String(url)).hostname === 'api.osv.dev'),
    ).toHaveLength(4);
  });

  it('marks queued fallback rows failed when the operation deadline expires', async () => {
    vi.useFakeTimers();
    const fetch = vi.fn((url: string, init?: RequestInit) => {
      if (new URL(url).pathname === '/v1/querybatch')
        return Promise.resolve(
          Response.json({ code: 3, message: 'invalid query' }, { status: 400 }),
        );
      return new Promise<Response>((_resolve, reject) =>
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true }),
      );
    });
    vi.stubGlobal('fetch', fetch);
    const pending = new OsvApiService({ timeoutMs: 60_000, batchConcurrency: 1 }).queryBatch(
      packages,
      createMockContext(),
    );
    await vi.advanceTimersByTimeAsync(50_000);
    const rows = await pending;
    expect(rows.every((row) => row.error !== null)).toBe(true);
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it('follows independent token-only pages, removing completed rows and deduplicating repeated IDs', async () => {
    const bodies: unknown[] = [];
    const pages = [
      {
        results: [{ next_page_token: 'a1' }, { vulns: [{ id: 'shared' }], next_page_token: 'b1' }],
      },
      { results: [{ next_page_token: 'a2' }, {}] },
      { results: [{ vulns: [{ id: 'shared' }, { id: 'shared' }] }] },
    ];
    const fetch = vi.fn((url: string, init?: RequestInit) => {
      const parsed = new URL(url);
      if (parsed.hostname === 'www.cisa.gov') return Promise.resolve(defaultCisaKevResponse());
      if (parsed.pathname === '/v1/querybatch') {
        bodies.push(JSON.parse(String(init?.body)));
        return Promise.resolve(Response.json(pages.shift()));
      }
      return Promise.resolve(Response.json(record));
    });
    vi.stubGlobal('fetch', fetch);
    const rows = await new OsvApiService().queryBatch(packages, createMockContext());
    expect(rows.map((row) => row.truncated)).toEqual([false, false]);
    expect(rows.map((row) => row.vulns.length)).toEqual([1, 1]);
    expect(bodies).toEqual([
      {
        queries: packages.map(({ name, ecosystem, version }) => ({
          package: { name, ecosystem },
          version,
        })),
      },
      {
        queries: packages.map(({ name, ecosystem, version }, i) => ({
          package: { name, ecosystem },
          version,
          page_token: i ? 'b1' : 'a1',
        })),
      },
      {
        queries: [{ package: { name: 'a', ecosystem: 'npm' }, version: '1.0.0', page_token: 'a2' }],
      },
    ]);
    expect(
      fetch.mock.calls.filter(([url]) => new URL(String(url)).hostname === 'api.osv.dev'),
    ).toHaveLength(4);
  });

  it('caps token-only pages without calling an unfinished row clean', async () => {
    const fetch = vi.fn(() =>
      Promise.resolve(Response.json({ results: [{ next_page_token: 'more' }, {}] })),
    );
    vi.stubGlobal('fetch', fetch);
    const rows = await new OsvApiService({ maxQueryPages: 1 }).queryBatch(
      packages,
      createMockContext(),
    );
    expect(rows[0]).toMatchObject({ vulns: [], truncated: true, error: null });
    expect(rows[1]).toMatchObject({ vulns: [], truncated: false, error: null });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('retains original positions after indexed rejection and one resubmission', async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(
        Response.json(
          { code: 3, message: 'error in query at index 1: invalid ecosystem' },
          { status: 400 },
        ),
      )
      .mockResolvedValueOnce(Response.json({ results: [{ vulns: [{ id: 'shared' }] }, {}] }))
      .mockResolvedValueOnce(Response.json(record));
    vi.stubGlobal('fetch', fetch);
    const rows = await new OsvApiService().queryBatch(
      [...packages, { name: 'clean', ecosystem: 'npm', version: '1.0.0' }],
      createMockContext(),
    );
    expect(rows.map((row) => row.name)).toEqual(['a', 'b', 'clean']);
    expect(rows[0]?.vulns[0]?.id).toBe('shared');
    expect(rows[1]?.error).toBe(
      'Ecosystem "npm" is not recognized by OSV. Call osv_list_ecosystems to see valid ecosystem strings, then retry with the correct value.',
    );
    expect(rows[2]?.error).toBeNull();
    expect(
      JSON.parse(fetch.mock.calls[1]![1].body).queries.map(
        (query: { package: { name: string } }) => query.package.name,
      ),
    ).toEqual(['a', 'clean']);
  });

  it.each(['invalid query', 'error in query at index 999: invalid ecosystem'])(
    'uses per-row recovery for untrustworthy index: %s',
    async (message) => {
      const fetch = vi.fn((url: string, init?: RequestInit) => {
        const parsed = new URL(url);
        if (parsed.hostname === 'www.cisa.gov') return Promise.resolve(defaultCisaKevResponse());
        if (parsed.pathname === '/v1/querybatch')
          return Promise.resolve(Response.json({ code: 3, message }, { status: 400 }));
        const query = JSON.parse(String(init?.body));
        return Promise.resolve(
          query.package.name === 'a'
            ? Response.json({ vulns: [record] })
            : Response.json({ code: 3, message: 'Invalid ecosystem.' }, { status: 400 }),
        );
      });
      vi.stubGlobal('fetch', fetch);
      const rows = await new OsvApiService({ batchConcurrency: 1 }).queryBatch(
        packages,
        createMockContext(),
      );
      expect(rows[0]?.vulns[0]?.id).toBe('shared');
      expect(rows[1]?.error).toBe('Invalid ecosystem.');
      expect(
        fetch.mock.calls.filter(([url]) => new URL(String(url)).hostname === 'api.osv.dev'),
      ).toHaveLength(3);
    },
  );

  it('bounds repeated rejection and preserves accumulated IDs, token and remaining cap in fallback', async () => {
    const bodies: Array<{ path: string; body: unknown }> = [];
    let native = 0;
    const fetch = vi.fn((url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      if (path.startsWith('/v1/vulns/')) return Promise.resolve(Response.json(record));
      bodies.push({ path, body: JSON.parse(String(init?.body)) });
      if (path === '/v1/querybatch') {
        native++;
        if (native === 1)
          return Promise.resolve(
            Response.json({
              results: [
                { vulns: [{ id: 'shared' }], next_page_token: 'a1' },
                { next_page_token: 'b1' },
                { next_page_token: 'c1' },
              ],
            }),
          );
        return Promise.resolve(
          Response.json(
            { code: 3, message: 'error in query at index 1: invalid ecosystem' },
            { status: 400 },
          ),
        );
      }
      return Promise.resolve(Response.json({ next_page_token: 'still-more' }));
    });
    vi.stubGlobal('fetch', fetch);
    const rows = await new OsvApiService({ maxQueryPages: 2 }).queryBatch(
      [...packages, { name: 'c', ecosystem: 'npm', version: '1.0.0' }],
      createMockContext(),
    );
    expect(native).toBe(3);
    expect(bodies.filter(({ path }) => path === '/v1/query')).toEqual([
      {
        path: '/v1/query',
        body: { package: { name: 'a', ecosystem: 'npm' }, version: '1.0.0', page_token: 'a1' },
      },
      {
        path: '/v1/query',
        body: { package: { name: 'c', ecosystem: 'npm' }, version: '1.0.0', page_token: 'c1' },
      },
    ]);
    expect(rows[0]).toMatchObject({ truncated: true, error: null, vulns: [{ id: 'shared' }] });
    expect(rows[1]?.error).toBe(
      'Ecosystem "npm" is not recognized by OSV. Call osv_list_ecosystems to see valid ecosystem strings, then retry with the correct value.',
    );
    expect(rows[2]).toMatchObject({ truncated: true, error: null, vulns: [] });
  });

  it('isolates a shared detail failure to every dependent row', async () => {
    const fetch = vi.fn((url: string) =>
      Promise.resolve(
        new URL(url).pathname === '/v1/querybatch'
          ? Response.json({
              results: [{ vulns: [{ id: 'gone' }] }, { vulns: [{ id: 'gone' }] }, {}],
            })
          : Response.json({ code: 5, message: 'not found' }, { status: 404 }),
      ),
    );
    vi.stubGlobal('fetch', fetch);
    const rows = await new OsvApiService().queryBatch(
      [...packages, { name: 'clean', ecosystem: 'npm', version: '1.0.0' }],
      createMockContext(),
    );
    expect(rows.map((row) => row.error !== null)).toEqual([true, true, false]);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('does not amplify exhausted transient preflight errors into per-package retries', async () => {
    const fetch = vi.fn((_url: string) =>
      Promise.resolve(
        Response.json({ message: 'Unavailable' }, { status: 503, headers: { 'Retry-After': '0' } }),
      ),
    );
    vi.stubGlobal('fetch', fetch);
    const rows = await new OsvApiService().queryBatch(packages, createMockContext());
    expect(rows.every((row) => row.error !== null)).toBe(true);
    expect(fetch).toHaveBeenCalledTimes(3);
    expect(
      fetch.mock.calls.every((call) => new URL(String(call[0])).pathname === '/v1/querybatch'),
    ).toBe(true);
  });

  it('does not retain raw records between calls', async () => {
    stubOsvApi({ query: () => [record] });
    const service = new OsvApiService();
    await service.queryBatch(packages, createMockContext());
    stubOsvApi({ query: () => [{ ...record, summary: 'Changed' }] });
    expect((await service.queryBatch(packages, createMockContext()))[0]?.vulns[0]?.summary).toBe(
      'Changed',
    );
  });
  it('preflights once and GETs a shared advisory once, with no clean-row details', async () => {
    const fetch = vi.fn((url: string) => {
      const parsed = new URL(url);
      if (parsed.hostname === 'www.cisa.gov') return Promise.resolve(defaultCisaKevResponse());
      return Promise.resolve(
        Response.json(
          parsed.pathname === '/v1/querybatch'
            ? { results: [{ vulns: [{ id: 'shared' }] }, { vulns: [{ id: 'shared' }] }, {}] }
            : record,
        ),
      );
    });
    vi.stubGlobal('fetch', fetch);
    const rows = await new OsvApiService().queryBatch(
      [...packages, { name: 'clean', ecosystem: 'npm', version: '1.0.0' }],
      createMockContext(),
    );
    expect(rows.map((row) => row.error)).toEqual([null, null, null]);
    expect(rows.map((row) => row.vulns.length)).toEqual([1, 1, 0]);
    const osvCalls = fetch.mock.calls.filter(
      ([url]) => new URL(String(url)).hostname === 'api.osv.dev',
    );
    expect(osvCalls).toHaveLength(2);
    expect(new URL(osvCalls[0]![0]).pathname).toBe('/v1/querybatch');
  });

  it('propagates caller cancellation and stops queued work', async () => {
    const controller = new AbortController();
    const fetch = vi.fn(() => {
      controller.abort();
      return Promise.reject(new DOMException('Cancelled', 'AbortError'));
    });
    vi.stubGlobal('fetch', fetch);
    await expect(
      new OsvApiService({ batchConcurrency: 1 }).queryBatch(
        packages,
        createMockContext({ signal: controller.signal }),
      ),
    ).rejects.toThrow();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it.each(['page', 'detail', 'fallback'])(
    'propagates cancellation during %s and starts no queued work',
    async (stage) => {
      const controller = new AbortController();
      let calls = 0;
      const fetch = vi.fn((url: string) => {
        calls++;
        if (calls === 1) {
          if (stage === 'fallback')
            return Promise.resolve(
              Response.json({ code: 3, message: 'invalid query' }, { status: 400 }),
            );
          return Promise.resolve(
            Response.json({
              results: packages.map(() =>
                stage === 'page'
                  ? { next_page_token: 'more' }
                  : { vulns: [{ id: 'shared' }, { id: 'queued' }] },
              ),
            }),
          );
        }
        controller.abort();
        return Promise.reject(new DOMException(`cancelled ${url}`, 'AbortError'));
      });
      vi.stubGlobal('fetch', fetch);
      await expect(
        new OsvApiService({ batchConcurrency: 1 }).queryBatch(
          packages,
          createMockContext({ signal: controller.signal }),
        ),
      ).rejects.toThrow();
      expect(fetch).toHaveBeenCalledTimes(2);
    },
  );

  it('returns an empty service batch without upstream work', async () => {
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);
    expect(await new OsvApiService().queryBatch([], createMockContext())).toEqual([]);
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each([{}, { results: [{}] }, { results: [null, {}] }, { results: [{ vulns: [{}] }, {}] }])(
    'rejects malformed or misaligned upstream batch %j without clean rows',
    async (body) => {
      vi.stubGlobal(
        'fetch',
        vi.fn(() => Promise.resolve(Response.json(body))),
      );
      const rows = await new OsvApiService().queryBatch(packages, createMockContext());
      expect(rows.every((row) => row.error !== null)).toBe(true);
    },
  );
});

describe('GitHub Actions rows matched locally (#69)', () => {
  const GHA = 'GitHub Actions';
  const TJ = 'tj-actions/changed-files';
  const MCPH = 'GHSA-mcph-m25j-8j63';
  const MRRH = 'GHSA-mrrh-fwg8-r2c3';
  const CXWW = 'GHSA-cxww-7g56-2vh6';
  const advisories = [MCPH, MRRH, CXWW].map(loadOsvRecord);
  const known: RawOsvVulnerability[] = [...advisories, record];
  const tjBody = `{"package":{"name":"${TJ}","ecosystem":"GitHub Actions"}}`;
  const npmBody = '{"package":{"name":"a","ecosystem":"npm"},"version":"1.0.0"}';
  const strip = (value: string) => (value.startsWith('v') ? value.slice(1) : value);
  interface Query {
    package: { name: string; ecosystem: string };
    page_token?: string;
    version?: string;
  }

  /**
   * Answer as OSV does for an ecosystem it cannot order: a versioned GitHub Actions query matches
   * explicit `versions` only, a version-less one every advisory for the package; npm `a` gets the
   * shared npm record. `batchStatus` 400 sends the batch to the per-row fallback, `pageSize` splits
   * a package's advisories into token pages, `detail` overrides advisory GETs. Returns each POST.
   */
  function stubOsv(
    options: { batchStatus?: number; pageSize?: number; detail?: (id: string) => unknown } = {},
  ) {
    const sent: Array<{ path: string; body: string }> = [];
    const answer = (query: Query) => {
      const matched = known.filter((candidate) =>
        candidate.affected?.some(
          (entry) =>
            entry.package?.name === query.package.name &&
            entry.package?.ecosystem === query.package.ecosystem &&
            (query.version === undefined ||
              query.package.ecosystem !== GHA ||
              (entry.versions ?? []).some((listed) => strip(listed) === strip(query.version!))),
        ),
      );
      if (options.pageSize === undefined) return { vulns: matched };
      const start = Number(query.page_token ?? 0);
      const end = start + options.pageSize;
      return {
        vulns: matched.slice(start, end),
        ...(end < matched.length ? { next_page_token: String(end) } : {}),
      };
    };
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string, init?: RequestInit) => {
        const parsed = new URL(url);
        if (parsed.hostname === 'www.cisa.gov') return Promise.resolve(defaultCisaKevResponse());
        const path = parsed.pathname;
        if (path.startsWith('/v1/vulns/')) {
          const id = decodeURIComponent(path.slice('/v1/vulns/'.length));
          const body = options.detail?.(id) ?? known.find((candidate) => candidate.id === id);
          return Promise.resolve(Response.json(body));
        }
        const body = String(init?.body);
        sent.push({ path, body });
        if (path === '/v1/querybatch') {
          if (options.batchStatus === 400)
            return Promise.resolve(
              Response.json({ code: 3, message: 'invalid query' }, { status: 400 }),
            );
          const { queries } = JSON.parse(body) as { queries: Query[] };
          return Promise.resolve(
            Response.json({
              results: queries.map((query) => {
                const page = answer(query);
                return { ...page, vulns: page.vulns.map(({ id }) => ({ id })) };
              }),
            }),
          );
        }
        return Promise.resolve(Response.json(answer(JSON.parse(body) as Query)));
      }),
    );
    return sent;
  }
  const ids = (rows: Array<{ vulns: Array<{ id: string }> }>) =>
    rows.map((row) => row.vulns.map(({ id }) => id));

  it.each([
    ['native preflight', 200, '/v1/querybatch'],
    ['fallback', 400, '/v1/query'],
  ])('sends a package-only body beside a versioned npm body on the %s path', async (...args) => {
    const [, status, endpoint] = args;
    const sent = stubOsv({ batchStatus: status });
    const rows = await new OsvApiService().queryBatch(
      [
        { name: 'a', ecosystem: 'npm', version: '1.0.0' },
        { name: TJ, ecosystem: GHA, version: '45.0.7' },
      ],
      createMockContext(),
    );
    expect(sent.filter(({ path }) => path === endpoint).map(({ body }) => body)).toEqual(
      endpoint === '/v1/querybatch' ? [`{"queries":[${npmBody},${tjBody}]}`] : [npmBody, tjBody],
    );
    expect(ids(rows)).toEqual([['shared'], [MRRH]]);
    expect(rows[1]).toMatchObject({
      error: null,
      truncated: false,
      vulns: [{ fixedVersions: ['46.0.1'], severityLabel: 'HIGH' }],
    });
    for (const row of rows) expect(row).not.toHaveProperty('versionOrderingUnavailable');
  });

  it('filters each row to the advisories covering its own pin from one shared hydration', async () => {
    stubOsv();
    const rows = await new OsvApiService().queryBatch(
      [
        { name: TJ, ecosystem: GHA, version: '45.0.7' },
        { name: TJ, ecosystem: GHA, version: '40.2.3' },
        { name: TJ, ecosystem: GHA, version: '46.0.1' },
        { name: 'actions/download-artifact', ecosystem: GHA, version: 'v4' },
        { name: 'actions/download-artifact', ecosystem: GHA, version: '4.1.0' },
        { name: 'actions/checkout', ecosystem: GHA, version: 'v4' },
      ],
      createMockContext(),
    );
    expect(ids(rows)).toEqual([[MRRH], [MCPH, MRRH], [], [], [CXWW], []]);
    expect(rows.map((row) => row.versionOrderingUnavailable)).toEqual([
      undefined,
      undefined,
      undefined,
      true,
      undefined,
      undefined,
    ]);
    expect(rows.every((row) => row.error === null && !row.truncated)).toBe(true);
    const gets = vi
      .mocked(fetch)
      .mock.calls.filter(([url]) => new URL(String(url)).pathname.startsWith('/v1/vulns/'));
    expect(gets).toHaveLength(3);
  });

  it('carries the flag on a failed row only for a version it cannot order', async () => {
    stubOsv({ detail: (id) => (id === MRRH ? {} : undefined) });
    const rows = await new OsvApiService().queryBatch(
      [
        { name: TJ, ecosystem: GHA, version: '45.0.7' },
        { name: TJ, ecosystem: GHA, version: 'v45' },
      ],
      createMockContext(),
    );
    const error = `OSV could not retrieve advisory ${MRRH}.`;
    expect(rows).toMatchObject([
      { error, vulns: [] },
      { error, vulns: [], versionOrderingUnavailable: true },
    ]);
    expect(rows[0]).not.toHaveProperty('versionOrderingUnavailable');
  });

  it('binds a row cursor to the versioned query and resumes the package-only matching', async () => {
    const capped = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
    const sent = stubOsv({ pageSize: 1 });
    const pkg = { name: TJ, ecosystem: GHA, version: '45.0.7' };
    const [row] = await capped.queryBatch([pkg], createMockContext());
    expect(row).toMatchObject({ vulns: [], truncated: true, error: null });
    expect(row).not.toHaveProperty('versionOrderingUnavailable');
    const cursor = row?.nextCursor;
    expect(cursor).toEqual(expect.any(String));
    const resume = (version: string) =>
      capped.queryPackage(TJ, GHA, version, createMockContext(), { ...pkg, version }, cursor);
    await expect(resume('45.0.7')).resolves.toMatchObject({
      invalid: false,
      truncated: false,
      vulns: [{ id: MRRH }],
    });
    expect(sent.map(({ body }) => body)).toEqual([
      `{"queries":[${tjBody}]}`,
      tjBody.replace(/}$/, ',"page_token":"1"}'),
    ]);
    await expect(resume('40.2.3')).rejects.toMatchObject({ data: { reason: 'invalid_cursor' } });
  });
});

describe('GIT repository URL case handling in native batch (#106)', () => {
  it('rides both mixed-case GIT targets in one POST /v1/querybatch call alongside single-target GIT rows, deduplicating IDs and omitting sourceNames', async () => {
    const batchCalls: Array<
      Array<{ package: { name: string; ecosystem: string }; version?: string }>
    > = [];
    const detailCalls: string[] = [];
    const records: Record<string, RawOsvVulnerability> = {
      'CVE-IM-1': { id: 'CVE-IM-1', summary: 'ImageMagick advisory' },
      'OSV-HDF-1': { id: 'OSV-HDF-1', summary: 'HDF5 mixed-case advisory' },
      'CVE-HDF-SHARED': { id: 'CVE-HDF-SHARED', summary: 'Shared across both spellings' },
      'CVE-HDF-2': { id: 'CVE-HDF-2', summary: 'HDF5 lowercase advisory' },
      'CURL-CVE-1': { id: 'CURL-CVE-1', summary: 'curl advisory' },
    };
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name: string; ecosystem: string }; version?: string }>;
          };
          batchCalls.push(queries);
          return Response.json({
            results: queries.map((q) => {
              if (q.package.name === 'https://github.com/imagemagick/imagemagick') {
                return { vulns: [{ id: 'CVE-IM-1' }] };
              }
              if (q.package.name === 'https://github.com/HDFGroup/hdf5') {
                return { vulns: [{ id: 'OSV-HDF-1' }, { id: 'CVE-HDF-SHARED' }] };
              }
              if (q.package.name === 'https://github.com/hdfgroup/hdf5') {
                return { vulns: [{ id: 'CVE-HDF-SHARED' }, { id: 'CVE-HDF-2' }] };
              }
              if (
                q.package.name === 'https://github.com/curl/curl' ||
                q.package.name === 'https://github.com/curl/curl.git'
              ) {
                return { vulns: [{ id: 'CURL-CVE-1' }] };
              }
              return {};
            }),
          });
        }
        if (parsed.pathname.startsWith('/v1/vulns/')) {
          const id = decodeURIComponent(parsed.pathname.slice('/v1/vulns/'.length));
          detailCalls.push(id);
          return Response.json(records[id]);
        }
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );

    const rows = await new OsvApiService().queryBatch(
      [
        {
          name: 'https://github.com/ImageMagick/ImageMagick',
          ecosystem: 'GIT',
          version: '7.1.0-0',
        },
        { name: 'HTTPS://GitHub.com/HDFGroup/hdf5', ecosystem: 'GIT', version: '1.14.3' },
        { name: 'HTTPS://GitHub.com/curl/curl', ecosystem: 'GIT', version: '8.5.0' },
        { name: 'https://github.com/curl/curl.GIT', ecosystem: 'GIT', version: '8.5.0' },
      ],
      createMockContext(),
    );

    expect(batchCalls).toHaveLength(1);
    expect(batchCalls[0]).toEqual([
      {
        package: { name: 'https://github.com/ImageMagick/ImageMagick', ecosystem: 'GIT' },
        version: '7.1.0-0',
      },
      {
        package: { name: 'https://github.com/imagemagick/imagemagick', ecosystem: 'GIT' },
        version: '7.1.0-0',
      },
      {
        package: { name: 'https://github.com/HDFGroup/hdf5', ecosystem: 'GIT' },
        version: '1.14.3',
      },
      {
        package: { name: 'https://github.com/hdfgroup/hdf5', ecosystem: 'GIT' },
        version: '1.14.3',
      },
      { package: { name: 'https://github.com/curl/curl', ecosystem: 'GIT' }, version: '8.5.0' },
      { package: { name: 'https://github.com/curl/curl.git', ecosystem: 'GIT' }, version: '8.5.0' },
    ]);
    // Shared CVE-HDF-SHARED and CURL-CVE-1 each hydrated once across targets/rows.
    expect(detailCalls.sort()).toEqual([
      'CURL-CVE-1',
      'CVE-HDF-2',
      'CVE-HDF-SHARED',
      'CVE-IM-1',
      'OSV-HDF-1',
    ]);
    expect(
      rows.map((r) => ({
        name: r.name,
        ids: r.vulns.map((v) => v.id),
        error: r.error,
        truncated: r.truncated,
      })),
    ).toEqual([
      {
        name: 'https://github.com/ImageMagick/ImageMagick',
        ids: ['CVE-IM-1'],
        error: null,
        truncated: false,
      },
      {
        name: 'HTTPS://GitHub.com/HDFGroup/hdf5',
        ids: ['OSV-HDF-1', 'CVE-HDF-SHARED', 'CVE-HDF-2'],
        error: null,
        truncated: false,
      },
      {
        name: 'HTTPS://GitHub.com/curl/curl',
        ids: ['CURL-CVE-1'],
        error: null,
        truncated: false,
      },
      {
        name: 'https://github.com/curl/curl.GIT',
        ids: ['CURL-CVE-1'],
        error: null,
        truncated: false,
      },
    ]);
    for (const row of rows) {
      expect(row).not.toHaveProperty('sourceNames');
      expect(row).not.toHaveProperty('sourceResolutionUnavailable');
    }
  });

  it('fails the GIT batch row if either target errors', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
          if (queries.length === 2) {
            return Response.json(
              { code: 3, message: 'error in query at index 1: bad target' },
              { status: 400 },
            );
          }
          return Response.json({ results: [{ vulns: [{ id: 'OSV-HDF-1' }] }] });
        }
        if (parsed.pathname === '/v1/vulns/OSV-HDF-1') {
          return Response.json({ id: 'OSV-HDF-1', summary: 'ok' });
        }
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );

    const [row] = await new OsvApiService().queryBatch(
      [{ name: 'https://github.com/HDFGroup/hdf5', ecosystem: 'GIT', version: '1.14.3' }],
      createMockContext(),
    );
    expect(row).toMatchObject({
      name: 'https://github.com/HDFGroup/hdf5',
      vulns: [],
      error: 'error in query at index 1: bad target',
    });
    expect(row).not.toHaveProperty('sourceNames');
  });

  it('emits a validated v2 cursor for capped mixed-case GIT rows and v1 cursor for capped host-only GIT rows', async () => {
    const queryBodies: unknown[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name: string } }>;
          };
          queryBodies.push(queries);
          return Response.json({
            results: queries.map((q) =>
              q.package.name === 'https://github.com/curl/curl'
                ? { vulns: [{ id: 'CURL-1' }], next_page_token: 'curl-p2' }
                : {},
            ),
          });
        }
        if (parsed.pathname === '/v1/vulns/CURL-1') return Response.json({ id: 'CURL-1' });
        if (parsed.pathname === '/v1/query') {
          const body = JSON.parse(String(init?.body)) as { package: { name: string } };
          queryBodies.push(body);
          if (body.package.name === 'https://github.com/imagemagick/imagemagick') {
            return Response.json({ vulns: [{ id: 'CVE-IM-1' }] });
          }
          return Response.json({ vulns: [{ id: 'CURL-2' }] });
        }
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );

    const capped = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
    const rows = await capped.queryBatch(
      [
        {
          name: 'https://github.com/ImageMagick/ImageMagick',
          ecosystem: 'GIT',
          version: '7.1.0-0',
        },
        { name: 'HTTPS://GitHub.com/curl/curl', ecosystem: 'GIT', version: '8.5.0' },
      ],
      createMockContext(),
    );
    expect(rows[0]).toMatchObject({
      name: 'https://github.com/ImageMagick/ImageMagick',
      vulns: [],
      truncated: true,
      error: null,
      nextCursor: expect.any(String),
    });
    expect(rows[1]).toMatchObject({
      name: 'HTTPS://GitHub.com/curl/curl',
      vulns: [{ id: 'CURL-1' }],
      truncated: true,
      error: null,
      nextCursor: expect.any(String),
    });

    const resumedIm = await capped.queryPackage(
      'https://github.com/ImageMagick/ImageMagick',
      'GIT',
      '7.1.0-0',
      createMockContext(),
      undefined,
      rows[0]!.nextCursor,
    );
    expect(resumedIm.invalid).toBe(false);
    if (!resumedIm.invalid) {
      expect(resumedIm.truncated).toBe(false);
      expect(resumedIm.vulns.map((v) => v.id)).toEqual(['CVE-IM-1']);
    }

    const resumedCurl = await capped.queryPackage(
      'HTTPS://GitHub.com/curl/curl',
      'GIT',
      '8.5.0',
      createMockContext(),
      undefined,
      rows[1]!.nextCursor,
    );
    expect(resumedCurl.invalid).toBe(false);
    if (!resumedCurl.invalid) {
      expect(resumedCurl.truncated).toBe(false);
      expect(resumedCurl.vulns.map((v) => v.id)).toEqual(['CURL-2']);
    }
    expect(queryBodies).toEqual([
      [
        {
          package: { name: 'https://github.com/ImageMagick/ImageMagick', ecosystem: 'GIT' },
          version: '7.1.0-0',
        },
        { package: { name: 'https://github.com/curl/curl', ecosystem: 'GIT' }, version: '8.5.0' },
      ],
      {
        package: { name: 'https://github.com/imagemagick/imagemagick', ecosystem: 'GIT' },
        version: '7.1.0-0',
      },
      {
        package: { name: 'https://github.com/curl/curl', ecosystem: 'GIT' },
        version: '8.5.0',
        page_token: 'curl-p2',
      },
    ]);
  });
});

describe('Go #subpath PURLs, package-less GIT fixes, Ubuntu Pro wire dispatch, and pkg:github dual-ecosystem in native batch (#108, #109, #111, #112)', () => {
  it('packs Go #subpath PURL targets in one /v1/querybatch call, deduplicates hydrations, fails on single-target error, and keeps bare Go tuples single-target (#108)', async () => {
    const batchCalls: Array<
      Array<{ package: { name?: string; ecosystem?: string; purl?: string }; version?: string }>
    > = [];
    const detailCalls: string[] = [];
    const fixtures = Object.fromEntries(
      ['GHSA-9g5q-2w5x-hmxf', 'GO-2026-5775', 'GO-2026-5777', 'GO-2021-0052'].map((id) => [
        id,
        loadOsvRecord(id),
      ]),
    );
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{
              package: { name?: string; ecosystem?: string; purl?: string };
              version?: string;
            }>;
          };
          batchCalls.push(queries);
          return Response.json({
            results: queries.map((q) => {
              if (q.package.name === 'github.com/go-chi/chi/v5') {
                return { vulns: [{ id: 'GO-2026-5775' }, { id: 'GO-2026-5777' }] };
              }
              if (q.package.name === 'github.com/go-chi/chi/v5/middleware') {
                return { vulns: [{ id: 'GHSA-9g5q-2w5x-hmxf' }, { id: 'GO-2026-5775' }] };
              }
              if (q.package.name === 'github.com/gin-gonic/gin') {
                return { vulns: [{ id: 'GO-2021-0052' }] };
              }
              if (q.package.purl === 'pkg:golang/github.com/gin-gonic/gin@v1.7.0') {
                return { vulns: [{ id: 'GO-2021-0052' }] };
              }
              return {};
            }),
          });
        }
        if (parsed.pathname.startsWith('/v1/vulns/')) {
          const id = decodeURIComponent(parsed.pathname.slice('/v1/vulns/'.length));
          detailCalls.push(id);
          return Response.json(fixtures[id]);
        }
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );

    const rows = await new OsvApiService().queryBatch(
      [
        { purl: 'pkg:golang/github.com/go-chi/chi/v5@v5.1.0#middleware' },
        { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.7.0#binding' },
        { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.7.0' },
        { name: 'github.com/gin-gonic/gin/binding', ecosystem: 'Go', version: 'v1.7.0' },
      ],
      createMockContext(),
    );

    expect(batchCalls).toHaveLength(1);
    expect(batchCalls[0]).toEqual([
      { package: { name: 'github.com/go-chi/chi/v5', ecosystem: 'Go' }, version: 'v5.1.0' },
      {
        package: { name: 'github.com/go-chi/chi/v5/middleware', ecosystem: 'Go' },
        version: 'v5.1.0',
      },
      { package: { name: 'github.com/gin-gonic/gin', ecosystem: 'Go' }, version: 'v1.7.0' },
      { package: { name: 'github.com/gin-gonic/gin/binding', ecosystem: 'Go' }, version: 'v1.7.0' },
      { package: { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.7.0' } },
      { package: { name: 'github.com/gin-gonic/gin/binding', ecosystem: 'Go' }, version: 'v1.7.0' },
    ]);
    // GO-2026-5775 and GO-2021-0052 each hydrated once despite appearing on multiple targets/rows.
    expect(detailCalls.sort()).toEqual([
      'GHSA-9g5q-2w5x-hmxf',
      'GO-2021-0052',
      'GO-2026-5775',
      'GO-2026-5777',
    ]);
    expect(rows[0]).toMatchObject({
      name: 'github.com/go-chi/chi/v5/middleware',
      ecosystem: 'Go',
      version: 'v5.1.0',
      purl: 'pkg:golang/github.com/go-chi/chi/v5@v5.1.0#middleware',
      error: null,
      truncated: false,
      vulns: [
        { id: 'GO-2026-5775', fixedVersions: ['5.3.0'] },
        { id: 'GO-2026-5777', fixedVersions: ['5.3.0'] },
        { id: 'GHSA-9g5q-2w5x-hmxf', fixedVersions: ['5.3.0'] },
      ],
    });
    expect(rows[1]).toMatchObject({
      name: 'github.com/gin-gonic/gin/binding',
      vulns: [{ id: 'GO-2021-0052', fixedVersions: ['1.7.7'] }],
      error: null,
    });
    expect(rows[3]?.vulns).toEqual([]);
    for (const row of rows) {
      expect(row).not.toHaveProperty('sourceNames');
      expect(row).not.toHaveProperty('sourceResolutionUnavailable');
    }
  });

  it('fails a Go #subpath batch row when either target errors and resumes capped rows via v2 cursor (#108)', async () => {
    const queryBodies: unknown[] = [];
    const go5775 = loadOsvRecord('GO-2026-5775');
    const ghsa9g5q = loadOsvRecord('GHSA-9g5q-2w5x-hmxf');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name: string } }>;
          };
          queryBodies.push(queries);
          return Response.json({
            results: queries.map((q) =>
              q.package.name === 'github.com/go-chi/chi/v5'
                ? { vulns: [{ id: 'GO-2026-5775' }] }
                : {},
            ),
          });
        }
        if (parsed.pathname === '/v1/vulns/GO-2026-5775') return Response.json(go5775);
        if (parsed.pathname === '/v1/query') {
          const body = JSON.parse(String(init?.body)) as { package: { name: string } };
          queryBodies.push(body);
          return Response.json({ vulns: [ghsa9g5q] });
        }
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );

    const capped = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
    const purl = 'pkg:golang/github.com/go-chi/chi/v5@v5.1.0#middleware';
    const [row] = await capped.queryBatch([{ purl }], createMockContext());
    expect(row).toMatchObject({
      vulns: [{ id: 'GO-2026-5775', fixedVersions: ['5.3.0'] }],
      truncated: true,
      error: null,
      nextCursor: expect.any(String),
    });
    const resumed = await capped.queryPackage(
      row!.name,
      row!.ecosystem,
      row!.version,
      createMockContext(),
      {
        name: 'github.com/go-chi/chi/v5/middleware',
        ecosystem: 'Go',
        version: 'v5.1.0',
        purl,
        embeddedVersion: true,
        wirePurl: purl,
        releaseName: 'github.com/go-chi/chi/v5',
      },
      row!.nextCursor,
    );
    expect(resumed.invalid).toBe(false);
    if (!resumed.invalid) {
      expect(resumed.truncated).toBe(false);
      expect(resumed.vulns.map((v) => ({ id: v.id, fixed: v.fixedVersions }))).toEqual([
        { id: 'GHSA-9g5q-2w5x-hmxf', fixed: ['5.3.0'] },
      ]);
    }
    expect(queryBodies).toEqual([
      [{ package: { name: 'github.com/go-chi/chi/v5', ecosystem: 'Go' }, version: 'v5.1.0' }],
      {
        package: { name: 'github.com/go-chi/chi/v5/middleware', ecosystem: 'Go' },
        version: 'v5.1.0',
      },
    ]);

    // Single-target error fails the Go #subpath batch row rather than returning partial findings.
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
          if (queries.length === 2) {
            return Response.json(
              { code: 3, message: 'error in query at index 1: bad subpath target' },
              { status: 400 },
            );
          }
          return Response.json({ results: [{ vulns: [{ id: 'GO-2026-5775' }] }] });
        }
        if (parsed.pathname === '/v1/vulns/GO-2026-5775') return Response.json(go5775);
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );
    const [failedGoRow] = await new OsvApiService().queryBatch([{ purl }], createMockContext());
    expect(failedGoRow).toMatchObject({
      vulns: [],
      error: 'error in query at index 1: bad subpath target',
    });
    expect(failedGoRow).not.toHaveProperty('sourceNames');
  });

  it('populates fixedVersions on package-less GIT CURL-* advisories and isolates GIT-only / packaged non-GIT records in batch (#109)', async () => {
    const records = Object.fromEntries(
      [
        'CURL-CVE-2024-0853',
        'CURL-CVE-2024-11053',
        'CURL-CVE-2024-2004',
        'CVE-2025-14524',
        'PYSEC-2025-62',
      ].map((id) => [id, loadOsvRecord(id)]),
    );
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name: string; ecosystem: string } }>;
          };
          return Response.json({
            results: queries.map((q) => {
              if (
                q.package.ecosystem === 'GIT' &&
                q.package.name === 'https://github.com/curl/curl'
              ) {
                return {
                  vulns: [
                    { id: 'CURL-CVE-2024-0853' },
                    { id: 'CURL-CVE-2024-11053' },
                    { id: 'CURL-CVE-2024-2004' },
                    { id: 'CVE-2025-14524' },
                  ],
                };
              }
              if (
                q.package.ecosystem === 'GIT' &&
                q.package.name === 'https://github.com/python/cpython'
              ) {
                return { vulns: [{ id: 'PYSEC-2025-62' }] };
              }
              return {};
            }),
          });
        }
        if (parsed.pathname.startsWith('/v1/vulns/')) {
          const id = decodeURIComponent(parsed.pathname.slice('/v1/vulns/'.length));
          return Response.json(records[id]);
        }
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );

    const rows = await new OsvApiService().queryBatch(
      [
        { name: 'https://github.com/curl/curl', ecosystem: 'GIT', version: '8.5.0' },
        { purl: 'pkg:github/curl/curl@8.5.0' },
        { name: 'https://github.com/python/cpython', ecosystem: 'GIT', version: '3.12.0' },
      ],
      createMockContext(),
    );
    const expectedCurl = [
      { id: 'CURL-CVE-2024-0853', fixedVersions: ['8.6.0'] },
      { id: 'CURL-CVE-2024-11053', fixedVersions: ['8.11.1'] },
      { id: 'CURL-CVE-2024-2004', fixedVersions: ['8.7.0'] },
      { id: 'CVE-2025-14524', fixedVersions: [] },
    ];
    expect(rows[0]?.vulns).toMatchObject(expectedCurl);
    expect(rows[1]?.vulns).toMatchObject(expectedCurl);
    expect(rows[2]?.vulns).toMatchObject([{ id: 'PYSEC-2025-62', fixedVersions: [] }]);
  });

  it('dispatches plain Ubuntu:Pro batch rows under Ubuntu:<MM.YY> while echoing Ubuntu:Pro, retaining base fixedVersions, and binding v2 cursors (#111)', async () => {
    const batchCalls: Array<
      Array<{ package: { name: string; ecosystem: string }; version?: string }>
    > = [];
    const usn6859 = loadOsvRecord('USN-6859-1');
    const lsn0118 = loadOsvRecord('LSN-0118-1');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1experimental/ubuntu/binary-to-source') {
          const { binary_names } = JSON.parse(String(init?.body)) as { binary_names: string[] };
          return Response.json({ results: binary_names.map((n) => ({ source_names: [n] })) });
        }
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name: string; ecosystem: string }; version?: string }>;
          };
          batchCalls.push(queries);
          return Response.json({
            results: queries.map((q) => {
              if (q.package.ecosystem === 'Ubuntu:24.04' && q.package.name === 'openssh') {
                return { vulns: [{ id: 'USN-6859-1' }], next_page_token: 'noble-p2' };
              }
              if (q.package.ecosystem === 'Ubuntu:Pro:FIPS-updates:22.04:LTS') {
                return { vulns: [{ id: 'LSN-0118-1' }] };
              }
              return {};
            }),
          });
        }
        if (parsed.pathname === '/v1/vulns/USN-6859-1') return Response.json(usn6859);
        if (parsed.pathname === '/v1/vulns/LSN-0118-1') return Response.json(lsn0118);
        if (parsed.pathname === '/v1/query') {
          const body = JSON.parse(String(init?.body)) as {
            package: { name: string; ecosystem: string };
            page_token?: string;
          };
          expect(body.package.ecosystem).toBe('Ubuntu:24.04');
          expect(body.page_token).toBe('noble-p2');
          return Response.json({ vulns: [] });
        }
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );

    const service = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
    const rows = await service.queryBatch(
      [
        { purl: 'pkg:deb/ubuntu/openssh@1:9.6p1-3ubuntu13?distro=esm-infra/noble' },
        {
          name: 'linux',
          ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS',
          version: '5.15.0-1',
        },
      ],
      createMockContext(),
    );

    expect(batchCalls).toEqual([
      [
        { package: { name: 'openssh', ecosystem: 'Ubuntu:24.04' }, version: '1:9.6p1-3ubuntu13' },
        {
          package: { name: 'linux', ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS' },
          version: '5.15.0-1',
        },
      ],
    ]);
    expect(rows[0]).toMatchObject({
      name: 'openssh',
      ecosystem: 'Ubuntu:Pro:24.04:LTS',
      version: '1:9.6p1-3ubuntu13',
      truncated: true,
      nextCursor: expect.any(String),
      error: null,
      vulns: [{ id: 'USN-6859-1', fixedVersions: ['1:9.6p1-3ubuntu13.3'] }],
    });
    expect(rows[1]?.ecosystem).toBe('Ubuntu:Pro:FIPS-updates:22.04:LTS');

    // Resume plain Ubuntu:Pro row via queryPackage cleanly; reject cross-replay on Ubuntu:24.04.
    const resumed = await service.queryPackage(
      'openssh',
      'Ubuntu:Pro:24.04:LTS',
      '1:9.6p1-3ubuntu13',
      createMockContext(),
      {
        name: 'openssh',
        ecosystem: 'Ubuntu:Pro:24.04:LTS',
        version: '1:9.6p1-3ubuntu13',
        purl: 'pkg:deb/ubuntu/openssh@1:9.6p1-3ubuntu13?distro=esm-infra/noble',
        embeddedVersion: true,
      },
      rows[0]!.nextCursor,
    );
    expect(resumed.invalid).toBe(false);
    if (!resumed.invalid) expect(resumed.truncated).toBe(false);

    await expect(
      service.queryPackage(
        'openssh',
        'Ubuntu:24.04',
        '1:9.6p1-3ubuntu13',
        createMockContext(),
        undefined,
        rows[0]!.nextCursor,
      ),
    ).rejects.toMatchObject({ data: { reason: 'invalid_cursor' } });
  });

  it('packs pkg:github GIT + versionless GitHub Actions targets in batch, matches GHA per target, preserves GIT advisories, and guards unstarted GHA targets on truncation (#112)', async () => {
    const batchCalls: Array<
      Array<{ package: { name: string; ecosystem: string }; version?: string }>
    > = [];
    const records = Object.fromEntries(
      [
        'GHSA-qmg3-hpqr-gqvc',
        'GHSA-cxww-7g56-2vh6',
        'CVE-2025-30066',
        'GHSA-mrrh-fwg8-r2c3',
        'GHSA-mcph-m25j-8j63',
        'GHSA-p756-rfxh-x63h',
      ].map((id) => [id, loadOsvRecord(id)]),
    );
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name: string; ecosystem: string }; version?: string }>;
          };
          batchCalls.push(queries);
          return Response.json({
            results: queries.map((q) => {
              if (
                q.package.ecosystem === 'GitHub Actions' &&
                q.package.name === 'reviewdog/action-setup'
              ) {
                return { vulns: [{ id: 'GHSA-qmg3-hpqr-gqvc' }] };
              }
              if (
                q.package.ecosystem === 'GitHub Actions' &&
                q.package.name === 'actions/download-artifact'
              ) {
                return { vulns: [{ id: 'GHSA-cxww-7g56-2vh6' }] };
              }
              if (
                q.package.ecosystem === 'GIT' &&
                q.package.name === 'https://github.com/tj-actions/changed-files'
              ) {
                return { vulns: [{ id: 'CVE-2025-30066' }] };
              }
              if (
                q.package.ecosystem === 'GitHub Actions' &&
                q.package.name === 'tj-actions/changed-files'
              ) {
                return { vulns: [{ id: 'GHSA-mcph-m25j-8j63' }, { id: 'GHSA-mrrh-fwg8-r2c3' }] };
              }
              if (
                q.package.ecosystem === 'GitHub Actions' &&
                q.package.name === 'Azure/setup-kubectl'
              ) {
                return { vulns: [{ id: 'GHSA-p756-rfxh-x63h' }] };
              }
              return {};
            }),
          });
        }
        if (parsed.pathname.startsWith('/v1/vulns/')) {
          const id = decodeURIComponent(parsed.pathname.slice('/v1/vulns/'.length));
          return Response.json(records[id]);
        }
        if (parsed.pathname === '/v1/query') {
          const body = JSON.parse(String(init?.body)) as {
            package: { name: string; ecosystem: string };
          };
          if (
            body.package.ecosystem === 'GitHub Actions' &&
            body.package.name === 'actions/download-artifact'
          ) {
            return Response.json({ vulns: [records['GHSA-cxww-7g56-2vh6']] });
          }
          return Response.json({});
        }
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );

    const rows = await new OsvApiService().queryBatch(
      [
        { purl: 'pkg:github/reviewdog/action-setup@v1' },
        { purl: 'pkg:github/actions/download-artifact@v4.1.0' },
        { purl: 'pkg:github/actions/download-artifact@v4' },
        { purl: 'pkg:github/tj-actions/changed-files@45.0.7' },
        { purl: 'pkg:github/Azure/setup-kubectl@2.0.0' },
        { purl: 'pkg:github/curl/curl@curl-99_0_0' },
        // Plain GIT tuple stays GIT-only (never queries GitHub Actions).
        {
          name: 'https://github.com/actions/download-artifact',
          ecosystem: 'GIT',
          version: 'v4.1.0',
        },
      ],
      createMockContext(),
    );

    expect(batchCalls).toHaveLength(1);
    expect(batchCalls[0]).toEqual([
      {
        package: { name: 'https://github.com/reviewdog/action-setup', ecosystem: 'GIT' },
        version: 'v1',
      },
      { package: { name: 'reviewdog/action-setup', ecosystem: 'GitHub Actions' } },
      {
        package: { name: 'https://github.com/actions/download-artifact', ecosystem: 'GIT' },
        version: 'v4.1.0',
      },
      { package: { name: 'actions/download-artifact', ecosystem: 'GitHub Actions' } },
      {
        package: { name: 'https://github.com/actions/download-artifact', ecosystem: 'GIT' },
        version: 'v4',
      },
      { package: { name: 'actions/download-artifact', ecosystem: 'GitHub Actions' } },
      {
        package: { name: 'https://github.com/tj-actions/changed-files', ecosystem: 'GIT' },
        version: '45.0.7',
      },
      { package: { name: 'tj-actions/changed-files', ecosystem: 'GitHub Actions' } },
      {
        package: { name: 'https://github.com/Azure/setup-kubectl', ecosystem: 'GIT' },
        version: '2.0.0',
      },
      {
        package: { name: 'https://github.com/azure/setup-kubectl', ecosystem: 'GIT' },
        version: '2.0.0',
      },
      { package: { name: 'Azure/setup-kubectl', ecosystem: 'GitHub Actions' } },
      { package: { name: 'azure/setup-kubectl', ecosystem: 'GitHub Actions' } },
      {
        package: { name: 'https://github.com/curl/curl', ecosystem: 'GIT' },
        version: 'curl-99_0_0',
      },
      { package: { name: 'curl/curl', ecosystem: 'GitHub Actions' } },
      {
        package: { name: 'https://github.com/actions/download-artifact', ecosystem: 'GIT' },
        version: 'v4.1.0',
      },
    ]);

    expect(rows[0]).toMatchObject({
      vulns: [{ id: 'GHSA-qmg3-hpqr-gqvc' }],
      error: null,
      truncated: false,
    });
    expect(rows[0]).not.toHaveProperty('versionOrderingUnavailable');
    expect(rows[1]).toMatchObject({
      vulns: [{ id: 'GHSA-cxww-7g56-2vh6', fixedVersions: ['4.1.3'], severityLabel: 'HIGH' }],
      error: null,
      truncated: false,
    });
    expect(rows[1]).not.toHaveProperty('versionOrderingUnavailable');
    expect(rows[2]).toMatchObject({
      vulns: [],
      error: null,
      truncated: false,
      versionOrderingUnavailable: true,
    });
    expect(rows[3]).toMatchObject({
      vulns: [
        { id: 'CVE-2025-30066', fixedVersions: [] },
        { id: 'GHSA-mrrh-fwg8-r2c3', fixedVersions: ['46.0.1'] },
      ],
      error: null,
      truncated: false,
    });
    expect(rows[3]).not.toHaveProperty('versionOrderingUnavailable');
    expect(rows[4]).toMatchObject({
      vulns: [{ id: 'GHSA-p756-rfxh-x63h', fixedVersions: ['3'] }],
      error: null,
      truncated: false,
    });
    expect(rows[5]).toMatchObject({ vulns: [], error: null, truncated: false });
    expect(rows[5]).not.toHaveProperty('versionOrderingUnavailable');
    expect(rows[6]).toMatchObject({ vulns: [], error: null, truncated: false });
    expect(rows[6]).not.toHaveProperty('versionOrderingUnavailable');

    // Capped at maxQueryPages: 1 on actions/download-artifact@v4 stops after GIT without setting
    // versionOrderingUnavailable on the unstarted GHA target, then resumes cleanly via queryPackage.
    const capped = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
    const [cappedRow] = await capped.queryBatch(
      [{ purl: 'pkg:github/actions/download-artifact@v4' }],
      createMockContext(),
    );
    expect(cappedRow).toMatchObject({
      vulns: [],
      truncated: true,
      error: null,
      nextCursor: expect.any(String),
    });
    expect(cappedRow).not.toHaveProperty('versionOrderingUnavailable');

    const resumed = await capped.queryPackage(
      'https://github.com/actions/download-artifact',
      'GIT',
      'v4',
      createMockContext(),
      {
        name: 'https://github.com/actions/download-artifact',
        ecosystem: 'GIT',
        version: 'v4',
        purl: 'pkg:github/actions/download-artifact@v4',
        githubActionsName: 'actions/download-artifact',
      },
      cappedRow!.nextCursor,
    );
    expect(resumed.invalid).toBe(false);
    if (!resumed.invalid) {
      expect(resumed.truncated).toBe(false);
      expect(resumed.vulns).toEqual([]);
      expect(resumed.versionOrderingUnavailable).toBe(true);
    }

    // Single-target error fails a pkg:github batch row rather than returning partial findings.
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
          if (queries.length === 2) {
            return Response.json(
              { code: 3, message: 'error in query at index 1: bad gha target' },
              { status: 400 },
            );
          }
          return Response.json({ results: [{ vulns: [{ id: 'CVE-2025-30066' }] }] });
        }
        if (parsed.pathname === '/v1/vulns/CVE-2025-30066') {
          return Response.json(records['CVE-2025-30066']);
        }
        throw new Error(`Unexpected request: ${parsed.pathname}`);
      }),
    );
    const [failedGhRow] = await new OsvApiService().queryBatch(
      [{ purl: 'pkg:github/tj-actions/changed-files@45.0.7' }],
      createMockContext(),
    );
    expect(failedGhRow).toMatchObject({
      vulns: [],
      error: 'error in query at index 1: bad gha target',
    });
    expect(failedGhRow).not.toHaveProperty('sourceNames');
  });
});
