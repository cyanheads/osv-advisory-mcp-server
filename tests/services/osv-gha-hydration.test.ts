/**
 * @fileoverview How a GitHub Actions batch row answers when hydrating one advisory of its package
 * fails. The version-less preflight lists every advisory of the package, so a row now depends on
 * records 0.6.1 never fetched: its versioned preflight matched explicit `versions` only, and for
 * these range-only advisories it hydrated nothing and answered every row. Each upstream route is
 * explicit; a catch-all route answers anything else with a 599 the assertions reject.
 * @module tests/services/osv-gha-hydration.test
 */
import { createFetchMock, createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CISA_KEV_URL } from '@/services/osv-api/cisa-kev.js';
import { OsvApiService } from '@/services/osv-api/osv-api-service.js';
import { defaultCisaKevResponse, loadOsvRecord } from '../helpers/osv-fixtures.js';

const GHA = 'GitHub Actions';
const TJ = 'tj-actions/changed-files';
const MCPH = 'GHSA-mcph-m25j-8j63';
const MRRH = 'GHSA-mrrh-fwg8-r2c3';
const BASE = 'https://api.osv.dev';
/** MRRH (`0` → `46.0.1`) covers 45.0.7 and 40.2.3; MCPH (`0` → `41`) covers 40.2.3 only. */
const pins = ['45.0.7', '46.0.1', '40.2.3'];
const packages = pins.map((version) => ({ name: TJ, ecosystem: GHA, version }));
const packageOnlyBody = JSON.stringify({ package: { name: TJ, ecosystem: GHA } });

const path = (request: Request) => {
  const url = new URL(request.url);
  return url.origin === BASE
    ? `${request.method} ${url.pathname}`
    : `${request.method} ${url.href}`;
};
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  Response.json(body, { status, headers });

/**
 * OSV for the tj-actions package: the preflight lists both advisories, MRRH's GET serves its
 * record, MCPH's GET is `mcph`, and `query` answers the package-only `POST /v1/query`.
 */
function harness(mcph: (request: Request) => Response | Promise<Response>, query?: () => Response) {
  const catchAll = {
    match: () => true,
    respond: (request: Request) => json({ message: `unrouted ${path(request)}` }, 599),
  };
  /** Request bodies of every POST, in call order, for the assertions after the call. */
  const posted: string[] = [];
  const http = createFetchMock([
    {
      method: 'POST',
      match: `${BASE}/v1/querybatch`,
      respond: async (request) => {
        const text = await request.text();
        posted.push(text);
        const { queries } = JSON.parse(text) as { queries: unknown[] };
        return json({ results: queries.map(() => ({ vulns: [{ id: MCPH }, { id: MRRH }] })) });
      },
    },
    { method: 'GET', match: `${BASE}/v1/vulns/${MRRH}`, respond: () => json(loadOsvRecord(MRRH)) },
    { method: 'GET', match: `${BASE}/v1/vulns/${MCPH}`, respond: mcph },
    ...(query
      ? [
          {
            method: 'POST',
            match: `${BASE}/v1/query`,
            respond: async (request: Request) => {
              posted.push(await request.text());
              return query();
            },
          },
        ]
      : []),
    { method: 'GET', match: CISA_KEV_URL, respond: () => defaultCisaKevResponse() },
    catchAll,
  ]);
  http.install();
  const count = (key: string) => http.calls.filter(({ request }) => path(request) === key).length;
  const unrouted = () =>
    http.calls.filter(({ route }) => route === catchAll).map(({ request }) => path(request));
  return { http, count, unrouted, posted };
}

/** The one preflight sent every row package-only; any re-read sent the same package-only body. */
const preflightThenPackageOnly = (posted: string[]) => {
  expect(posted[0]).toBe(JSON.stringify({ queries: pins.map(() => JSON.parse(packageOnlyBody)) }));
  for (const body of posted.slice(1)) expect(body).toBe(packageOnlyBody);
};

const ids = (rows: Array<{ vulns: Array<{ id: string }> }>) =>
  rows.map((row) => row.vulns.map(({ id }) => id));
const clean = (row: {
  error: string | null;
  truncated: boolean;
  vulns: unknown[];
  versionOrderingUnavailable?: true;
}) =>
  row.error === null &&
  !row.truncated &&
  row.vulns.length === 0 &&
  row.versionOrderingUnavailable !== true;

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('GitHub Actions batch hydration failure map', () => {
  it('re-reads a row through /v1/query when OSV no longer serves a listed advisory (404)', async () => {
    // 0.6.1: never fetched MCPH for these pins and answered all three rows clean.
    const { http, count, unrouted, posted } = harness(
      () => json({ code: 5, message: 'Vulnerability not found' }, 404),
      () => json({ vulns: [loadOsvRecord(MCPH), loadOsvRecord(MRRH)] }),
    );
    try {
      const rows = await new OsvApiService().queryBatch(packages, createMockContext());
      expect(rows.map((row) => row.error)).toEqual([null, null, null]);
      expect(ids(rows)).toEqual([[MRRH], [], [MCPH, MRRH]]);
      for (const row of rows) expect(row).not.toHaveProperty('versionOrderingUnavailable');
      expect(rows.map((row) => row.truncated)).toEqual([false, false, false]);
      expect(count(`GET /v1/vulns/${MCPH}`)).toBe(1);
      expect(count('POST /v1/query')).toBe(3);
      preflightThenPackageOnly(posted);
      expect(unrouted()).toEqual([]);
    } finally {
      http.restore();
    }
  });

  it('answers as osv_query_package does when /v1/query no longer lists the advisory either', async () => {
    const { http, unrouted } = harness(
      () => json({ code: 5, message: 'Vulnerability not found' }, 404),
      () => json({ vulns: [loadOsvRecord(MRRH)] }),
    );
    try {
      const service = new OsvApiService();
      const rows = await service.queryBatch(packages, createMockContext());
      const single = await Promise.all(
        pins.map((version) =>
          service.queryPackage(TJ, GHA, version, createMockContext(), {
            name: TJ,
            ecosystem: GHA,
            version,
          }),
        ),
      );
      expect(ids(rows)).toEqual(
        single.map((result) =>
          'invalid' in result && result.invalid ? [] : result.vulns.map(({ id }) => id),
        ),
      );
      expect(ids(rows)).toEqual([[MRRH], [], [MRRH]]);
      expect(rows.map((row) => row.error)).toEqual([null, null, null]);
      expect(unrouted()).toEqual([]);
    } finally {
      http.restore();
    }
  });

  it('fails every row when the /v1/query re-read fails, never reading clean', async () => {
    const { http, count, unrouted, posted } = harness(
      () => json({ code: 5, message: 'Vulnerability not found' }, 404),
      () => json({ message: 'Unavailable' }, 503, { 'Retry-After': '0' }),
    );
    try {
      const rows = await new OsvApiService().queryBatch(packages, createMockContext());
      expect(rows.map((row) => row.error)).toEqual(
        pins.map(() => expect.stringContaining('Status: 503')),
      );
      expect(rows.every((row) => !clean(row))).toBe(true);
      expect(count('POST /v1/query')).toBe(9);
      preflightThenPackageOnly(posted);
      expect(unrouted()).toEqual([]);
    } finally {
      http.restore();
    }
  });

  it.each([
    // 0.6.1 for every case below: no MCPH fetch, all three rows answered clean.
    ['another 4xx (403), not retried', () => json({ code: 7, message: 'Forbidden' }, 403), 1],
    [
      '429 retried to exhaustion',
      () => json({ code: 8, message: 'Quota' }, 429, { 'Retry-After': '0' }),
      3,
    ],
    [
      '5xx (503) retried to exhaustion',
      () => json({ code: 14, message: 'Unavailable' }, 503, { 'Retry-After': '0' }),
      3,
    ],
  ])('fails every row of the package on %s', async (_label, respond, attempts) => {
    const { http, count, unrouted } = harness(respond);
    try {
      const rows = await new OsvApiService().queryBatch(packages, createMockContext());
      expect(rows.map((row) => row.error)).toEqual(
        pins.map(() => expect.stringContaining('Status:')),
      );
      expect(rows.every((row) => !clean(row))).toBe(true);
      expect(count(`GET /v1/vulns/${MCPH}`)).toBe(attempts);
      expect(count('POST /v1/query')).toBe(0);
      expect(unrouted()).toEqual([]);
    } finally {
      http.restore();
    }
  });

  it.each([
    [
      'a request that never answers (per-attempt timeout)',
      (request: Request) =>
        new Promise<Response>((_resolve, reject) =>
          request.signal.addEventListener('abort', () => reject(request.signal.reason), {
            once: true,
          }),
        ),
    ],
    [
      'a body that stalls after its headers',
      // A real fetch errors the body when the request's signal aborts; this stream does the same.
      (request: Request) =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('{"id":"'));
              request.signal.addEventListener(
                'abort',
                () => controller.error(request.signal.reason),
                {
                  once: true,
                },
              );
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
    ],
  ])('fails every row of the package on %s, after three attempts', async (_label, respond) => {
    vi.useFakeTimers();
    const { http, count, unrouted } = harness(respond);
    try {
      const pending = new OsvApiService({ timeoutMs: 1_000 }).queryBatch(
        packages,
        createMockContext(),
      );
      await vi.advanceTimersByTimeAsync(20_000);
      const rows = await pending;
      expect(rows.every((row) => row.error !== null && !clean(row))).toBe(true);
      expect(rows[0]?.error).not.toContain('50-second deadline');
      expect(count(`GET /v1/vulns/${MCPH}`)).toBe(3);
      expect(unrouted()).toEqual([]);
    } finally {
      http.restore();
    }
  });

  it('re-reads only the GitHub Actions target of a pkg:github row on 404, preserving GIT findings and failing GIT-only 404s (#112)', async () => {
    const cve = loadOsvRecord('CVE-2025-30066');
    const posted: Array<{ path: string; body: string }> = [];
    const http = createFetchMock([
      {
        method: 'POST',
        match: `${BASE}/v1/querybatch`,
        respond: async (request) => {
          const text = await request.text();
          posted.push({ path: '/v1/querybatch', body: text });
          const { queries } = JSON.parse(text) as {
            queries: Array<{ package: { name: string; ecosystem: string } }>;
          };
          return json({
            results: queries.map((q) => {
              if (q.package.ecosystem === 'GIT' && q.package.name === `https://github.com/${TJ}`) {
                return { vulns: [{ id: 'CVE-2025-30066' }] };
              }
              if (q.package.ecosystem === GHA && q.package.name === TJ) {
                return { vulns: [{ id: MCPH }, { id: MRRH }] };
              }
              if (
                q.package.ecosystem === 'GIT' &&
                q.package.name === 'https://github.com/curl/curl'
              ) {
                return { vulns: [{ id: 'GIT-GONE-404' }] };
              }
              return {};
            }),
          });
        },
      },
      { method: 'GET', match: `${BASE}/v1/vulns/CVE-2025-30066`, respond: () => json(cve) },
      {
        method: 'GET',
        match: `${BASE}/v1/vulns/${MRRH}`,
        respond: () => json(loadOsvRecord(MRRH)),
      },
      {
        method: 'GET',
        match: `${BASE}/v1/vulns/${MCPH}`,
        respond: () => json({ code: 5, message: 'Vulnerability not found' }, 404),
      },
      {
        method: 'GET',
        match: `${BASE}/v1/vulns/GIT-GONE-404`,
        respond: () => json({ code: 5, message: 'Vulnerability not found' }, 404),
      },
      {
        method: 'POST',
        match: `${BASE}/v1/query`,
        respond: async (request) => {
          const text = await request.text();
          posted.push({ path: '/v1/query', body: text });
          return json({ vulns: [loadOsvRecord(MRRH)] });
        },
      },
      { method: 'GET', match: CISA_KEV_URL, respond: () => defaultCisaKevResponse() },
    ]);
    http.install();
    try {
      const rows = await new OsvApiService().queryBatch(
        [{ purl: `pkg:github/${TJ}@45.0.7` }, { purl: 'pkg:github/curl/curl@8.5.0' }],
        createMockContext(),
      );
      expect(rows[0]).toMatchObject({
        error: null,
        truncated: false,
        vulns: [
          { id: 'CVE-2025-30066', fixedVersions: [] },
          { id: MRRH, fixedVersions: ['46.0.1'] },
        ],
      });
      expect(rows[0]).not.toHaveProperty('versionOrderingUnavailable');
      // GIT-only 404 is NOT re-read through /v1/query and fails the curl row.
      expect(rows[1]?.error).toContain('GIT-GONE-404');
      expect(rows[1]?.vulns).toEqual([]);
      // Only the GitHub Actions target of tj-actions re-read via POST /v1/query.
      expect(posted.filter((p) => p.path === '/v1/query')).toEqual([
        { path: '/v1/query', body: packageOnlyBody },
      ]);
    } finally {
      http.restore();
    }
  });
});
