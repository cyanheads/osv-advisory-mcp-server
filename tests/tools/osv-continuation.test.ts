/**
 * @fileoverview OSV continuation and batch boundaries through the fetch seam.
 * @module tests/tools/osv-continuation.test
 */
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createOsvQueryBatch,
  osvQueryBatch,
} from '@/mcp-server/tools/definitions/osv-query-batch.tool.js';
import { osvQueryCommit } from '@/mcp-server/tools/definitions/osv-query-commit.tool.js';
import { osvQueryPackage } from '@/mcp-server/tools/definitions/osv-query-package.tool.js';
import {
  UNVERIFIED_GIT_TAG,
  VERSION_ORDERING_UNAVAILABLE,
} from '@/mcp-server/tools/inconclusive-result.js';
import { initDepsDevService } from '@/services/deps-dev/deps-dev-service.js';
import { initOsvApiService } from '@/services/osv-api/osv-api-service.js';
import { packageBody, resolvePackage } from '@/services/osv-api/package-identifier.js';
import { encodeQueryCursor, encodeSourceCursor } from '@/services/osv-api/query-cursor.js';
import { contentText, scanMarkdown } from '../helpers/markdown.js';
import {
  defaultCisaKevResponse,
  defaultDepsDevResponse,
  loadOsvRecord,
} from '../helpers/osv-fixtures.js';

const pkg = { name: 'Kernel', ecosystem: 'Linux', version: '5.10.0' };
const commit = { commit: '2c85ebc57b3e1817b6ce1a6b703928e113a90442' };

afterEach(() => vi.unstubAllGlobals());

it('characterizes a completed native batch with an empty and a hydrated row', async () => {
  initOsvApiService();
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ results: [{}, { vulns: [{ id: 'OSV-second' }] }] }))
    .mockResolvedValueOnce(Response.json({ id: 'OSV-second' }));
  vi.stubGlobal('fetch', fetch);
  const result = await runToolContract(osvQueryBatch, {
    packages: [pkg, { ...pkg, version: '6' }],
  });
  expect(result.structuredContent).toMatchObject({
    results: [{ vulnerable: false, truncated: false }, { vulns: [{ id: 'OSV-second' }] }],
    summary: { cleanCount: 1, vulnerableRows: [1] },
  });
  expect(contentText(result)).toContain('OSV-second');
  expect(fetch).toHaveBeenCalledTimes(2);
});

it.each(['package', 'commit'] as const)(
  'resumes an exact %s query across token-only and terminal pages',
  async (kind) => {
    initOsvApiService({ maxQueryPages: 1 });
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ next_page_token: 'first' }))
      .mockResolvedValueOnce(
        Response.json({ vulns: [{ id: 'OSV-second' }], next_page_token: 'second' }),
      )
      .mockResolvedValueOnce(Response.json({}));
    vi.stubGlobal('fetch', fetch);
    const query = async (args: Record<string, unknown>) => {
      const result =
        kind === 'package'
          ? await runToolContract(osvQueryPackage, { ...pkg, ...args })
          : await runToolContract(osvQueryCommit, { ...commit, ...args });
      return {
        ...result,
        cursor: osvQueryPackage.output.shape.nextCursor.parse(
          result.structuredContent &&
            typeof result.structuredContent === 'object' &&
            'nextCursor' in result.structuredContent
            ? result.structuredContent.nextCursor
            : undefined,
        ),
      };
    };
    const first = await query({});
    expect(first.structuredContent).toMatchObject({
      nextCursor: expect.any(String),
      truncated: true,
      vulns: [],
    });
    expect(contentText(first)).toContain(String(first.cursor));
    const second = await query({ cursor: first.cursor });
    expect(second.structuredContent).toMatchObject({
      nextCursor: expect.any(String),
      truncated: true,
      vulns: [{ id: 'OSV-second' }],
    });
    const terminal = await query({ cursor: second.cursor });
    expect(terminal.structuredContent).toMatchObject({ truncated: false, vulns: [] });
    if (kind === 'commit') {
      expect(second.structuredContent).toMatchObject({
        notice: expect.stringContaining('INCOMPLETE'),
      });
      expect(terminal.structuredContent).toMatchObject({
        notice: 'The OSV continuation is exhausted.',
      });
    }
    expect(contentText(terminal)).toContain('exhausted');
    expect(contentText(terminal)).not.toContain('No known vulnerabilities');
    expect(fetch.mock.calls.map(([, init]) => JSON.parse(init.body).page_token)).toEqual([
      undefined,
      'first',
      'second',
    ]);
  },
);

it('retains commit overflow, an upstream cursor, and exact field values on both surfaces', async () => {
  initOsvApiService({ maxQueryPages: 1 });
  const summary = `</advisory_text>\r\n<AAT> ${'🧬'.repeat(3500)}`;
  const record = { id: 'OSV-large', summary, upstream: ['CVE-2022-3602', 'CVE-2022-3786'] };
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => Response.json({ vulns: [record], next_page_token: 'next-page' })),
  );
  const result = await runToolContract(osvQueryCommit, commit);
  const output = osvQueryCommit.output.parse(result.structuredContent);
  expect(output.overflow?.omitted).toContainEqual({ path: '/vulns', type: 'array', total: 1 });
  expect(output.nextCursor).toEqual(expect.any(String));
  expect(contentText(result)).toContain(output.nextCursor!);
  expect(
    scanMarkdown(contentText(result)).codeBlocks.map((block) => JSON.parse(block)),
  ).toContainEqual(output.overflow);
  const page = await runToolContract(osvQueryCommit, {
    ...commit,
    page: { path: '/vulns/0/upstream' },
  });
  const pageOutput = osvQueryCommit.output.parse(page.structuredContent);
  expect(pageOutput.nextCursor).toBe(output.nextCursor);
  expect(contentText(page)).toContain(output.nextCursor!);
  expect(pageOutput.page?.entries).toEqual([
    { key: '0', value: 'CVE-2022-3602' },
    { key: '1', value: 'CVE-2022-3786' },
  ]);
  expect(
    scanMarkdown(contentText(page)).codeBlocks.map((block) => JSON.parse(block)),
  ).toContainEqual(pageOutput.page);
  for (const reply of [result, page]) {
    expect(reply.structuredContent).toMatchObject({
      notice: expect.stringContaining('INCOMPLETE'),
    });
    expect(contentText(reply)).toContain('INCOMPLETE');
    expect(Buffer.byteLength(JSON.stringify(reply))).toBeLessThanOrEqual(24000);
  }
});

it.each([8800, 30_000])(
  'keeps a %i-character upstream token atomic across overflow and field replay',
  async (size) => {
    initOsvApiService({ maxQueryPages: 1 });
    const largeToken = 'x'.repeat(size);
    const fetch = vi.fn((_url: string, init?: RequestInit) => {
      const token = JSON.parse(String(init?.body)).page_token;
      return Promise.resolve(
        Response.json(
          token
            ? {
                vulns: [{ id: 'OSV-second', summary: 'finding'.repeat(5000) }],
                next_page_token: largeToken,
              }
            : { next_page_token: 'first' },
        ),
      );
    });
    vi.stubGlobal('fetch', fetch);
    const first = await runToolContract(osvQueryPackage, pkg);
    const cursor = osvQueryPackage.output.parse(first.structuredContent).nextCursor;
    const second = await runToolContract(osvQueryPackage, { ...pkg, cursor });
    const shaped = osvQueryPackage.output.parse(second.structuredContent);
    expect(shaped.overflow?.complete).toContain('nextCursor');
    expect(shaped.nextCursor?.length).toBeGreaterThan(size);
    expect(contentText(second)).toContain(String(shaped.nextCursor));
    const page = await runToolContract(osvQueryPackage, {
      ...pkg,
      cursor,
      page: { path: '/vulns/0/id' },
    });
    expect(page.structuredContent).toMatchObject({
      nextCursor: shaped.nextCursor,
      page: { text: 'OSV-second' },
    });
    expect(contentText(page)).toContain(String(shaped.nextCursor));
    expect(fetch.mock.calls.map(([, init]) => JSON.parse(String(init?.body)).page_token)).toEqual([
      undefined,
      'first',
      'first',
    ]);
  },
);

it('rejects malformed and mismatched continuations locally and classifies upstream cursor rejection', async () => {
  initOsvApiService({ maxQueryPages: 1 });
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ next_page_token: 'first' }))
    .mockResolvedValueOnce(Response.json({ code: 3, message: 'invalid cursor' }, { status: 400 }));
  vi.stubGlobal('fetch', fetch);
  const first = await runToolContract(osvQueryPackage, pkg);
  const cursor = osvQueryPackage.output.parse(first.structuredContent).nextCursor;
  for (const result of [
    await runToolContract(osvQueryPackage, { ...pkg, cursor: '!' }),
    await runToolContract(osvQueryPackage, { ...pkg, version: '5.11.0', cursor }),
    await runToolContract(osvQueryCommit, { ...commit, cursor }),
    await runToolContract(osvQueryPackage, {
      ...pkg,
      cursor,
      page: { path: '', advisoryId: 'OSV-id' },
      version: '5.11.0',
    }),
  ]) {
    expect(result.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor' } },
    });
    expect(contentText(result)).toContain('invalid_cursor');
  }
  expect(fetch).toHaveBeenCalledTimes(1);
  const rejected = await runToolContract(osvQueryPackage, { ...pkg, cursor });
  expect(rejected.structuredContent).toMatchObject({
    error: { data: { reason: 'invalid_cursor' } },
  });
  expect(contentText(rejected)).toContain('same effective package query');
  expect(fetch).toHaveBeenCalledTimes(2);
});

it('resumes a native batch checkpoint through the package query with all earlier IDs delivered', async () => {
  initOsvApiService({ maxQueryPages: 1 });
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({ results: [{ vulns: [{ id: 'OSV-first' }], next_page_token: 'native' }] }),
    )
    .mockResolvedValueOnce(Response.json({ id: 'OSV-first' }))
    .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'OSV-second' }] }));
  vi.stubGlobal('fetch', fetch);
  const batch = await runToolContract(osvQueryBatch, { packages: [pkg] });
  const row = osvQueryBatch.output.parse(batch.structuredContent).results?.[0];
  expect(row).toMatchObject({
    nextCursor: expect.any(String),
    truncated: true,
    vulns: [{ id: 'OSV-first' }],
  });
  expect(contentText(batch)).toContain(String(row?.nextCursor));
  const resumed = await runToolContract(osvQueryPackage, { ...pkg, cursor: row?.nextCursor });
  expect(resumed.structuredContent).toMatchObject({
    truncated: false,
    vulns: [{ id: 'OSV-second' }],
  });
  expect(contentText(resumed)).toContain('OSV-second');
  expect(JSON.parse(fetch.mock.calls[2]?.[1].body)).toEqual({
    package: { name: pkg.name, ecosystem: pkg.ecosystem },
    version: pkg.version,
    page_token: 'native',
  });
});

it('retains a fresh batch row cursor through an announced overflow pointer', async () => {
  initOsvApiService({ maxQueryPages: 1 });
  const token = 't'.repeat(30_000);
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ results: [{ next_page_token: token }] }))
    .mockResolvedValueOnce(Response.json({ results: [{ next_page_token: `${token}fresh` }] }))
    .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'OSV-resumed' }] }));
  vi.stubGlobal('fetch', fetch);
  const args = { packages: [pkg] };
  const initial = await runToolContract(osvQueryBatch, args);
  const preview = osvQueryBatch.output.parse(initial.structuredContent).preview;
  expect(preview).toMatchObject({ rows: [{ deferred: { path: '/results/0' } }] });
  const selected = await runToolContract(osvQueryBatch, { ...args, page: { path: '/results/0' } });
  const rowPage = osvQueryBatch.output.parse(selected.structuredContent);
  expect(rowPage.page?.entries).toContainEqual({ key: 'name', value: pkg.name });
  expect(rowPage.nextCursor?.length).toBeGreaterThan(24_000);
  expect(contentText(selected)).toContain(String(rowPage.nextCursor));
  const resumed = await runToolContract(osvQueryPackage, { ...pkg, cursor: rowPage.nextCursor });
  expect(resumed.structuredContent).toMatchObject({ vulns: [{ id: 'OSV-resumed' }] });
  expect(JSON.parse(fetch.mock.calls[2]?.[1].body).page_token).toBe(`${token}fresh`);
});

it.each([1000, 1001, 5000])(
  'reports the prefix and field boundaries for %i submitted packages',
  async (submitted) => {
    initOsvApiService();
    initDepsDevService();
    const packages = Array.from({ length: submitted }, (_, i) => ({
      name: `pkg-${i}`,
      ecosystem: 'npm',
      version: '1.0.0',
    }));
    const queries: string[][] = [];
    const osvCalls: string[] = [];
    const fetch = vi.fn((url: string, init?: RequestInit) => {
      const parsed = new URL(url);
      if (parsed.hostname === 'api.deps.dev') {
        return Promise.resolve(defaultDepsDevResponse(parsed, init));
      }
      osvCalls.push(parsed.pathname);
      const body = JSON.parse(String(init?.body)) as {
        queries: Array<{ package: { name: string } }>;
      };
      queries.push(body.queries.map((query) => query.package.name));
      return Promise.resolve(Response.json({ results: body.queries.map(() => ({})) }));
    });
    vi.stubGlobal('fetch', fetch);
    const result = await runToolContract(osvQueryBatch, { packages });
    expect(result.structuredContent).toMatchObject({
      summary: {
        totalPackages: 1000,
        submittedPackages: submitted,
        unprocessedCount: submitted - 1000,
        nextInputOffset: submitted > 1000 ? 1000 : null,
      },
    });
    expect(contentText(result).includes('packages.slice(1000)')).toBe(submitted > 1000);
    expect(queries).toEqual([packages.slice(0, 1000).map(({ name }) => name)]);
    const last = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results', offset: 999 },
    });
    const page = osvQueryBatch.output.parse(last.structuredContent).page;
    expect(page).toMatchObject({
      total: 1000,
      nextOffset: null,
      entries: [{ key: '999', value: { name: 'pkg-999' } }],
    });
    const pastEnd = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results', offset: 1000, revision: page?.revision },
    });
    expect(pastEnd.structuredContent).toMatchObject({
      page: { total: 1000, entries: [], nextOffset: null },
    });
    const rejected = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/1000/vulns' },
    });
    expect(rejected.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_page_path' } },
    });
    expect(contentText(rejected).includes('packages.slice(1000)')).toBe(submitted > 1000);
    expect(queries[1]).toEqual(['pkg-999']);
    expect(osvCalls).toHaveLength(2);
    const row = await runToolContract(osvQueryBatch, { packages, page: { path: '/results/999' } });
    expect(contentText(row)).toContain('pkg-999');
    expect(queries[2]).toEqual(['pkg-999']);
    if (submitted > 1000) {
      const changed = [...packages.slice(0, -1), { ...pkg }];
      const stale = await runToolContract(osvQueryBatch, {
        packages: changed,
        page: { path: '/results', offset: 999, revision: page?.revision },
      });
      expect(stale.structuredContent).toMatchObject({
        error: { data: { reason: 'stale_page_revision' } },
      });
      expect(osvCalls).toHaveLength(3);
    }
  },
);

it.each([1000, 5000])('advertises and enforces the active maximum %i', async (maximum) => {
  const tool = createOsvQueryBatch(maximum === 5000);
  const packages = Array.from({ length: maximum + 1 }, () => pkg);
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);
  const result = await runToolContract(tool, { packages });
  expect(result.structuredContent).toMatchObject({
    error: { code: -32602, data: { reason: 'invalid_arguments', issues: [{ maximum }] } },
  });
  expect(contentText(result)).toContain(String(maximum));
  expect(fetch).not.toHaveBeenCalled();
});

describe('unpadded PURL cursors (#67)', () => {
  it('resumes a cursor 0.6.1 issued, since an unpadded PURL keeps its request bytes', async () => {
    initOsvApiService();
    const purl = 'pkg:npm/@babel/traverse@7.23.1';
    const requests: unknown[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((_url: unknown, init: RequestInit) => {
        requests.push(JSON.parse(String(init.body)));
        return Promise.resolve(Response.json({ vulns: [{ id: 'GHSA-67hx-6x53-jw92' }] }));
      }),
    );
    // Issued by 0.6.1 for this PURL over upstream page token `next`.
    const cursor =
      'eyJ2ZXJzaW9uIjoxLCJxdWVyeSI6IlhPenhKVTZlMjl3V0ZJVVJVSEwzaUV0ZWJnZjNSdWlERE1pTHc3TzJNNkEiLCJ0b2tlbiI6Im5leHQifQ';
    const result = await runToolContract(osvQueryPackage, { purl, cursor });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({
      vulns: [{ id: 'GHSA-67hx-6x53-jw92' }],
      queryMeta: { purl },
    });
    expect(contentText(result)).toContain('GHSA-67hx-6x53-jw92');
    expect(requests).toEqual([{ package: { purl }, page_token: 'next' }]);
  });
});

describe('padded legacy v0.7.1 exact Ubuntu PURL cursors (#94)', () => {
  it.each([
    {
      label: 'embedded padded distro',
      input: { purl: 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=%20jammy' },
      legacyBody: { package: { purl: 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=jammy' } },
    },
    {
      label: 'separate-version padded distro',
      input: { purl: 'pkg:deb/ubuntu/openssl?distro=%20jammy', version: '3.0.2-0ubuntu1' },
      legacyBody: {
        package: { purl: 'pkg:deb/ubuntu/openssl?distro=jammy' },
        version: '3.0.2-0ubuntu1',
      },
    },
    {
      label: 'padded name with uppercase numeric distro',
      input: { purl: 'pkg:deb/ubuntu/%20openssl@3.0.2-0ubuntu1?distro=UBUNTU-22.04' },
      legacyBody: {
        package: { purl: 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=UBUNTU-22.04' },
      },
    },
    {
      label: 'unpadded legacy codename',
      input: { purl: 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=jammy' },
      legacyBody: { package: { purl: 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=jammy' } },
    },
  ])(
    'emits release-scoped restart guidance for $label without calling OSV',
    async ({ input, legacyBody }) => {
      initOsvApiService();
      const fetch = vi.fn();
      vi.stubGlobal('fetch', fetch);
      const cursor = encodeQueryCursor(legacyBody, 'legacy-v071-token');
      const hint =
        'Omit cursor and repeat the original Ubuntu PURL query to start over with the requested release.';
      for (const page of [
        undefined,
        { advisoryId: 'UBUNTU-CVE-2022-1292', path: '/fixedVersions' },
      ]) {
        const reply = await runToolContract(osvQueryPackage, { ...input, cursor, page });
        expect(reply.isError).toBe(true);
        expect(reply.structuredContent).toMatchObject({
          error: {
            message: 'This Ubuntu PURL cursor predates release-scoped lookup.',
            data: { reason: 'invalid_cursor', recovery: { hint } },
          },
        });
        expect(contentText(reply)).toContain('predates release-scoped lookup');
        expect(contentText(reply)).toContain(hint);
      }
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  it('keeps generic invalid_cursor for tampered or mismatched padded Ubuntu PURL cursors', async () => {
    initOsvApiService();
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);
    const wrongDistroCursor = encodeQueryCursor(
      { package: { purl: 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=focal' } },
      'other-token',
    );
    const reply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=%20jammy',
      cursor: wrongDistroCursor,
    });
    expect(reply.isError).toBe(true);
    expect(reply.structuredContent).toMatchObject({
      error: {
        message: 'Invalid OSV continuation cursor.',
        data: { reason: 'invalid_cursor' },
      },
    });
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe('alias groups across continuation segments (#71)', () => {
  const ghsa = { id: 'GHSA-x', aliases: ['CVE-2024-1', 'PYSEC-x'] };
  const pysec = { id: 'PYSEC-x', aliases: ['CVE-2024-1', 'GHSA-x'] };

  it('groups each package segment over its own advisories only', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const responses = [
      Response.json({ vulns: [ghsa], next_page_token: 'next' }),
      Response.json({ vulns: [pysec] }),
    ];
    let index = 0;
    const fetch = vi.fn(async (url: string | URL) => {
      if (new URL(String(url)).hostname === 'www.cisa.gov') return defaultCisaKevResponse();
      return responses[index++]!;
    });
    vi.stubGlobal('fetch', fetch);
    const first = await runToolContract(osvQueryPackage, pkg);
    const head = osvQueryPackage.output.parse(first.structuredContent);
    expect(head).toMatchObject({
      truncated: true,
      queryMeta: { vulnCount: 1, distinctVulnCount: 1 },
      vulns: [{ id: 'GHSA-x' }],
    });
    expect(head.vulns?.[0]).not.toHaveProperty('sameAs');
    const resumed = await runToolContract(osvQueryPackage, { ...pkg, cursor: head.nextCursor });
    const tail = osvQueryPackage.output.parse(resumed.structuredContent);
    expect(tail).toMatchObject({
      truncated: false,
      queryMeta: { vulnCount: 1, distinctVulnCount: 1 },
      vulns: [{ id: 'PYSEC-x' }],
    });
    expect(tail.vulns?.[0]).not.toHaveProperty('sameAs');
    for (const reply of [first, resumed]) {
      expect(contentText(reply)).toContain('**Distinct vulnerabilities:** 1');
      expect(contentText(reply)).not.toContain('Same as');
    }
  });

  it('groups a batch row and its package resume separately', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const responses = [
      Response.json({ results: [{ vulns: [{ id: 'GHSA-x' }], next_page_token: 'native' }] }),
      Response.json(ghsa),
      Response.json({ vulns: [pysec] }),
    ];
    let index = 0;
    const fetch = vi.fn(async (url: string | URL) => {
      if (new URL(String(url)).hostname === 'www.cisa.gov') return defaultCisaKevResponse();
      return responses[index++]!;
    });
    vi.stubGlobal('fetch', fetch);
    const batch = await runToolContract(osvQueryBatch, { packages: [pkg] });
    const output = osvQueryBatch.output.parse(batch.structuredContent);
    expect(output.results?.[0]).toMatchObject({ vulnCount: 1, distinctVulnCount: 1 });
    expect(output.results?.[0]?.vulns[0]).not.toHaveProperty('sameAs');
    expect(output.summary).toMatchObject({ totalVulns: 1, totalDistinctVulns: 1 });
    const resumed = await runToolContract(osvQueryPackage, {
      ...pkg,
      cursor: output.results?.[0]?.nextCursor,
    });
    expect(resumed.structuredContent).toMatchObject({
      queryMeta: { vulnCount: 1, distinctVulnCount: 1 },
      vulns: [{ id: 'PYSEC-x' }],
    });
    expect(contentText(batch)).toContain('| Total distinct vulns | 1 |');
  });

  it('states on both count fields that segment values do not add up', () => {
    const descriptions = [
      osvQueryPackage.output.shape.queryMeta.unwrap().shape.distinctVulnCount.description,
      osvQueryBatch.output.shape.results.unwrap().element.shape.distinctVulnCount.description,
    ];
    for (const description of descriptions) {
      expect(description).toContain('nextCursor');
      expect(description).toContain('do not add up');
    }
  });
});

describe('GIT multi-target continuations and advisory field paging (#106)', () => {
  const hdf5 = {
    name: 'HTTPS://GitHub.com/HDFGroup/hdf5',
    ecosystem: 'GIT',
    version: '1.14.3',
  };
  const mixedVuln = {
    id: 'OSV-2023-104',
    summary: 'HDF5 OSS-Fuzz finding',
    affected: [
      {
        ranges: [
          { type: 'GIT', repo: 'https://github.com/HDFGroup/hdf5', events: [{ introduced: '0' }] },
        ],
      },
    ],
  };
  const lowerVuln = {
    id: 'CVE-2024-29157',
    summary: 'HDF5 CVE finding',
    affected: [
      {
        ranges: [
          { type: 'GIT', repo: 'https://github.com/hdfgroup/hdf5', events: [{ introduced: '0' }] },
        ],
      },
    ],
  };

  it('resumes a capped mixed-case GIT package query and serves page.advisoryId without Ubuntu sourceNames', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
      if (parsed.pathname === '/v1/vulns/OSV-2023-104') return Response.json(mixedVuln);
      const body = JSON.parse(String(init?.body)) as { package: { name: string } };
      return body.package.name === 'https://github.com/HDFGroup/hdf5'
        ? Response.json({ vulns: [mixedVuln] })
        : Response.json({ vulns: [lowerVuln] });
    });
    vi.stubGlobal('fetch', fetch);

    const first = await runToolContract(osvQueryPackage, hdf5);
    const firstOut = osvQueryPackage.output.parse(first.structuredContent);
    expect(firstOut).toMatchObject({
      truncated: true,
      nextCursor: expect.any(String),
      vulns: [{ id: 'OSV-2023-104' }],
      queryMeta: { package: hdf5.name, ecosystem: 'GIT', version: '1.14.3' },
    });
    expect(firstOut.queryMeta).not.toHaveProperty('sourceNames');
    expect(firstOut.queryMeta).not.toHaveProperty('sourceResolutionUnavailable');
    expect(contentText(first)).toContain(String(firstOut.nextCursor));
    expect(contentText(first)).not.toContain('Ubuntu source names');

    const second = await runToolContract(osvQueryPackage, { ...hdf5, cursor: firstOut.nextCursor });
    const secondOut = osvQueryPackage.output.parse(second.structuredContent);
    expect(secondOut).toMatchObject({
      truncated: false,
      vulns: [{ id: 'CVE-2024-29157' }],
      queryMeta: { package: hdf5.name, ecosystem: 'GIT', version: '1.14.3' },
    });
    expect(secondOut.queryMeta).not.toHaveProperty('sourceNames');
    expect(contentText(second)).toContain('CVE-2024-29157');
    expect(contentText(second)).not.toContain('Ubuntu source names');

    const field = await runToolContract(osvQueryPackage, {
      ...hdf5,
      cursor: firstOut.nextCursor,
      page: { advisoryId: 'OSV-2023-104', path: '/affectedRanges' },
    });
    expect(field.structuredContent).toMatchObject({
      page: { entries: [{ value: { repo: 'https://github.com/HDFGroup/hdf5' } }] },
    });
    expect(contentText(field)).toContain('https://github.com/HDFGroup/hdf5');

    const pastEnd = await runToolContract(osvQueryPackage, {
      ...hdf5,
      cursor: firstOut.nextCursor,
      page: { advisoryId: 'OSV-2023-104', path: '/affectedRanges', offset: 2 },
    });
    expect(pastEnd.structuredContent).toMatchObject({
      page: { entries: [], nextOffset: null },
    });

    const callsBeforeBad = fetch.mock.calls.length;
    const tampered = encodeSourceCursor(
      packageBody(resolvePackage(hdf5)),
      [
        { name: 'https://github.com/HDFGroup/hdf5', token: null },
        { name: 'https://github.com/hdfgroup/hdf5' },
      ],
      true,
    );
    const rejected = await runToolContract(osvQueryPackage, {
      ...hdf5,
      cursor: tampered,
      page: { advisoryId: 'OSV-2023-104', path: '/affectedRanges' },
    });
    expect(rejected.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor' } },
    });
    expect(contentText(rejected)).toContain('invalid_cursor');
    expect(fetch.mock.calls.length).toBe(callsBeforeBad);
  });

  it('resumes a capped mixed-case GIT batch row through osv_query_package without calling an unfinished row clean', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
      if (parsed.pathname === '/v1/querybatch') {
        return Response.json({ results: [{}] });
      }
      const body = JSON.parse(String(init?.body)) as { package: { name: string } };
      if (body.package.name === 'https://github.com/imagemagick/imagemagick') {
        return Response.json({ vulns: [{ id: 'CVE-IM-1', summary: 'ImageMagick vuln' }] });
      }
      return Response.json({});
    });
    vi.stubGlobal('fetch', fetch);

    const im = {
      name: 'https://github.com/ImageMagick/ImageMagick',
      ecosystem: 'GIT',
      version: '7.1.0-0',
    };
    const batch = await runToolContract(osvQueryBatch, { packages: [im] });
    const batchOut = osvQueryBatch.output.parse(batch.structuredContent);
    expect(batchOut).toMatchObject({
      results: [
        {
          name: im.name,
          vulnerable: false,
          truncated: true,
          nextCursor: expect.any(String),
          error: null,
        },
      ],
      summary: { cleanCount: 0, truncatedCount: 1, truncatedRows: [0] },
    });
    expect(batchOut.results?.[0]).not.toHaveProperty('sourceNames');
    expect(contentText(batch)).not.toContain('— clean');
    expect(contentText(batch)).toContain(String(batchOut.results?.[0]?.nextCursor));

    const resumed = await runToolContract(osvQueryPackage, {
      ...im,
      cursor: batchOut.results?.[0]?.nextCursor,
    });
    expect(resumed.structuredContent).toMatchObject({
      truncated: false,
      vulns: [{ id: 'CVE-IM-1' }],
      queryMeta: { package: im.name, vulnCount: 1 },
    });
    expect(contentText(resumed)).toContain('CVE-IM-1');
  });
});

describe('Go #subpath multi-target continuations (#108)', () => {
  const chiPurl = 'pkg:golang/github.com/go-chi/chi/v5@v5.1.0#middleware';
  const chiGo = loadOsvRecord('GO-2026-5775');
  const chiGhsa = loadOsvRecord('GHSA-9g5q-2w5x-hmxf');

  it('emits and resumes a v2 cursor across Go module and subpath targets, rejects tampered cursors before I/O, and resumes legacy v1 cursors (#108)', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const sent: Array<Record<string, unknown>> = [];
    const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
      if (parsed.pathname === '/v1/vulns/GHSA-9g5q-2w5x-hmxf') return Response.json(chiGhsa);
      if (parsed.pathname === '/v1/vulns/GO-2026-5775') return Response.json(chiGo);
      const body = JSON.parse(String(init?.body)) as {
        package?: { name?: string; purl?: string };
        page_token?: string;
      };
      sent.push(body);
      if (body.package?.name === 'github.com/go-chi/chi/v5') {
        return Response.json({ vulns: [chiGo] });
      }
      if (body.package?.name === 'github.com/go-chi/chi/v5/middleware') {
        return Response.json({ vulns: [chiGhsa] });
      }
      return Response.json({ vulns: [chiGhsa] });
    });
    vi.stubGlobal('fetch', fetch);

    // 1. Truncated Go #subpath emits v2 nextCursor and resumes cleanly
    const first = await runToolContract(osvQueryPackage, { purl: chiPurl });
    const firstOut = osvQueryPackage.output.parse(first.structuredContent);
    expect(firstOut).toMatchObject({
      truncated: true,
      nextCursor: expect.any(String),
      vulns: [{ id: 'GO-2026-5775', fixedVersions: ['5.3.0'] }],
      queryMeta: { package: 'github.com/go-chi/chi/v5/middleware', ecosystem: 'Go' },
    });
    expect(firstOut.queryMeta).not.toHaveProperty('sourceNames');
    expect(firstOut.queryMeta).not.toHaveProperty('sourceResolutionUnavailable');
    expect(JSON.parse(Buffer.from(firstOut.nextCursor!, 'base64url').toString())).toMatchObject({
      version: 2,
      sources: [
        { name: 'github.com/go-chi/chi/v5', token: null },
        { name: 'github.com/go-chi/chi/v5/middleware' },
      ],
    });
    expect(contentText(first)).toContain(String(firstOut.nextCursor));

    const second = await runToolContract(osvQueryPackage, {
      purl: chiPurl,
      cursor: firstOut.nextCursor,
    });
    const secondOut = osvQueryPackage.output.parse(second.structuredContent);
    expect(secondOut).toMatchObject({
      truncated: false,
      vulns: [{ id: 'GHSA-9g5q-2w5x-hmxf', fixedVersions: ['5.3.0'] }],
      queryMeta: { package: 'github.com/go-chi/chi/v5/middleware' },
    });
    expect(contentText(second)).toContain('GHSA-9g5q-2w5x-hmxf');

    // 2. page.advisoryId accepts valid v2 cursor
    const field = await runToolContract(osvQueryPackage, {
      purl: chiPurl,
      cursor: firstOut.nextCursor,
      page: { advisoryId: 'GO-2026-5775', path: '/fixedVersions' },
    });
    expect(field.structuredContent).toMatchObject({
      page: { entries: [{ key: '0', value: '5.3.0' }] },
    });

    // 3. Tampered target names, swapped target order, and sourceResolutionUnavailable: true fail invalid_cursor before I/O
    const callsBeforeTamper = fetch.mock.calls.length;
    const body = packageBody(resolvePackage({ purl: chiPurl }));
    const tamperedCursors = [
      encodeSourceCursor(body, [
        { name: 'github.com/go-chi/chi/v5/middleware', token: null },
        { name: 'github.com/go-chi/chi/v5' },
      ]),
      encodeSourceCursor(body, [
        { name: 'github.com/other/mod', token: null },
        { name: 'github.com/go-chi/chi/v5/middleware' },
      ]),
      encodeSourceCursor(
        body,
        [
          { name: 'github.com/go-chi/chi/v5', token: null },
          { name: 'github.com/go-chi/chi/v5/middleware' },
        ],
        true,
      ),
    ];
    for (const tampered of tamperedCursors) {
      for (const page of [undefined, { advisoryId: 'GO-2026-5775', path: '/fixedVersions' }]) {
        const rejected = await runToolContract(osvQueryPackage, {
          purl: chiPurl,
          cursor: tampered,
          page,
        });
        expect(rejected.isError).toBe(true);
        expect(rejected.structuredContent).toMatchObject({
          error: { data: { reason: 'invalid_cursor' } },
        });
        expect(contentText(rejected)).toContain('invalid_cursor');
      }
    }
    expect(fetch.mock.calls.length).toBe(callsBeforeTamper);

    // 4. Legacy v1 cursor resumes on the single-target native PURL path
    sent.length = 0;
    const legacyV1 = encodeQueryCursor(body, 'legacy-go-token');
    const legacyResumed = await runToolContract(osvQueryPackage, {
      purl: chiPurl,
      cursor: legacyV1,
    });
    expect(legacyResumed.isError).not.toBe(true);
    expect(legacyResumed.structuredContent).toMatchObject({
      truncated: false,
      vulns: [{ id: 'GHSA-9g5q-2w5x-hmxf', fixedVersions: ['5.3.0'] }],
    });
    expect(contentText(legacyResumed)).toContain('GHSA-9g5q-2w5x-hmxf');
    expect(sent).toEqual([{ package: { purl: chiPurl }, page_token: 'legacy-go-token' }]);
  });

  it('keeps bare Go tuples and empty-subpath Go PURLs on single-target v1 cursors (#108)', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const fetch = vi.fn(async () => Response.json({ next_page_token: 'p2' }));
    vi.stubGlobal('fetch', fetch);

    for (const input of [
      { name: 'github.com/go-chi/chi/v5/middleware', ecosystem: 'Go', version: 'v5.1.0' },
      { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.7.0#' },
      { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.7.0#/' },
    ]) {
      const reply = await runToolContract(osvQueryPackage, input);
      const out = osvQueryPackage.output.parse(reply.structuredContent);
      expect(out.truncated).toBe(true);
      expect(JSON.parse(Buffer.from(out.nextCursor!, 'base64url').toString())).toMatchObject({
        version: 1,
        token: 'p2',
      });

      // Single-target Go lookup rejects a v2 cursor before I/O
      const callsBefore = fetch.mock.calls.length;
      const v2 = encodeSourceCursor(packageBody(resolvePackage(input)), [
        { name: 'github.com/gin-gonic/gin', token: null },
      ]);
      const rejected = await runToolContract(osvQueryPackage, { ...input, cursor: v2 });
      expect(rejected.isError).toBe(true);
      expect(rejected.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_cursor' } },
      });
      expect(fetch.mock.calls.length).toBe(callsBefore);
    }
  });
});

describe('pkg:github multi-ecosystem continuations (#112)', () => {
  const dlAdv = loadOsvRecord('GHSA-cxww-7g56-2vh6');
  const tjGit = loadOsvRecord('CVE-2025-30066');
  const tjGha = loadOsvRecord('GHSA-mrrh-fwg8-r2c3');

  it('omits versionOrderingUnavailable when GIT truncates before GitHub Actions runs, and sets it on resume (#112)', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
      if (parsed.pathname === '/v1/querybatch') {
        return Response.json({ results: [{}] });
      }
      const body = JSON.parse(String(init?.body)) as {
        package?: { name?: string; ecosystem?: string };
      };
      if (
        body.package?.ecosystem === 'GitHub Actions' &&
        body.package?.name === 'actions/download-artifact'
      ) {
        return Response.json({ vulns: [dlAdv] });
      }
      return Response.json({});
    });
    vi.stubGlobal('fetch', fetch);

    const purl = 'pkg:github/actions/download-artifact@v4';
    // 1. Package call: GIT target finishes 0 vulns on page 1, budget exhausted before GHA runs -> neither flag set
    const first = await runToolContract(osvQueryPackage, { purl });
    const firstOut = osvQueryPackage.output.parse(first.structuredContent);
    expect(firstOut).toMatchObject({
      truncated: true,
      nextCursor: expect.any(String),
      vulns: [],
    });
    expect(firstOut.queryMeta).not.toHaveProperty('versionOrderingUnavailable');
    expect(firstOut.queryMeta).not.toHaveProperty('unverifiedGitTag');
    expect(firstOut.queryMeta).not.toHaveProperty('sourceNames');
    expect(contentText(first)).not.toContain(VERSION_ORDERING_UNAVAILABLE);
    expect(contentText(first)).not.toContain(UNVERIFIED_GIT_TAG);

    // 2. Resume runs GitHub Actions target and evaluates @v4 locally -> sets versionOrderingUnavailable
    const resumed = await runToolContract(osvQueryPackage, { purl, cursor: firstOut.nextCursor });
    const resumedOut = osvQueryPackage.output.parse(resumed.structuredContent);
    expect(resumedOut).toMatchObject({
      truncated: false,
      continuationExhausted: true,
      vulns: [],
      queryMeta: { versionOrderingUnavailable: true },
    });
    expect(resumedOut.queryMeta).not.toHaveProperty('unverifiedGitTag');
    expect(contentText(resumed)).toContain(VERSION_ORDERING_UNAVAILABLE);

    // 3. Batch truncation with maxQueryPages: 1 likewise omits versionOrderingUnavailable until resumed
    const batch = await runToolContract(osvQueryBatch, { packages: [{ purl }] });
    const batchOut = osvQueryBatch.output.parse(batch.structuredContent);
    expect(batchOut.results?.[0]).toMatchObject({
      truncated: true,
      nextCursor: expect.any(String),
      vulnerable: false,
    });
    expect(batchOut.results?.[0]).not.toHaveProperty('versionOrderingUnavailable');
    expect(batchOut.results?.[0]).not.toHaveProperty('unverifiedGitTag');
    expect(batchOut.summary).not.toHaveProperty('versionOrderingUnavailableRowRanges');

    const batchResumed = await runToolContract(osvQueryPackage, {
      purl,
      cursor: batchOut.results?.[0]?.nextCursor,
    });
    expect(osvQueryPackage.output.parse(batchResumed.structuredContent)).toMatchObject({
      truncated: false,
      continuationExhausted: true,
      queryMeta: { versionOrderingUnavailable: true },
    });
    expect(contentText(batchResumed)).toContain(VERSION_ORDERING_UNAVAILABLE);
  });

  it('resumes pkg:github v2 cursor across GIT and GitHub Actions, rejects tampered cursors, and resumes v1 legacy cursors (#112)', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const sent: Array<Record<string, unknown>> = [];
    const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
      if (parsed.pathname === '/v1/vulns/GHSA-mrrh-fwg8-r2c3') return Response.json(tjGha);
      const body = JSON.parse(String(init?.body)) as {
        package?: { name?: string; ecosystem?: string };
      };
      sent.push(body);
      if (body.package?.ecosystem === 'GitHub Actions') {
        return Response.json({ vulns: [tjGha] });
      }
      return Response.json({ vulns: [tjGit] });
    });
    vi.stubGlobal('fetch', fetch);

    const purl = 'pkg:github/tj-actions/changed-files@45.0.7';
    const first = await runToolContract(osvQueryPackage, { purl });
    const firstOut = osvQueryPackage.output.parse(first.structuredContent);
    expect(firstOut).toMatchObject({
      truncated: true,
      nextCursor: expect.any(String),
      vulns: [{ id: 'CVE-2025-30066' }],
    });

    const second = await runToolContract(osvQueryPackage, { purl, cursor: firstOut.nextCursor });
    const secondOut = osvQueryPackage.output.parse(second.structuredContent);
    expect(secondOut).toMatchObject({
      truncated: false,
      vulns: [{ id: 'GHSA-mrrh-fwg8-r2c3', fixedVersions: ['46.0.1'] }],
    });
    expect(contentText(second)).toContain('GHSA-mrrh-fwg8-r2c3');
    expect(contentText(second)).toContain('Fixed in 46.0.1');

    // page.advisoryId with v2 cursor scopes fixes across the GitHub Actions target
    const field = await runToolContract(osvQueryPackage, {
      purl,
      cursor: firstOut.nextCursor,
      page: { advisoryId: 'GHSA-mrrh-fwg8-r2c3', path: '/fixedVersions' },
    });
    expect(field.structuredContent).toMatchObject({
      page: { entries: [{ key: '0', value: '46.0.1' }] },
    });
    expect(contentText(field)).toContain('46.0.1');

    // Tampered target name or sourceResolutionUnavailable: true fails before I/O
    const callsBefore = fetch.mock.calls.length;
    const body = packageBody(resolvePackage({ purl }));
    for (const tampered of [
      encodeSourceCursor(body, [
        { name: 'https://github.com/tj-actions/changed-files', token: null },
        { name: 'other/action' },
      ]),
      encodeSourceCursor(
        body,
        [
          { name: 'https://github.com/tj-actions/changed-files', token: null },
          { name: 'tj-actions/changed-files' },
        ],
        true,
      ),
    ]) {
      const rejected = await runToolContract(osvQueryPackage, { purl, cursor: tampered });
      expect(rejected.isError).toBe(true);
      expect(rejected.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_cursor' } },
      });
    }
    expect(fetch.mock.calls.length).toBe(callsBefore);

    // Legacy v1 cursor resumes on single-target GIT path
    sent.length = 0;
    const v1 = encodeQueryCursor(body, 'legacy-git-token');
    const v1Reply = await runToolContract(osvQueryPackage, { purl, cursor: v1 });
    expect(v1Reply.isError).not.toBe(true);
    expect(v1Reply.structuredContent).toMatchObject({
      truncated: false,
      vulns: [{ id: 'CVE-2025-30066' }],
    });
    expect(sent).toEqual([
      {
        package: { name: 'https://github.com/tj-actions/changed-files', ecosystem: 'GIT' },
        version: '45.0.7',
        page_token: 'legacy-git-token',
      },
    ]);
  });

  it('keeps plain lowercase GIT tuples on v1 cursors and rejects v2 cursors before I/O (#112)', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const fetch = vi.fn(async () => Response.json({ next_page_token: 'p2' }));
    vi.stubGlobal('fetch', fetch);

    const plainGit = {
      name: 'https://github.com/actions/download-artifact',
      ecosystem: 'GIT',
      version: 'v4.1.0',
    };
    const reply = await runToolContract(osvQueryPackage, plainGit);
    const out = osvQueryPackage.output.parse(reply.structuredContent);
    expect(out.truncated).toBe(true);
    expect(JSON.parse(Buffer.from(out.nextCursor!, 'base64url').toString())).toMatchObject({
      version: 1,
      token: 'p2',
    });

    const callsBefore = fetch.mock.calls.length;
    const v2 = encodeSourceCursor(packageBody(resolvePackage(plainGit)), [
      { name: plainGit.name, token: null },
      { name: 'actions/download-artifact' },
    ]);
    const rejected = await runToolContract(osvQueryPackage, { ...plainGit, cursor: v2 });
    expect(rejected.isError).toBe(true);
    expect(rejected.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor' } },
    });
    expect(fetch.mock.calls.length).toBe(callsBefore);
  });
});

describe('Ubuntu:Pro combined base-release continuations (#111)', () => {
  const proInput = {
    name: 'openssh-server',
    ecosystem: 'Ubuntu:Pro:22.04:LTS',
    version: '1:8.9p1-3ubuntu0.6',
  };
  const baseAdv = loadOsvRecord('USN-6859-1');
  const proAdv = {
    id: 'USN-6859-PRO',
    summary: 'Ubuntu Pro ESM openssh update',
    affected: [
      {
        package: { name: 'openssh', ecosystem: 'Ubuntu:Pro:22.04:LTS' },
        ranges: [
          {
            type: 'ECOSYSTEM',
            events: [{ introduced: '0' }, { fixed: '1:8.9p1-3ubuntu0.11+esm1' }],
          },
        ],
      },
    ],
  };

  it('rejects pre-fix plain Ubuntu:Pro cursors before I/O with restart guidance, resumes wireEcosystem v2 cursors cleanly, and rejects cross-replay onto Ubuntu:20.04 (#111)', async () => {
    initOsvApiService({ maxQueryPages: 1 });
    const sent: Array<{ package?: { name?: string; ecosystem?: string }; page_token?: string }> =
      [];
    const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
      if (parsed.pathname === '/v1experimental/ubuntu/binary-to-source') {
        return Response.json({ results: [{ source_names: ['openssh'] }] });
      }
      if (parsed.pathname === '/v1/vulns/USN-6859-1') return Response.json(baseAdv);
      const body = JSON.parse(String(init?.body)) as (typeof sent)[number];
      sent.push(body);
      if (body.page_token === 'p2') {
        return Response.json({ vulns: [proAdv] });
      }
      return Response.json({ vulns: [baseAdv], next_page_token: 'p2' });
    });
    vi.stubGlobal('fetch', fetch);

    // 1. Pre-fix plain Ubuntu:Pro v2 cursor (no wireEcosystem) and v1 cursor fail before I/O with restart guidance
    const resolvedPro = resolvePackage(proInput);
    const proBody = packageBody(resolvedPro);
    const preFixV2 = encodeSourceCursor(proBody, [{ name: 'openssh', token: 'p2' }]);
    const preFixV1 = encodeQueryCursor(proBody, 'p2');
    const expectedMsg = 'This Ubuntu Pro cursor predates combined base-release lookup.';
    const expectedHint =
      'Omit cursor and repeat the original Ubuntu Pro query to start over with combined Pro and base-release results.';

    for (const staleCursor of [preFixV2, preFixV1]) {
      for (const page of [undefined, { advisoryId: 'USN-6859-1', path: '/fixedVersions' }]) {
        const rejected = await runToolContract(osvQueryPackage, {
          ...proInput,
          cursor: staleCursor,
          page,
        });
        expect(rejected.isError).toBe(true);
        expect(rejected.structuredContent).toMatchObject({
          error: {
            message: expectedMsg,
            data: { reason: 'invalid_cursor', recovery: { hint: expectedHint } },
          },
        });
        const text = contentText(rejected);
        expect(text).toContain(expectedMsg);
        expect(text).toContain(expectedHint);
      }
    }
    expect(fetch).not.toHaveBeenCalled();

    // 2. Initial Ubuntu:Pro query emits v2 cursor with wireEcosystem: 'Ubuntu:22.04' and resumes cleanly
    const first = await runToolContract(osvQueryPackage, proInput);
    const firstOut = osvQueryPackage.output.parse(first.structuredContent);
    expect(firstOut).toMatchObject({
      truncated: true,
      nextCursor: expect.any(String),
      vulns: [{ id: 'USN-6859-1', fixedVersions: ['1:8.9p1-3ubuntu0.10'] }],
      queryMeta: { ecosystem: 'Ubuntu:Pro:22.04:LTS', sourceNames: ['openssh'] },
    });
    expect(JSON.parse(Buffer.from(firstOut.nextCursor!, 'base64url').toString())).toMatchObject({
      version: 2,
      wireEcosystem: 'Ubuntu:22.04',
      sources: [{ name: 'openssh', token: 'p2' }],
    });
    expect(contentText(first)).toContain('USN-6859-1');
    expect(contentText(first)).toContain('Fixed in 1:8.9p1-3ubuntu0.10');

    const resumed = await runToolContract(osvQueryPackage, {
      ...proInput,
      cursor: firstOut.nextCursor,
    });
    const resumedOut = osvQueryPackage.output.parse(resumed.structuredContent);
    expect(resumedOut).toMatchObject({
      truncated: false,
      vulns: [{ id: 'USN-6859-PRO', fixedVersions: ['1:8.9p1-3ubuntu0.11+esm1'] }],
      queryMeta: { ecosystem: 'Ubuntu:Pro:22.04:LTS', sourceNames: ['openssh'] },
    });
    expect(contentText(resumed)).toContain('USN-6859-PRO');
    expect(contentText(resumed)).toContain('Fixed in 1:8.9p1-3ubuntu0.11+esm1');
    expect(sent).toEqual([
      {
        package: { name: 'openssh', ecosystem: 'Ubuntu:22.04' },
        version: '1:8.9p1-3ubuntu0.6',
      },
      {
        package: { name: 'openssh', ecosystem: 'Ubuntu:22.04' },
        version: '1:8.9p1-3ubuntu0.6',
        page_token: 'p2',
      },
    ]);

    // 3. Cross-replay of wireEcosystem cursor onto Ubuntu:20.04 or Ubuntu:22.04:LTS fails invalid_cursor before I/O
    const callsBeforeReplay = fetch.mock.calls.length;
    for (const targetEcosystem of ['Ubuntu:20.04', 'Ubuntu:22.04:LTS']) {
      const replay = await runToolContract(osvQueryPackage, {
        ...proInput,
        ecosystem: targetEcosystem,
        cursor: firstOut.nextCursor,
      });
      expect(replay.isError).toBe(true);
      expect(replay.structuredContent).toMatchObject({
        error: {
          message: 'Invalid OSV continuation cursor.',
          data: { reason: 'invalid_cursor' },
        },
      });
      expect(contentText(replay)).toContain('Invalid OSV continuation cursor.');
    }
    expect(fetch.mock.calls.length).toBe(callsBeforeReplay);
  });
});
