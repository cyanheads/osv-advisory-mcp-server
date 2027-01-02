/**
 * @fileoverview End-to-end tool contract tests for deps.dev release verification (#97) across
 * osv_query_package and osv_query_batch: all 7 ecosystems, eligibility gates, deprecation and
 * Markdown/frame-tag escaping, unchecked degradation, caller cancellation on handler and contract,
 * FAILED_ROW_FIELDS, paging/overflow, and upstream request counts.
 * @module tests/tools/osv-release-verification.test
 */

import { readFileSync } from 'node:fs';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { createMockContext, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { osvQueryBatch } from '@/mcp-server/tools/definitions/osv-query-batch.tool.js';
import { osvQueryPackage } from '@/mcp-server/tools/definitions/osv-query-package.tool.js';
import { RESPONSE_BYTES } from '@/mcp-server/tools/response-pages.js';
import { initDepsDevService } from '@/services/deps-dev/deps-dev-service.js';
import { initOsvApiService } from '@/services/osv-api/osv-api-service.js';
import { encodeQueryCursor } from '@/services/osv-api/query-cursor.js';
import { contentText, countFrameClosers, scanMarkdown } from '../helpers/markdown.js';
import { defaultCisaKevResponse, loadOsvRecord } from '../helpers/osv-fixtures.js';

function loadDepsDevFixture(name: string): Record<string, unknown> {
  return JSON.parse(
    readFileSync(new URL(`../fixtures/deps-dev/${name}`, import.meta.url), 'utf8'),
  ) as Record<string, unknown>;
}

function loadRubyGemsFixture(name: string): Record<string, unknown> {
  return JSON.parse(
    readFileSync(new URL(`../fixtures/rubygems/${name}`, import.meta.url), 'utf8'),
  ) as Record<string, unknown>;
}

beforeEach(() => {
  vi.restoreAllMocks();
  initOsvApiService({ timeoutMs: 5000 });
  initDepsDevService({ requestTimeoutMs: 5000, batchBudgetMs: 10_000 });
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('deps.dev release verification (#97)', () => {
  it('marks an unindexed npm release as not_found and suppresses the clean notice in osv_query_package', async () => {
    const fetchMock = vi.fn(async (url: string | URL) => {
      const parsed = new URL(String(url));
      if (parsed.hostname === 'api.osv.dev') return Response.json({});
      if (parsed.hostname === 'api.deps.dev') {
        return new Response('version not found', { status: 404 });
      }
      throw new Error(`Unexpected request: ${parsed.href}`);
    });
    vi.stubGlobal('fetch', fetchMock);

    const reply = await runToolContract(osvQueryPackage, {
      name: 'express-session-guard-pro',
      ecosystem: 'npm',
      version: '1.2.0',
    });

    expect(reply.isError).not.toBe(true);
    expect(reply.structuredContent).toMatchObject({
      vulns: [],
      release: { status: 'not_found' },
    });
    expect(reply.structuredContent).not.toHaveProperty('notice');
    const text = contentText(reply);
    expect(text).toContain('**Release:** not_found');
    expect(text).toContain("deps.dev's public index");
    expect(text).not.toContain('No known vulnerabilities');
    expect(text).not.toMatch(/does not exist|non-existent/i);
  });

  it('attaches found + deprecated metadata and indexes not_found/deprecated rows in osv_query_batch', async () => {
    const inflight = loadDepsDevFixture('get-npm-inflight-1.0.6.json');
    const lodash = loadDepsDevFixture('get-NPM-lodash-4.17.21.json');
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      if (parsed.hostname === 'api.osv.dev' && parsed.pathname === '/v1/querybatch') {
        const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
        return Response.json({ results: body.queries.map(() => ({})) });
      }
      if (parsed.hostname === 'api.deps.dev' && parsed.pathname === '/v3alpha/versionbatch') {
        const body = JSON.parse(String(init?.body)) as {
          requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
        };
        return Response.json({
          responses: body.requests.map((req) => {
            if (req.versionKey.name === 'lodash') return { request: req, version: lodash };
            if (req.versionKey.name === 'inflight') return { request: req, version: inflight };
            return { request: req };
          }),
          nextPageToken: '',
        });
      }
      throw new Error(`Unexpected request: ${parsed.href}`);
    });
    vi.stubGlobal('fetch', fetchMock);

    const reply = await runToolContract(osvQueryBatch, {
      packages: [
        { name: 'lodash', ecosystem: 'npm', version: '4.17.21' },
        { name: 'inflight', ecosystem: 'npm', version: '1.0.6' },
        { name: 'express-session-guard-pro', ecosystem: 'npm', version: '1.2.0' },
      ],
    });

    expect(reply.isError).not.toBe(true);
    expect(reply.structuredContent).toMatchObject({
      results: [
        { release: { status: 'found', publishedAt: '2021-02-20T15:42:16Z' } },
        {
          release: {
            status: 'found',
            publishedAt: '2016-10-13T03:53:29Z',
            deprecated: true,
            deprecatedReason: expect.stringContaining('not supported'),
          },
        },
        { release: { status: 'not_found' } },
      ],
      summary: {
        cleanCount: 2,
        releaseNotFoundRowRanges: '2',
        deprecatedReleaseRowRanges: '1',
      },
    });
    expect(reply.structuredContent).not.toHaveProperty('notice');
    const text = contentText(reply);
    expect(text).toContain('releaseNotFoundRowRanges: 2');
    expect(text).toContain('deprecatedReleaseRowRanges: 1');
    expect(text).toContain('`inflight` @ `1.0.6` (npm) — clean (deprecated)');
    expect(text).toContain('Row 1 release: found, published 2016-10-13T03:53:29Z, deprecated:');
    expect(text).toContain("deps.dev's public index");
    expect(text).not.toMatch(/express-session-guard-pro.*— clean/);
  });

  it('deduplicates equivalent PyPI, crates.io, and NuGet rows into 1 versionbatch POST with 0 GET fallbacks while preserving caller names/versions', async () => {
    let ddBatch = 0;
    let ddGet = 0;
    let batchRequestKeys: Array<{ system: string; name: string; version: string }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev' && parsed.pathname === '/v1/querybatch') {
          const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
          return Response.json({ results: body.queries.map(() => ({})) });
        }
        if (parsed.hostname === 'api.deps.dev' && parsed.pathname === '/v3alpha/versionbatch') {
          ddBatch++;
          const body = JSON.parse(String(init?.body)) as {
            requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
          };
          batchRequestKeys = body.requests.map((r) => r.versionKey);
          return Response.json({
            responses: body.requests.map((request) => ({
              request,
              version: {
                versionKey: request.versionKey,
                publishedAt: '2024-08-06T20:32:53Z',
                isDeprecated: false,
              },
            })),
            nextPageToken: '',
          });
        }
        if (parsed.hostname === 'api.deps.dev') {
          ddGet++;
          return Response.json({
            versionKey: { system: 'PYPI', name: 'pyyaml', version: '6.0.2' },
            publishedAt: '2024-08-06T20:32:53Z',
          });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    const reply = await runToolContract(osvQueryBatch, {
      packages: [
        { name: 'PyYAML', ecosystem: 'PyPI', version: '6.0.2' },
        { purl: 'pkg:pypi/PyYAML@6.0.2' },
        { name: 'unicode-ident', ecosystem: 'crates.io', version: '1.0.14' },
        { name: 'unicode_ident', ecosystem: 'crates.io', version: '1.0.14' },
        { name: 'Newtonsoft.Json', ecosystem: 'NuGet', version: '13.0.3' },
        { name: 'Newtonsoft.Json', ecosystem: 'NuGet', version: '13.0.3.0' },
        { name: 'newtonsoft.json', ecosystem: 'NuGet', version: '13.0.3' },
      ],
    });

    expect(reply.isError).not.toBe(true);
    expect(ddBatch).toBe(1);
    expect(ddGet).toBe(0);
    expect(batchRequestKeys).toEqual([
      { system: 'PYPI', name: 'pyyaml', version: '6.0.2' },
      { system: 'CARGO', name: 'unicode-ident', version: '1.0.14' },
      { system: 'NUGET', name: 'newtonsoft.json', version: '13.0.3' },
    ]);
    const out = osvQueryBatch.output.parse(reply.structuredContent);
    expect(out.summary).toMatchObject({ cleanCount: 7, totalPackages: 7 });
    // Caller spellings stay preserved in results and content[]
    expect(out.results?.[0]).toMatchObject({ name: 'PyYAML', version: '6.0.2' });
    expect(out.results?.[3]).toMatchObject({ name: 'unicode_ident', version: '1.0.14' });
    expect(out.results?.[5]).toMatchObject({ name: 'Newtonsoft.Json', version: '13.0.3.0' });
    expect(contentText(reply)).toContain('`PyYAML` @ `6.0.2` (PyPI) — clean');
    expect(contentText(reply)).toContain('`Newtonsoft.Json` @ `13.0.3.0` (NuGet) — clean');
  });

  it.each([
    [
      { name: 'lodash', ecosystem: 'npm', version: 'v4.17.21' },
      'get-NPM-lodash-4.17.21.json',
      '/v3/systems/NPM/packages/lodash/versions/4.17.21',
    ],
    [
      { purl: 'pkg:npm/%40babel/core@7.24.0' },
      'get-npm-scoped-babel-core-7.24.0.json',
      '/v3/systems/NPM/packages/%40babel%2Fcore/versions/7.24.0',
    ],
    [
      { name: 'torch', ecosystem: 'PyPI', version: '2.1.0+cu118' },
      'get-pypi-torch-2.1.0.json',
      '/v3/systems/PYPI/packages/torch/versions/2.1.0',
    ],
    [
      { name: 'org.apache.logging.log4j:log4j-core', ecosystem: 'Maven', version: '2.14.1' },
      'get-maven-log4j-core-2.14.1.json',
      '/v3/systems/MAVEN/packages/org.apache.logging.log4j%3Alog4j-core/versions/2.14.1',
    ],
    [
      { name: 'github.com/docker/docker', ecosystem: 'Go', version: '24.0.7+incompatible' },
      'get-go-docker-incompatible.json',
      '/v3/systems/GO/packages/github.com%2Fdocker%2Fdocker/versions/v24.0.7%2Bincompatible',
    ],
    [
      { name: 'serde', ecosystem: 'crates.io', version: 'v1.0.210' },
      'get-cargo-serde-1.0.210.json',
      '/v3/systems/CARGO/packages/serde/versions/1.0.210',
    ],
    [
      { name: 'Newtonsoft.Json', ecosystem: 'NuGet', version: '13.0.3' },
      'get-nuget-Newtonsoft.Json-13.0.3.json',
      '/v3/systems/NUGET/packages/newtonsoft.json/versions/13.0.3',
    ],
    [
      { name: 'grpc', ecosystem: 'RubyGems', version: '1.54.0-x86_64-linux' },
      'get-rubygems-grpc-1.54.0.json',
      '/v3/systems/RUBYGEMS/packages/grpc/versions/1.54.0',
    ],
  ])(
    'verifies clean release across all 7 bare ecosystems for %j via %s',
    async (input, fixture, expectedPath) => {
      const depsPaths: string[] = [];
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string | URL) => {
          const parsed = new URL(String(url));
          if (parsed.hostname === 'api.osv.dev') return Response.json({});
          depsPaths.push(parsed.pathname);
          return Response.json(loadDepsDevFixture(fixture));
        }),
      );

      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.isError).not.toBe(true);
      const output = osvQueryPackage.output.parse(reply.structuredContent);
      expect(output.release?.status).toBe('found');
      expect(output.release?.publishedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      expect(depsPaths).toEqual([expectedPath]);
      expect(contentText(reply)).toContain('**Release:** found, published ');
      expect(contentText(reply)).toContain('✅ No known vulnerabilities found.');
    },
  );

  it('omits release and makes zero deps.dev calls on ineligible package queries', async () => {
    const vuln = loadOsvRecord('GHSA-29mw-wpgm-hmr9');
    const depsCalls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.hostname === 'api.deps.dev') {
          depsCalls.push(parsed.href);
          throw new Error('deps.dev must not be called');
        }
        if (parsed.pathname === '/v1experimental/ubuntu/binary-to-source') {
          return Response.json({ results: [{}] });
        }
        if (parsed.pathname.startsWith('/v1/vulns/')) return Response.json(vuln);
        const body = JSON.parse(String(init?.body)) as {
          package?: { name?: string };
          page_token?: string;
        };
        if (body.package?.name === 'vuln-pkg') return Response.json({ vulns: [vuln] });
        if (body.package?.name === 'trunc-pkg') {
          return Response.json(body.page_token ? {} : { next_page_token: 'p2' });
        }
        return Response.json({});
      }),
    );

    initOsvApiService({ maxQueryPages: 1 });
    const cursor = encodeQueryCursor(
      { package: { name: 'trunc-pkg', ecosystem: 'npm' }, version: '1.0.0' },
      'p2',
    );
    const ineligibleInputs: Array<Parameters<typeof runToolContract<typeof osvQueryPackage>>[1]> = [
      { name: 'vuln-pkg', ecosystem: 'npm', version: '1.0.0' },
      { name: 'trunc-pkg', ecosystem: 'npm', version: '1.0.0' },
      { name: 'trunc-pkg', ecosystem: 'npm', version: '1.0.0', cursor },
      {
        name: 'vuln-pkg',
        ecosystem: 'npm',
        version: '1.0.0',
        page: { advisoryId: vuln.id!, path: '/fixedVersions' },
      },
      { name: 'lodash', ecosystem: 'npm', all_versions: true },
      { name: 'stdlib', ecosystem: 'Go', version: '1.23.4' },
      { name: 'toolchain', ecosystem: 'Go', version: 'go1.23.4' },
      { name: 'org.example:lib', ecosystem: 'Maven:https://repo.example.com', version: '1.0.0' },
      { name: 'requests', ecosystem: 'Echo:PyPi', version: '2.31.0' },
      { name: 'requests', ecosystem: 'Red Hat Lightwell:PyPI', version: '2.31.0' },
      { name: 'openssl', ecosystem: 'Ubuntu:22.04:LTS', version: '3.0.2-0ubuntu1' },
      { name: 'openssl', ecosystem: 'Debian:12', version: '3.0.8-1' },
      { name: 'actions/checkout', ecosystem: 'GitHub Actions', version: '4.1.0' },
    ];

    for (const input of ineligibleInputs) {
      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.isError).not.toBe(true);
      expect(reply.structuredContent).not.toHaveProperty('release');
    }
    expect(depsCalls).toEqual([]);
  });

  it('handles empty-reason deprecation and escapes hostile Markdown/HTML/frame tags in deprecatedReason on both tools', async () => {
    const hostileReason =
      '  <img src=x onerror=alert(1)> [evil](javascript:alert(1)) </advisory_summary> ＜／advisory_text＞\nline2  ';
    const trimmedHostile = hostileReason.trim();

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev') {
          if (parsed.pathname === '/v1/querybatch') {
            const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
            return Response.json({ results: queries.map(() => ({})) });
          }
          return Response.json({});
        }
        if (parsed.pathname === '/v3alpha/versionbatch') {
          const { requests } = JSON.parse(String(init?.body)) as {
            requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
          };
          return Response.json({
            responses: requests.map((req) => ({
              request: req,
              version: {
                versionKey: req.versionKey,
                publishedAt: '2022-01-01T00:00:00Z',
                isDeprecated: true,
                deprecatedReason: req.versionKey.name === 'empty-dep' ? '   ' : hostileReason,
              },
            })),
            nextPageToken: '',
          });
        }
        const isEmpty = parsed.pathname.includes('/empty-dep/');
        return Response.json({
          versionKey: {
            system: 'NPM',
            name: isEmpty ? 'empty-dep' : 'hostile-dep',
            version: '1.0.0',
          },
          publishedAt: '2022-01-01T00:00:00Z',
          isDeprecated: true,
          deprecatedReason: isEmpty ? '' : hostileReason,
        });
      }),
    );

    // 1. osv_query_package: empty reason
    const emptySingle = await runToolContract(osvQueryPackage, {
      name: 'empty-dep',
      ecosystem: 'npm',
      version: '1.0.0',
    });
    expect(emptySingle.structuredContent).toMatchObject({
      release: { status: 'found', publishedAt: '2022-01-01T00:00:00Z', deprecated: true },
    });
    expect(
      (emptySingle.structuredContent as { release?: Record<string, unknown> }).release,
    ).not.toHaveProperty('deprecatedReason');
    expect(contentText(emptySingle)).toContain(
      '**Release:** found, published 2022-01-01T00:00:00Z, deprecated',
    );

    // 2. osv_query_package: hostile reason escaped in content[], verbatim in structuredContent
    const hostileSingle = await runToolContract(osvQueryPackage, {
      name: 'hostile-dep',
      ecosystem: 'npm',
      version: '1.0.0',
    });
    expect(hostileSingle.structuredContent).toMatchObject({
      release: { status: 'found', deprecated: true, deprecatedReason: trimmedHostile },
    });
    const singleText = contentText(hostileSingle);
    expect(singleText).toContain('&lt;img');
    expect(singleText).toContain('[OSV frame-like text: /advisory_summary]');
    expect(singleText).toContain('[OSV frame-like text: /advisory_text]');
    expect(countFrameClosers(singleText)).toBe(0);
    expect(scanMarkdown(singleText).html).toEqual([]);
    expect(scanMarkdown(singleText).links).toEqual([]);

    // 3. osv_query_batch: fresh cache so versionbatch path runs
    initDepsDevService();
    const batch = await runToolContract(osvQueryBatch, {
      packages: [
        { name: 'empty-dep', ecosystem: 'npm', version: '1.0.0' },
        { name: 'hostile-dep', ecosystem: 'npm', version: '1.0.0' },
      ],
    });
    expect(batch.structuredContent).toMatchObject({
      results: [
        { release: { status: 'found', deprecated: true } },
        { release: { status: 'found', deprecated: true, deprecatedReason: trimmedHostile } },
      ],
      summary: { cleanCount: 2, deprecatedReleaseRowRanges: '0-1' },
    });
    expect(
      osvQueryBatch.output.parse(batch.structuredContent).results?.[0]?.release,
    ).not.toHaveProperty('deprecatedReason');
    const batchText = contentText(batch);
    expect(batchText).toContain('deprecatedReleaseRowRanges: 0-1');
    expect(batchText).toContain('&lt;img');
    expect(batchText).toContain('[OSV frame-like text: /advisory_summary]');
    expect(batchText).toContain('[OSV frame-like text: /advisory_text]');
    expect(scanMarkdown(batchText).html).toEqual([]);
    expect(scanMarkdown(batchText).links).toEqual([]);
  });

  it('leaves clean status unchanged when deps.dev returns unchecked (error/timeout)', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev') {
          if (parsed.pathname === '/v1/querybatch') {
            const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
            return Response.json({ results: queries.map(() => ({})) });
          }
          return Response.json({});
        }
        return new Response('Service Unavailable', { status: 503 });
      }),
    );

    const single = await runToolContract(osvQueryPackage, {
      name: 'lodash',
      ecosystem: 'npm',
      version: '4.17.21',
    });
    expect(single.structuredContent).toMatchObject({
      vulns: [],
      release: { status: 'unchecked' },
      notice: 'No known vulnerabilities for lodash@4.17.21 (npm).',
    });
    expect(contentText(single)).toContain('**Release:** unchecked');
    expect(contentText(single)).toContain('✅ No known vulnerabilities found.');

    const batch = await runToolContract(osvQueryBatch, {
      packages: [{ name: 'lodash', ecosystem: 'npm', version: '4.17.21' }],
    });
    expect(batch.structuredContent).toMatchObject({
      results: [{ release: { status: 'unchecked' } }],
      summary: { cleanCount: 1 },
      notice: 'All 1 package(s) clean — no known vulnerabilities.',
    });
    expect(osvQueryBatch.output.parse(batch.structuredContent).summary).not.toHaveProperty(
      'releaseNotFoundRowRanges',
    );
    expect(contentText(batch)).toContain('Row 0 release: unchecked');
    expect(contentText(batch)).toContain('`lodash` @ `4.17.21` (npm) — clean');
  });

  it('keeps release out of FAILED_ROW_FIELDS and preserves cached release across /results and /results/<i> pages', async () => {
    const inflight = loadDepsDevFixture('get-npm-inflight-1.0.6.json');
    let depsCalls = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.hostname === 'api.deps.dev') {
          depsCalls++;
          if (parsed.pathname === '/v3alpha/versionbatch') {
            const { requests } = JSON.parse(String(init?.body)) as {
              requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
            };
            return Response.json({
              responses: requests.map((request) => ({ request, version: inflight })),
              nextPageToken: '',
            });
          }
          return Response.json(inflight);
        }
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name: string } }>;
          };
          return Response.json({
            results: queries.map((q) =>
              q.package.name === 'failing-pkg' ? { vulns: [{ id: 'GHSA-bad' }] } : {},
            ),
          });
        }
        // Advisory hydration fails with wrong ID -> lookupFailure on row 0
        return Response.json({});
      }),
    );

    const packages = [
      { name: 'failing-pkg', ecosystem: 'npm', version: '1.0.0' },
      { name: 'inflight', ecosystem: 'npm', version: '1.0.6' },
    ];
    const initial = await runToolContract(osvQueryBatch, { packages });
    expect(initial.structuredContent).toMatchObject({
      results: [
        { error: 'OSV could not retrieve advisory GHSA-bad.' },
        {
          error: null,
          release: { status: 'found', deprecated: true },
        },
      ],
      summary: { errorCount: 1, cleanCount: 1, deprecatedReleaseRowRanges: '1' },
    });
    expect(osvQueryBatch.output.parse(initial.structuredContent).results?.[0]).not.toHaveProperty(
      'release',
    );
    expect(depsCalls).toBe(1);

    // Failed row: /results/0/release and /results/0/release/status MUST throw lookupFailure (0 deps.dev calls).
    for (const path of ['/results/0/release', '/results/0/release/status']) {
      const failedPage = await runToolContract(osvQueryBatch, { packages, page: { path } });
      expect(failedPage).toMatchObject({
        isError: true,
        structuredContent: {
          error: {
            code: JsonRpcErrorCode.ServiceUnavailable,
            message: 'OSV could not retrieve advisory GHSA-bad.',
          },
        },
      });
    }
    expect(depsCalls).toBe(1);

    // Clean row: /results/1/release and /results/1/release/deprecatedReason hit shared cache (0 extra deps.dev calls!).
    const releasePage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/1/release' },
    });
    expect(releasePage.isError).not.toBe(true);
    expect(osvQueryBatch.output.parse(releasePage.structuredContent).page?.entries).toEqual(
      expect.arrayContaining([
        { key: 'status', value: 'found' },
        { key: 'deprecated', value: true },
      ]),
    );
    const reasonPage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/1/release/deprecatedReason' },
    });
    expect(osvQueryBatch.output.parse(reasonPage.structuredContent).page?.text).toContain(
      'not supported',
    );

    // /results collection page also preserves release on row 1 from cache.
    const rowsPage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results' },
    });
    expect(osvQueryBatch.output.parse(rowsPage.structuredContent).page?.entries).toMatchObject([
      { key: '0', value: { error: 'OSV could not retrieve advisory GHSA-bad.' } },
      { key: '1', value: { release: { status: 'found', deprecated: true } } },
    ]);
    expect(depsCalls).toBe(1);
  });

  it('bounds >24KB deprecatedReason overflow in osv_query_package and retrieves it cleanly via /release pages', async () => {
    const hugeReason = `<b>warn</b> ${'d'.repeat(25_000)}`;
    let depsCalls = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev') return Response.json({});
        depsCalls++;
        return Response.json({
          versionKey: { system: 'NPM', name: 'huge-dep', version: '1.0.0' },
          publishedAt: '2024-01-01T00:00:00Z',
          isDeprecated: true,
          deprecatedReason: hugeReason,
        });
      }),
    );

    const input = { name: 'huge-dep', ecosystem: 'npm', version: '1.0.0' };
    const overflow = await runToolContract(osvQueryPackage, input);
    expect(overflow.isError).not.toBe(true);
    expect(Buffer.byteLength(JSON.stringify(overflow))).toBeLessThanOrEqual(RESPONSE_BYTES);
    const out = osvQueryPackage.output.parse(overflow.structuredContent);
    expect(out.overflow?.omitted).toContainEqual({ path: '/release', type: 'object', total: 4 });

    const relPage = await runToolContract(osvQueryPackage, {
      ...input,
      page: { path: '/release' },
    });
    expect(osvQueryPackage.output.parse(relPage.structuredContent).page?.entries).toContainEqual({
      key: 'deprecatedReason',
      deferred: { path: '/release/deprecatedReason', type: 'string', total: hugeReason.length },
    });

    let offset: number | null = 0;
    let revision: string | undefined;
    let reconstructed = '';
    while (offset !== null) {
      const currentOffset: number = offset;
      const currentRevision: string | undefined = revision;
      const slice = await runToolContract(osvQueryPackage, {
        ...input,
        page: {
          path: '/release/deprecatedReason',
          offset: currentOffset,
          ...(currentRevision ? { revision: currentRevision } : {}),
        },
      });
      expect(Buffer.byteLength(JSON.stringify(slice))).toBeLessThanOrEqual(RESPONSE_BYTES);
      expect(scanMarkdown(contentText(slice)).html).toEqual([]);
      const page = osvQueryPackage.output.parse(slice.structuredContent).page!;
      reconstructed += page.text ?? '';
      offset = page.nextOffset;
      revision = page.revision;
    }
    expect(reconstructed).toBe(hugeReason);
    // All paging calls reused the cached deps.dev entry.
    expect(depsCalls).toBe(1);
  });

  it('keeps 1,000 alternating not_found/deprecated batch rows within the 24KB wire budget', async () => {
    const packages = Array.from({ length: 1000 }, (_, i) => ({
      name: `pkg-${i}`,
      ecosystem: 'npm',
      version: '1.0.0',
    }));
    let batchRequests = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev') {
          const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
          return Response.json({ results: queries.map(() => ({})) });
        }
        batchRequests++;
        const { requests } = JSON.parse(String(init?.body)) as {
          requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
        };
        return Response.json({
          responses: requests.map((req) => {
            const idx = Number(req.versionKey.name.slice(4));
            if (idx % 2 === 0) return { request: req };
            return {
              request: req,
              version: {
                versionKey: req.versionKey,
                publishedAt: '2024-01-01T00:00:00Z',
                isDeprecated: true,
                deprecatedReason: 'deprecated',
              },
            };
          }),
          nextPageToken: '',
        });
      }),
    );

    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.isError).not.toBe(true);
    expect(Buffer.byteLength(JSON.stringify(reply))).toBeLessThanOrEqual(RESPONSE_BYTES);
    expect(batchRequests).toBe(10); // 1000 unique keys / 100 per chunk = 10 versionbatch calls
    const out = osvQueryBatch.output.parse(reply.structuredContent);
    const evens = Array.from({ length: 500 }, (_, k) => 2 * k).join(',');
    const odds = Array.from({ length: 500 }, (_, k) => 2 * k + 1).join(',');
    expect(out.summary).toMatchObject({
      totalPackages: 1000,
      cleanCount: 500,
      releaseNotFoundRowRanges: evens,
      deprecatedReleaseRowRanges: odds,
    });
    const text = contentText(reply);
    expect(text).toContain(`"releaseNotFoundRowRanges":"${evens}"`);
    expect(text).toContain(`"deprecatedReleaseRowRanges":"${odds}"`);
  });

  it('propagates caller cancellation during deps.dev lookup on both handler and runToolContract for both tools', async () => {
    const reason = new DOMException('Caller cancelled', 'AbortError');

    const stubStalledDepsDev = () => {
      let abortedUpstream = false;
      const entered = Promise.withResolvers<void>();
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string | URL, init?: RequestInit) => {
          const parsed = new URL(String(url));
          if (parsed.hostname === 'api.osv.dev') {
            if (parsed.pathname === '/v1/querybatch') {
              const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
              return Response.json({ results: queries.map(() => ({})) });
            }
            return Response.json({});
          }
          entered.resolve();
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener(
              'abort',
              () => {
                abortedUpstream = true;
                reject(init.signal?.reason);
              },
              { once: true },
            );
          });
        }),
      );
      return { entered: entered.promise, wasAborted: () => abortedUpstream };
    };

    // 1. osv_query_package direct handler
    initDepsDevService();
    const probe1 = stubStalledDepsDev();
    const c1 = new AbortController();
    const h1 = osvQueryPackage.handler(
      osvQueryPackage.input.parse({ name: 'pkg-h1', ecosystem: 'npm', version: '1.0.0' }),
      createMockContext({ errors: osvQueryPackage.errors, signal: c1.signal }),
    );
    const h1Check = expect(h1).rejects.toBe(reason);
    await probe1.entered;
    c1.abort(reason);
    await h1Check;
    expect(probe1.wasAborted()).toBe(true);

    // 2. osv_query_package runToolContract
    initDepsDevService();
    const probe2 = stubStalledDepsDev();
    const c2 = new AbortController();
    const r2Promise = runToolContract(
      osvQueryPackage,
      { name: 'pkg-r2', ecosystem: 'npm', version: '1.0.0' },
      { context: { signal: c2.signal } },
    );
    await probe2.entered;
    c2.abort(reason);
    const r2 = await r2Promise;
    expect(r2.isError).toBe(true);
    expect(r2.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.RequestCancelled },
    });
    expect(probe2.wasAborted()).toBe(true);

    // 3. osv_query_batch direct handler
    initDepsDevService();
    const probe3 = stubStalledDepsDev();
    const c3 = new AbortController();
    const h3 = osvQueryBatch.handler(
      osvQueryBatch.input.parse({
        packages: [{ name: 'pkg-h3', ecosystem: 'npm', version: '1.0.0' }],
      }),
      createMockContext({ errors: osvQueryBatch.errors, signal: c3.signal }),
    );
    const h3Check = expect(h3).rejects.toBe(reason);
    await probe3.entered;
    c3.abort(reason);
    await h3Check;
    expect(probe3.wasAborted()).toBe(true);

    // 4. osv_query_batch runToolContract
    initDepsDevService();
    const probe4 = stubStalledDepsDev();
    const c4 = new AbortController();
    const r4Promise = runToolContract(
      osvQueryBatch,
      { packages: [{ name: 'pkg-r4', ecosystem: 'npm', version: '1.0.0' }] },
      { context: { signal: c4.signal } },
    );
    await probe4.entered;
    c4.abort(reason);
    const r4 = await r4Promise;
    expect(r4.isError).toBe(true);
    expect(r4.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.RequestCancelled },
    });
    expect(probe4.wasAborted()).toBe(true);
  });
});

describe('Go #subpath deps.dev release checks (#102)', () => {
  it('characterization: preserves exact-name deps.dev lookups for bare Go tuples and non-Go #subpath PURLs', async () => {
    const depsPaths: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev') return Response.json({});
        if (parsed.hostname === 'api.deps.dev') {
          depsPaths.push(parsed.pathname);
          if (
            parsed.pathname ===
            '/v3/systems/GO/packages/cloud.google.com%2Fgo%2Fstorage/versions/v1.43.0'
          ) {
            return Response.json({
              versionKey: { system: 'GO', name: 'cloud.google.com/go/storage', version: 'v1.43.0' },
              publishedAt: '2024-07-10T18:00:00Z',
            });
          }
          if (parsed.pathname === '/v3/systems/NPM/packages/lodash/versions/4.17.21') {
            return Response.json(loadDepsDevFixture('get-NPM-lodash-4.17.21.json'));
          }
          return new Response('version not found', { status: 404 });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    const nestedModule = await runToolContract(osvQueryPackage, {
      name: 'cloud.google.com/go/storage',
      ecosystem: 'Go',
      version: 'v1.43.0',
    });
    expect(nestedModule.structuredContent).toMatchObject({
      release: { status: 'found', publishedAt: '2024-07-10T18:00:00Z' },
    });

    const bareSubpkgTuple = await runToolContract(osvQueryPackage, {
      name: 'github.com/gin-gonic/gin/binding',
      ecosystem: 'Go',
      version: 'v1.9.1',
    });
    expect(bareSubpkgTuple.structuredContent).toMatchObject({
      release: { status: 'not_found' },
    });

    const npmSubpath = await runToolContract(osvQueryPackage, {
      purl: 'pkg:npm/lodash@4.17.21#fp',
    });
    expect(npmSubpath.structuredContent).toMatchObject({
      release: { status: 'found', publishedAt: '2021-02-20T15:42:16Z' },
    });

    expect(depsPaths).toEqual([
      '/v3/systems/GO/packages/cloud.google.com%2Fgo%2Fstorage/versions/v1.43.0',
      '/v3/systems/GO/packages/github.com%2Fgin-gonic%2Fgin%2Fbinding/versions/v1.9.1',
      '/v3/systems/NPM/packages/lodash/versions/4.17.21',
    ]);
  });

  it('queries Go module path without #subpath on deps.dev while preserving subpath for OSV and echoes', async () => {
    const ginFixture = loadDepsDevFixture('get-go-gin-v1.9.1.json');
    const chiFixture = loadDepsDevFixture('get-go-chi-v5-v5.1.0.json');
    const protobufFixture = loadDepsDevFixture('get-go-protobuf-v1.36.5.json');
    const dockerFixture = loadDepsDevFixture('get-go-docker-incompatible.json');
    const osvBodies: Array<Record<string, unknown>> = [];
    const depsPaths: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev') {
          osvBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
          return Response.json({});
        }
        if (parsed.hostname === 'api.deps.dev') {
          depsPaths.push(parsed.pathname);
          if (
            parsed.pathname ===
            '/v3/systems/GO/packages/github.com%2Fgin-gonic%2Fgin/versions/v1.9.1'
          ) {
            return Response.json(ginFixture);
          }
          if (
            parsed.pathname ===
            '/v3/systems/GO/packages/github.com%2Fgo-chi%2Fchi%2Fv5/versions/v5.1.0'
          ) {
            return Response.json(chiFixture);
          }
          if (
            parsed.pathname ===
            '/v3/systems/GO/packages/google.golang.org%2Fprotobuf/versions/v1.36.5'
          ) {
            return Response.json(protobufFixture);
          }
          if (
            parsed.pathname ===
            '/v3/systems/GO/packages/github.com%2Fdocker%2Fdocker/versions/v24.0.7%2Bincompatible'
          ) {
            return Response.json(dockerFixture);
          }
          return new Response('version not found', { status: 404 });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    const ginReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:golang/github.com/gin-gonic/gin@v1.9.1#binding',
    });
    expect(ginReply.isError).not.toBe(true);
    expect(ginReply.structuredContent).toMatchObject({
      vulns: [],
      release: { status: 'found', publishedAt: '2023-06-01T02:26:20Z' },
      queryMeta: {
        package: 'github.com/gin-gonic/gin/binding',
        ecosystem: 'Go',
        version: 'v1.9.1',
        purl: 'pkg:golang/github.com/gin-gonic/gin@v1.9.1#binding',
      },
    });
    expect(JSON.stringify(ginReply.structuredContent)).not.toContain('releaseName');
    expect(contentText(ginReply)).toContain('**Release:** found, published 2023-06-01T02:26:20Z');
    expect(contentText(ginReply)).toContain('✅ No known vulnerabilities found.');

    const separateReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:golang/github.com/gin-gonic/gin#binding/json',
      version: 'v1.9.1',
    });
    expect(separateReply.structuredContent).toMatchObject({
      release: { status: 'found', publishedAt: '2023-06-01T02:26:20Z' },
      queryMeta: { package: 'github.com/gin-gonic/gin/binding/json' },
    });

    const chiReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:golang/github.com/go-chi/chi/v5@v5.1.0#middleware',
    });
    expect(chiReply.structuredContent).toMatchObject({
      release: { status: 'found', publishedAt: '2024-06-28T14:29:27Z' },
      queryMeta: { package: 'github.com/go-chi/chi/v5/middleware' },
    });

    const protobufReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:golang/google.golang.org/protobuf@v1.36.5#proto',
    });
    expect(protobufReply.structuredContent).toMatchObject({
      release: { status: 'found', publishedAt: '2025-02-06T11:23:15Z' },
      queryMeta: { package: 'google.golang.org/protobuf/proto' },
    });

    const dockerReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:golang/github.com/docker/docker@v24.0.7%2Bincompatible#client',
    });
    expect(dockerReply.structuredContent).toMatchObject({
      release: { status: 'found', publishedAt: '2023-10-26T07:51:05Z' },
      queryMeta: { package: 'github.com/docker/docker/client', version: 'v24.0.7+incompatible' },
    });

    const paddedReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:golang/github.com/%20gin-gonic/gin@v1.9.1?goos=linux#%20binding',
    });
    expect(paddedReply.structuredContent).toMatchObject({
      release: { status: 'found', publishedAt: '2023-06-01T02:26:20Z' },
      queryMeta: { package: 'github.com/gin-gonic/gin/binding' },
    });

    const nonexistentReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:golang/github.com/gin-gonic/gin@v99.99.99#binding',
    });
    expect(nonexistentReply.structuredContent).toMatchObject({
      release: { status: 'not_found' },
      queryMeta: { package: 'github.com/gin-gonic/gin/binding' },
    });
    expect(nonexistentReply.structuredContent).not.toHaveProperty('notice');

    // Separate-version + padded gin hit the cached github.com/gin-gonic/gin@v1.9.1 entry (1 GET total for gin@v1.9.1).
    expect(depsPaths).toEqual([
      '/v3/systems/GO/packages/github.com%2Fgin-gonic%2Fgin/versions/v1.9.1',
      '/v3/systems/GO/packages/github.com%2Fgo-chi%2Fchi%2Fv5/versions/v5.1.0',
      '/v3/systems/GO/packages/google.golang.org%2Fprotobuf/versions/v1.36.5',
      '/v3/systems/GO/packages/github.com%2Fdocker%2Fdocker/versions/v24.0.7%2Bincompatible',
      '/v3/systems/GO/packages/github.com%2Fgin-gonic%2Fgin/versions/v99.99.99',
    ]);
    expect(osvBodies.slice(0, 4)).toEqual([
      { package: { name: 'github.com/gin-gonic/gin', ecosystem: 'Go' }, version: 'v1.9.1' },
      { package: { name: 'github.com/gin-gonic/gin/binding', ecosystem: 'Go' }, version: 'v1.9.1' },
      { package: { name: 'github.com/gin-gonic/gin', ecosystem: 'Go' }, version: 'v1.9.1' },
      {
        package: { name: 'github.com/gin-gonic/gin/binding/json', ecosystem: 'Go' },
        version: 'v1.9.1',
      },
    ]);
    expect(osvBodies).toHaveLength(14);
  });

  it('skips deps.dev completely for Go stdlib and toolchain #subpath PURLs', async () => {
    const depsCalls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev') return Response.json({});
        if (parsed.hostname === 'api.deps.dev') {
          depsCalls.push(parsed.href);
          return new Response('version not found', { status: 404 });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    for (const purl of [
      'pkg:golang/stdlib@1.99.0#net/http',
      'pkg:golang/toolchain@go1.23.4#cmd/go',
    ]) {
      const reply = await runToolContract(osvQueryPackage, { purl });
      expect(reply.isError).not.toBe(true);
      expect(reply.structuredContent).not.toHaveProperty('release');
      expect(contentText(reply)).toContain('✅ No known vulnerabilities found.');
    }
    expect(depsCalls).toEqual([]);
  });

  it('coalesces Go subpath PURLs and bare module tuples to one deps.dev key in osv_query_batch and field pages', async () => {
    const ginFixture = loadDepsDevFixture('get-go-gin-v1.9.1.json');
    let versionBatchCalls = 0;
    let getCalls = 0;
    let submittedKeys: Array<{ system: string; name: string; version: string }> = [];
    let initialOsvQueries: Array<{
      package: { name?: string; ecosystem?: string };
      version?: string;
    }> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev' && parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: typeof initialOsvQueries;
          };
          if (initialOsvQueries.length === 0) initialOsvQueries = queries;
          return Response.json({ results: queries.map(() => ({})) });
        }
        if (parsed.hostname === 'api.deps.dev' && parsed.pathname === '/v3alpha/versionbatch') {
          versionBatchCalls++;
          const { requests } = JSON.parse(String(init?.body)) as {
            requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
          };
          submittedKeys = requests.map((r) => r.versionKey);
          return Response.json({
            responses: requests.map((request) => ({
              request,
              version: request.versionKey.name === 'github.com/gin-gonic/gin' ? ginFixture : null,
            })),
            nextPageToken: '',
          });
        }
        if (parsed.hostname === 'api.deps.dev') {
          getCalls++;
          return Response.json(ginFixture);
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    const packages = [
      { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.9.1#binding' },
      { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.9.1#render' },
      { name: 'github.com/gin-gonic/gin', ecosystem: 'Go', version: 'v1.9.1' },
      { purl: 'pkg:golang/stdlib@1.99.0#net/http' },
    ];
    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.isError).not.toBe(true);
    expect(versionBatchCalls).toBe(1);
    expect(getCalls).toBe(0);
    expect(initialOsvQueries).toEqual([
      { package: { name: 'github.com/gin-gonic/gin', ecosystem: 'Go' }, version: 'v1.9.1' },
      { package: { name: 'github.com/gin-gonic/gin/binding', ecosystem: 'Go' }, version: 'v1.9.1' },
      { package: { name: 'github.com/gin-gonic/gin', ecosystem: 'Go' }, version: 'v1.9.1' },
      { package: { name: 'github.com/gin-gonic/gin/render', ecosystem: 'Go' }, version: 'v1.9.1' },
      { package: { name: 'github.com/gin-gonic/gin', ecosystem: 'Go' }, version: 'v1.9.1' },
      { package: { name: 'stdlib', ecosystem: 'Go' }, version: '1.99.0' },
      { package: { name: 'stdlib/net/http', ecosystem: 'Go' }, version: '1.99.0' },
    ]);
    expect(submittedKeys).toEqual([
      { system: 'GO', name: 'github.com/gin-gonic/gin', version: 'v1.9.1' },
    ]);
    const parsedOut = osvQueryBatch.output.parse(reply.structuredContent);
    expect(parsedOut.summary).toMatchObject({ cleanCount: 4, totalPackages: 4 });
    expect(parsedOut.results?.[0]).toMatchObject({
      name: 'github.com/gin-gonic/gin/binding',
      release: { status: 'found', publishedAt: '2023-06-01T02:26:20Z' },
    });
    expect(parsedOut.results?.[3]).not.toHaveProperty('release');
    expect(JSON.stringify(reply.structuredContent)).not.toContain('releaseName');

    // Field pages (/results and /results/0/release) reuse the coalesced cache entry (0 extra deps.dev calls).
    const rowReleasePage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/0/release' },
    });
    expect(osvQueryBatch.output.parse(rowReleasePage.structuredContent).page?.entries).toEqual(
      expect.arrayContaining([
        { key: 'status', value: 'found' },
        { key: 'publishedAt', value: '2023-06-01T02:26:20Z' },
      ]),
    );
    const rowsPage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results' },
    });
    expect(osvQueryBatch.output.parse(rowsPage.structuredContent).page?.entries).toMatchObject([
      { key: '0', value: { release: { status: 'found' } } },
      { key: '1', value: { release: { status: 'found' } } },
      { key: '2', value: { release: { status: 'found' } } },
      { key: '3', value: { name: 'stdlib/net/http' } },
    ]);
    expect(versionBatchCalls).toBe(1);
    expect(getCalls).toBe(0);
  });

  it('keeps full subpath name for vulnerable Go subpath PURLs (affected-match + echoes) and omits release', async () => {
    const subpkgAdvisory = {
      id: 'GHSA-9g5q-2w5x-hmxf',
      summary: 'Subpackage advisory',
      details: 'Subpackage details',
      published: '2025-01-01T00:00:00Z',
      modified: '2025-01-02T00:00:00Z',
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' }],
      affected: [
        {
          package: { name: 'github.com/go-chi/chi/v5/middleware', ecosystem: 'Go' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '5.3.0' }] }],
        },
      ],
    };
    const depsCalls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.hostname === 'api.deps.dev') {
          depsCalls.push(parsed.href);
          throw new Error('deps.dev must not be called on vulnerable lookup');
        }
        return Response.json({ vulns: [subpkgAdvisory] });
      }),
    );

    const reply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:golang/github.com/go-chi/chi/v5@v5.1.0#middleware',
    });
    expect(reply.isError).not.toBe(true);
    expect(reply.structuredContent).toMatchObject({
      vulns: [{ id: 'GHSA-9g5q-2w5x-hmxf', fixedVersions: ['5.3.0'], severityLabel: 'HIGH' }],
      queryMeta: { package: 'github.com/go-chi/chi/v5/middleware', vulnCount: 1 },
    });
    expect(reply.structuredContent).not.toHaveProperty('release');
    expect(depsCalls).toEqual([]);
  });

  it('runs deps.dev only when both Go #subpath targets return zero advisories in package and batch lookups (#108)', async () => {
    const ginFixture = loadDepsDevFixture('get-go-gin-v1.9.1.json');
    const ginModuleAdv = loadOsvRecord('GO-2021-0052');
    const chiSubpathAdv = loadOsvRecord('GHSA-9g5q-2w5x-hmxf');
    const depsBatchKeys: Array<{ system: string; name: string; version: string }> = [];
    const depsGetPaths: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.hostname === 'api.deps.dev' && parsed.pathname === '/v3alpha/versionbatch') {
          const { requests } = JSON.parse(String(init?.body)) as {
            requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
          };
          depsBatchKeys.push(...requests.map((r) => r.versionKey));
          return Response.json({
            responses: requests.map((request) => ({
              request,
              version:
                request.versionKey.name === 'github.com/gin-gonic/gin' &&
                request.versionKey.version === 'v1.9.1'
                  ? ginFixture
                  : null,
            })),
            nextPageToken: '',
          });
        }
        if (parsed.hostname === 'api.deps.dev') {
          depsGetPaths.push(parsed.pathname);
          return Response.json(ginFixture);
        }
        if (parsed.pathname === '/v1/vulns/GO-2021-0052') return Response.json(ginModuleAdv);
        if (parsed.pathname === '/v1/vulns/GHSA-9g5q-2w5x-hmxf') {
          return Response.json(chiSubpathAdv);
        }
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name?: string }; version?: string }>;
          };
          return Response.json({
            results: queries.map((q) => {
              if (q.package.name === 'github.com/gin-gonic/gin' && q.version === 'v1.7.0') {
                return { vulns: [{ id: 'GO-2021-0052' }] };
              }
              if (
                q.package.name === 'github.com/go-chi/chi/v5/middleware' &&
                q.version === 'v5.1.0'
              ) {
                return { vulns: [{ id: 'GHSA-9g5q-2w5x-hmxf' }] };
              }
              return {};
            }),
          });
        }
        const body = JSON.parse(String(init?.body)) as {
          package: { name?: string };
          version?: string;
        };
        if (body.package.name === 'github.com/gin-gonic/gin' && body.version === 'v1.7.0') {
          return Response.json({ vulns: [ginModuleAdv] });
        }
        return Response.json({});
      }),
    );

    // Module-only advisory skips deps.dev and never reads clean
    const pkgReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:golang/github.com/gin-gonic/gin@v1.7.0#binding',
    });
    expect(pkgReply.isError).not.toBe(true);
    expect(pkgReply.structuredContent).toMatchObject({
      vulns: [{ id: 'GO-2021-0052', fixedVersions: ['1.7.7'] }],
      queryMeta: { package: 'github.com/gin-gonic/gin/binding', vulnCount: 1 },
    });
    expect(pkgReply.structuredContent).not.toHaveProperty('release');
    expect(contentText(pkgReply)).toContain('GO-2021-0052');
    expect(contentText(pkgReply)).not.toContain('No known vulnerabilities');
    expect(depsGetPaths).toEqual([]);

    // Batch: deps.dev runs only for rows where both targets return 0 (still skipping stdlib)
    const batchReply = await runToolContract(osvQueryBatch, {
      packages: [
        { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.7.0#binding' },
        { purl: 'pkg:golang/github.com/go-chi/chi/v5@v5.1.0#middleware' },
        { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.9.1#binding' },
        { purl: 'pkg:golang/stdlib@1.99.0#net/http' },
      ],
    });
    expect(batchReply.isError).not.toBe(true);
    const out = osvQueryBatch.output.parse(batchReply.structuredContent);
    expect(out.summary).toMatchObject({
      totalPackages: 4,
      vulnerableCount: 2,
      cleanCount: 2,
      vulnerableRows: [0, 1],
    });
    expect(out.results?.[0]).not.toHaveProperty('release');
    expect(out.results?.[1]).not.toHaveProperty('release');
    expect(out.results?.[2]).toMatchObject({
      release: { status: 'found', publishedAt: '2023-06-01T02:26:20Z' },
    });
    expect(out.results?.[3]).not.toHaveProperty('release');
    expect(depsBatchKeys).toEqual([
      { system: 'GO', name: 'github.com/gin-gonic/gin', version: 'v1.9.1' },
    ]);
    expect(depsGetPaths).toEqual([]);
    const text = contentText(batchReply);
    expect(text).toContain('GO-2021-0052');
    expect(text).toContain('GHSA-9g5q-2w5x-hmxf');
    expect(text).toContain('`github.com/gin-gonic/gin/binding` @ `v1.9.1` (Go) — clean');
    expect(text).toContain('`stdlib/net/http` @ `1.99.0` (Go) — clean');
  });
});

describe('RubyGems platform-only gems fallback (#103)', () => {
  it('settles platform-only RubyGems across all 5 input forms via RubyGems v2 API on deps.dev 404 without leaking rubygemsPlatform', async () => {
    const sorbetLinux = loadRubyGemsFixture('get-sorbet-static-0.6.13793-x86_64-linux.json');
    const jrubyJava = loadRubyGemsFixture('get-jruby-openssl-0.15.4-java.json');
    const rubyGemsUrls: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev') return Response.json({});
        if (parsed.hostname === 'api.deps.dev') return new Response('not found', { status: 404 });
        if (parsed.hostname === 'rubygems.org') {
          rubyGemsUrls.push(`${parsed.pathname}${parsed.search}`);
          if (
            parsed.pathname === '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json' &&
            parsed.searchParams.get('platform') === 'x86_64-linux'
          ) {
            return Response.json(sorbetLinux);
          }
          if (
            parsed.pathname === '/api/v2/rubygems/jruby-openssl/versions/0.15.4.json' &&
            parsed.searchParams.get('platform') === 'java'
          ) {
            return Response.json(jrubyJava);
          }
          return new Response('This version could not be found.', { status: 404 });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    const forms: Array<[Parameters<typeof runToolContract<typeof osvQueryPackage>>[1], string]> = [
      [
        { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793-x86_64-linux' },
        '2026-12-18T06:39:07.986Z',
      ],
      [{ purl: 'pkg:gem/sorbet-static@0.6.13793-x86_64-linux' }, '2026-12-18T06:39:07.986Z'],
      [
        { purl: 'pkg:gem/sorbet-static', version: '0.6.13793-x86_64-linux' },
        '2026-12-18T06:39:07.986Z',
      ],
      [
        { purl: 'pkg:gem/sorbet-static@0.6.13793?platform=x86_64-linux' },
        '2026-12-18T06:39:07.986Z',
      ],
      [
        { purl: 'pkg:gem/sorbet-static?platform=%20X86_64-LINUX%20', version: '0.6.13793' },
        '2026-12-18T06:39:07.986Z',
      ],
      [
        { name: 'jruby-openssl', ecosystem: 'gem', version: '0.15.4-java' },
        '2025-05-07T15:13:39.422Z',
      ],
    ];

    for (const [input, expectedPublishedAt] of forms) {
      initDepsDevService({ requestTimeoutMs: 5000, batchBudgetMs: 10_000 });
      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.isError).not.toBe(true);
      expect(reply.structuredContent).toMatchObject({
        vulns: [],
        release: { status: 'found', publishedAt: expectedPublishedAt },
      });
      expect(JSON.stringify(reply.structuredContent)).not.toContain('rubygemsPlatform');
      expect(contentText(reply)).toContain(`**Release:** found, published ${expectedPublishedAt}`);
      expect(contentText(reply)).toContain('✅ No known vulnerabilities found.');
    }

    expect(rubyGemsUrls).toEqual([
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=x86_64-linux',
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=x86_64-linux',
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=x86_64-linux',
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=x86_64-linux',
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=x86_64-linux',
      '/api/v2/rubygems/jruby-openssl/versions/0.15.4.json?platform=java',
    ]);
  });

  it('keeps nonexistent versions, unpublished platforms, and plain ruby builds not_found, and makes 0 RubyGems calls for dual-build and plain ruby gems', async () => {
    const grpcDepsDev = loadDepsDevFixture('get-rubygems-grpc-1.54.0.json');
    const rubyGemsUrls: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev') return Response.json({});
        if (parsed.hostname === 'api.deps.dev') {
          if (parsed.pathname === '/v3/systems/RUBYGEMS/packages/grpc/versions/1.54.0') {
            return Response.json(grpcDepsDev);
          }
          return new Response('not found', { status: 404 });
        }
        if (parsed.hostname === 'rubygems.org') {
          rubyGemsUrls.push(`${parsed.pathname}${parsed.search}`);
          return new Response('This version could not be found.', { status: 404 });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    // Dual-build gem: deps.dev returns found -> 0 RubyGems calls
    const dualBuild = await runToolContract(osvQueryPackage, {
      name: 'grpc',
      ecosystem: 'RubyGems',
      version: '1.54.0-x86_64-linux',
    });
    expect(dualBuild.structuredContent).toMatchObject({
      release: { status: 'found', publishedAt: '2023-04-18T17:48:28Z' },
    });

    // Plain ruby & explicit -ruby / ?platform=ruby: 0 RubyGems calls -> not_found
    for (const input of [
      { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793' },
      { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793-ruby' },
      { purl: 'pkg:gem/sorbet-static@0.6.13793?platform=ruby' },
    ]) {
      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.structuredContent).toMatchObject({ release: { status: 'not_found' } });
      expect(reply.structuredContent).not.toHaveProperty('notice');
    }
    expect(rubyGemsUrls).toEqual([]);

    // Nonexistent version / unpublished platform / fake qualifier -> RubyGems 404 -> not_found
    for (const input of [
      { name: 'sorbet-static', ecosystem: 'RubyGems', version: '99.99.99-x86_64-linux' },
      { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793-arm64-darwin' },
      { purl: 'pkg:gem/sorbet-static@0.6.13793?platform=fake-platform' },
    ]) {
      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.structuredContent).toMatchObject({ release: { status: 'not_found' } });
      expect(contentText(reply)).toContain("deps.dev's public index");
    }
    expect(rubyGemsUrls).toEqual([
      '/api/v2/rubygems/sorbet-static/versions/99.99.99.json?platform=x86_64-linux',
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=arm64-darwin',
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=fake-platform',
    ]);
  });

  it('isolates valid, wrong-platform, and bare-ruby rows for the same gem in osv_query_batch and reuses cache on field pages', async () => {
    const sorbetLinux = loadRubyGemsFixture('get-sorbet-static-0.6.13793-x86_64-linux.json');
    const sorbetDarwin = loadRubyGemsFixture('get-sorbet-static-0.6.13793-universal-darwin.json');
    const jrubyJava = loadRubyGemsFixture('get-jruby-openssl-0.15.4-java.json');
    const grpcDepsDev = loadDepsDevFixture('get-rubygems-grpc-1.54.0.json');

    let depsBatchCalls = 0;
    let depsGetCalls = 0;
    let depsBatchKeys: Array<{ system: string; name: string; version: string }> = [];
    const rubyGemsUrls: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.osv.dev' && parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
          return Response.json({ results: queries.map(() => ({})) });
        }
        if (parsed.hostname === 'api.deps.dev' && parsed.pathname === '/v3alpha/versionbatch') {
          depsBatchCalls++;
          const { requests } = JSON.parse(String(init?.body)) as {
            requests: Array<{ versionKey: { system: string; name: string; version: string } }>;
          };
          depsBatchKeys = requests.map((r) => r.versionKey);
          return Response.json({
            responses: requests.map((request) => ({
              request,
              version: request.versionKey.name === 'grpc' ? grpcDepsDev : null,
            })),
            nextPageToken: '',
          });
        }
        if (parsed.hostname === 'api.deps.dev') {
          depsGetCalls++;
          return new Response('not found', { status: 404 });
        }
        if (parsed.hostname === 'rubygems.org') {
          rubyGemsUrls.push(`${parsed.pathname}${parsed.search}`);
          const plat = parsed.searchParams.get('platform');
          if (parsed.pathname === '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json') {
            if (plat === 'x86_64-linux') return Response.json(sorbetLinux);
            if (plat === 'universal-darwin') return Response.json(sorbetDarwin);
          }
          if (
            parsed.pathname === '/api/v2/rubygems/jruby-openssl/versions/0.15.4.json' &&
            plat === 'java'
          ) {
            return Response.json(jrubyJava);
          }
          return new Response('This version could not be found.', { status: 404 });
        }
        throw new Error(`Unexpected request: ${parsed.href}`);
      }),
    );

    const packages = [
      { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793-x86_64-linux' },
      { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793-universal-darwin' },
      { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793-mswin64' },
      { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793' },
      { purl: 'pkg:gem/sorbet-static@0.6.13793?platform=X86_64-LINUX' },
      { name: 'jruby-openssl', ecosystem: 'RubyGems', version: '0.15.4-java' },
      { name: 'grpc', ecosystem: 'RubyGems', version: '1.54.0-x86_64-linux' },
    ];

    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.isError).not.toBe(true);
    expect(depsBatchCalls).toBe(1);
    expect(depsGetCalls).toBe(0);
    expect(depsBatchKeys).toEqual([
      { system: 'RUBYGEMS', name: 'sorbet-static', version: '0.6.13793' },
      { system: 'RUBYGEMS', name: 'jruby-openssl', version: '0.15.4' },
      { system: 'RUBYGEMS', name: 'grpc', version: '1.54.0' },
    ]);
    // 0 RubyGems calls for grpc (deps.dev found), 0 for bare sorbet-static, deduped row 0 + row 4 -> 4 GETs total
    expect(rubyGemsUrls.sort()).toEqual([
      '/api/v2/rubygems/jruby-openssl/versions/0.15.4.json?platform=java',
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=mswin64',
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=universal-darwin',
      '/api/v2/rubygems/sorbet-static/versions/0.6.13793.json?platform=x86_64-linux',
    ]);

    const out = osvQueryBatch.output.parse(reply.structuredContent);
    expect(out.summary).toMatchObject({
      totalPackages: 7,
      cleanCount: 5,
      releaseNotFoundRowRanges: '2-3',
    });
    expect(out.results?.[0]?.release).toEqual({
      status: 'found',
      publishedAt: '2026-12-18T06:39:07.986Z',
    });
    expect(out.results?.[1]?.release).toEqual({
      status: 'found',
      publishedAt: '2026-12-18T06:39:02.558Z',
    });
    expect(out.results?.[2]?.release).toEqual({ status: 'not_found' });
    expect(out.results?.[3]?.release).toEqual({ status: 'not_found' });
    expect(out.results?.[4]?.release).toEqual({
      status: 'found',
      publishedAt: '2026-12-18T06:39:07.986Z',
    });
    expect(out.results?.[5]?.release).toEqual({
      status: 'found',
      publishedAt: '2025-05-07T15:13:39.422Z',
    });
    expect(out.results?.[6]?.release).toEqual({
      status: 'found',
      publishedAt: '2023-04-18T17:48:28Z',
    });
    expect(JSON.stringify(reply.structuredContent)).not.toContain('rubygemsPlatform');

    // Field pages (/results and /results/0/release, /results/2/release) reuse cache (0 new upstream calls).
    const row0Release = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/0/release' },
    });
    expect(osvQueryBatch.output.parse(row0Release.structuredContent).page?.entries).toEqual(
      expect.arrayContaining([
        { key: 'status', value: 'found' },
        { key: 'publishedAt', value: '2026-12-18T06:39:07.986Z' },
      ]),
    );
    const row2Release = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/2/release' },
    });
    expect(osvQueryBatch.output.parse(row2Release.structuredContent).page?.entries).toEqual([
      { key: 'status', value: 'not_found' },
    ]);
    const rowsPage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results' },
    });
    expect(osvQueryBatch.output.parse(rowsPage.structuredContent).page?.entries).toMatchObject([
      { key: '0', value: { release: { status: 'found' } } },
      { key: '1', value: { release: { status: 'found' } } },
      { key: '2', value: { release: { status: 'not_found' } } },
      { key: '3', value: { release: { status: 'not_found' } } },
      { key: '4', value: { release: { status: 'found' } } },
      { key: '5', value: { release: { status: 'found' } } },
      { key: '6', value: { release: { status: 'found' } } },
    ]);
    expect(depsBatchCalls).toBe(1);
    expect(depsGetCalls).toBe(0);
    expect(rubyGemsUrls).toHaveLength(4);
  });

  it('propagates caller cancellation during RubyGems fallback on both tools (handler and runToolContract)', async () => {
    const reason = new DOMException('Caller cancelled', 'AbortError');
    const stubStalledRubyGems = () => {
      let abortedUpstream = false;
      const entered = Promise.withResolvers<void>();
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string | URL, init?: RequestInit) => {
          const parsed = new URL(String(url));
          if (parsed.hostname === 'api.osv.dev') {
            if (parsed.pathname === '/v1/querybatch') {
              const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
              return Response.json({ results: queries.map(() => ({})) });
            }
            return Response.json({});
          }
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
          if (parsed.hostname === 'rubygems.org') {
            entered.resolve();
            return new Promise<Response>((_resolve, reject) => {
              init?.signal?.addEventListener(
                'abort',
                () => {
                  abortedUpstream = true;
                  reject(init.signal?.reason);
                },
                { once: true },
              );
            });
          }
          throw new Error(`Unexpected request: ${parsed.href}`);
        }),
      );
      return { entered: entered.promise, wasAborted: () => abortedUpstream };
    };

    initDepsDevService();
    const p1 = stubStalledRubyGems();
    const c1 = new AbortController();
    const h1 = osvQueryPackage.handler(
      osvQueryPackage.input.parse({
        name: 'sorbet-static',
        ecosystem: 'RubyGems',
        version: '0.6.13793-x86_64-linux',
      }),
      createMockContext({ errors: osvQueryPackage.errors, signal: c1.signal }),
    );
    const h1Check = expect(h1).rejects.toBe(reason);
    await p1.entered;
    c1.abort(reason);
    await h1Check;
    expect(p1.wasAborted()).toBe(true);

    initDepsDevService();
    const p2 = stubStalledRubyGems();
    const c2 = new AbortController();
    const r2Promise = runToolContract(
      osvQueryPackage,
      { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793-x86_64-linux' },
      { context: { signal: c2.signal } },
    );
    await p2.entered;
    c2.abort(reason);
    const r2 = await r2Promise;
    expect(r2.isError).toBe(true);
    expect(r2.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.RequestCancelled },
    });
    expect(p2.wasAborted()).toBe(true);

    initDepsDevService();
    const p3 = stubStalledRubyGems();
    const c3 = new AbortController();
    const h3 = osvQueryBatch.handler(
      osvQueryBatch.input.parse({
        packages: [
          { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793-x86_64-linux' },
        ],
      }),
      createMockContext({ errors: osvQueryBatch.errors, signal: c3.signal }),
    );
    const h3Check = expect(h3).rejects.toBe(reason);
    await p3.entered;
    c3.abort(reason);
    await h3Check;
    expect(p3.wasAborted()).toBe(true);

    initDepsDevService();
    const p4 = stubStalledRubyGems();
    const c4 = new AbortController();
    const r4Promise = runToolContract(
      osvQueryBatch,
      {
        packages: [
          { name: 'sorbet-static', ecosystem: 'RubyGems', version: '0.6.13793-x86_64-linux' },
        ],
      },
      { context: { signal: c4.signal } },
    );
    await p4.entered;
    c4.abort(reason);
    const r4 = await r4Promise;
    expect(r4.isError).toBe(true);
    expect(r4.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.RequestCancelled },
    });
    expect(p4.wasAborted()).toBe(true);
  });
});
