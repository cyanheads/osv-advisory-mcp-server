/**
 * @fileoverview Tests for osv_query_batch tool.
 * @module tests/tools/osv-query-batch.tool.test
 */

import { z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import {
  createFetchMock,
  createMockContext,
  getEnrichment,
  runToolContract,
} from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createOsvQueryBatch,
  osvQueryBatch,
} from '@/mcp-server/tools/definitions/osv-query-batch.tool.js';
import { osvQueryPackage } from '@/mcp-server/tools/definitions/osv-query-package.tool.js';

/** Assert the full branch before retaining legacy semantic assertions. */
async function fullHandler(...args: Parameters<typeof osvQueryBatch.handler>) {
  return osvQueryBatch.output
    .omit({ preview: true, overflow: true, page: true })
    .required({ results: true, summary: true })
    .parse(await osvQueryBatch.handler(...args));
}

import {
  UNVERIFIED_GIT_TAG,
  VERSION_ORDERING_UNAVAILABLE,
} from '@/mcp-server/tools/inconclusive-result.js';
import * as depsDevModule from '@/services/deps-dev/deps-dev-service.js';
import { CISA_KEV_URL } from '@/services/osv-api/cisa-kev.js';
import * as osvApiModule from '@/services/osv-api/osv-api-service.js';
import type { BatchVulnBrief } from '@/services/osv-api/types.js';
import { expectSingleArgumentIssue } from '../helpers/argument-rejection.js';
import { contentText, countFrameClosers, scanMarkdown } from '../helpers/markdown.js';
import {
  captureOsvQueries,
  createFoundDepsDevMock,
  defaultCisaKevResponse,
  defaultDepsDevResponse,
  loadOsvRecord,
  stubOsvApi,
} from '../helpers/osv-fixtures.js';

const highSource = { type: 'database_specific', score: 'HIGH' } as const;
const moderateSource = { type: 'database_specific', score: 'MODERATE' } as const;

/** Build a minimal batch result row. */
function makeResult(
  name: string,
  ecosystem: string,
  version: string,
  vulns: BatchVulnBrief[] = [],
  error: string | null = null,
  truncated = false,
) {
  return { name, ecosystem, version, vulns, error, truncated };
}

describe('osvQueryBatch', () => {
  const mockService = { queryBatch: vi.fn() };

  beforeEach(() => {
    vi.spyOn(osvApiModule, 'getOsvApiService').mockReturnValue(
      mockService as unknown as ReturnType<typeof osvApiModule.getOsvApiService>,
    );
    vi.spyOn(depsDevModule, 'getDepsDevService').mockReturnValue(
      createFoundDepsDevMock() as unknown as ReturnType<typeof depsDevModule.getDepsDevService>,
    );
    mockService.queryBatch.mockReset();
  });

  it('retains independent original-row memberships including both truncation overlaps', async () => {
    const vuln = {
      id: 'GHSA-test',
      summary: '',
      aliases: [],
      severityLabel: null,
      severitySource: null,
      fixedVersions: [],
    };
    mockService.queryBatch.mockResolvedValue([
      makeResult('clean', 'npm', '1.0.0'),
      makeResult('vulnerable', 'npm', '1.0.0', [vuln]),
      makeResult('overlap', 'npm', '1.0.0', [vuln], null, true),
      makeResult('error', 'npm', '1.0.0', [], 'Failed'),
      makeResult('error-overlap', 'npm', '1.0.0', [], 'Failed', true),
      makeResult('incomplete', 'npm', '1.0.0', [], null, true),
    ]);
    const reply = await runToolContract(osvQueryBatch, {
      packages: Array.from({ length: 6 }, () => ({
        name: 'pkg',
        ecosystem: 'npm',
        version: '1.0.0',
      })),
    });
    expect(reply.structuredContent).toMatchObject({
      summary: {
        vulnerableCount: 2,
        vulnerableRows: [1, 2],
        errorCount: 2,
        errorRows: [3, 4],
        truncatedCount: 3,
        truncatedRows: [2, 4, 5],
        cleanCount: 1,
      },
    });
    expect(contentText(reply)).toContain('vulnerableRows: [1,2]');
    expect(contentText(reply)).toContain('errorRows: [3,4]');
    expect(contentText(reply)).toContain('truncatedRows: [2,4,5]');
  });

  it('keeps Ubuntu source queries and excludes unresolved empty rows from clean results', async () => {
    const packages = [
      { name: 'libssl3', ecosystem: 'Ubuntu:22.04:LTS', version: '3.0.2-0ubuntu1' },
      { name: 'linux-libc-dev', ecosystem: 'Ubuntu:20.04:LTS', version: '1.0.0' },
    ];
    const unresolved = {
      ...makeResult('libssl3', 'Ubuntu:22.04:LTS', '3.0.2-0ubuntu1'),
      sourceNames: ['libssl3'],
      sourceResolutionUnavailable: true,
    };
    const mapped = {
      ...makeResult('linux-libc-dev', 'Ubuntu:20.04:LTS', '1.0.0'),
      sourceNames: ['linux', 'linux-riscv'],
    };
    mockService.queryBatch.mockResolvedValueOnce([unresolved, mapped]);
    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.structuredContent).toMatchObject({
      results: [unresolved, mapped].map((row) => ({ ...row, vulnerable: false, vulnCount: 0 })),
      summary: { cleanCount: 1, errorCount: 0, sourceResolutionUnavailableRowRanges: '0' },
    });
    const text = contentText(reply);
    expect(text).toContain('Ubuntu source resolution unavailable');
    expect(text).toContain('`libssl3` @ `3.0.2-0ubuntu1` (Ubuntu:22.04:LTS)');
    expect(text).toContain('sourceResolutionUnavailableRowRanges: 0');
    expect(text).not.toContain('package(s) clean — no known vulnerabilities');
    expect(text).toContain('linux-riscv');
    expect(text).not.toMatch(/libssl3.*— clean/);

    mockService.queryBatch.mockResolvedValueOnce([mapped]);
    const source = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/1/sourceNames/1' },
    });
    expect(source.structuredContent).toMatchObject({ page: { text: 'linux-riscv' } });
    expect(contentText(source)).toContain('linux-riscv');

    mockService.queryBatch.mockResolvedValueOnce([unresolved]);
    const row = await runToolContract(osvQueryBatch, { packages, page: { path: '/results/0' } });
    expect(row.structuredContent).toMatchObject({
      page: {
        entries: expect.arrayContaining([
          { key: 'sourceResolutionUnavailable', value: true },
          { key: 'sourceNames', value: ['libssl3'] },
        ]),
      },
    });
    expect(contentText(row)).toContain('sourceResolutionUnavailable');
  });

  it.each(['clean', 'vulnerable', 'incomplete', 'error'] as const)(
    'renders caller coordinates literally in %s rows',
    async (outcome) => {
      const name = 'a`<b>y</b> [next](https://example.test)`b';
      const ecosystem = '<i>eco</i> [next](https://example.test)';
      const vuln = {
        id: 'GHSA-test',
        summary: '[advisory](https://advisory.test)',
        aliases: [],
        severityLabel: null,
        severitySource: null,
        fixedVersions: [],
      };
      mockService.queryBatch.mockResolvedValue([
        makeResult(
          name,
          ecosystem,
          '1.0.0',
          outcome === 'vulnerable' ? [vuln] : [],
          outcome === 'error' ? 'Failed' : null,
          outcome === 'incomplete',
        ),
      ]);
      const reply = await runToolContract(osvQueryBatch, {
        packages: [{ name, ecosystem, version: '1.0.0' }],
      });
      expect(reply.structuredContent).toMatchObject({ results: [{ name, ecosystem }] });
      const parsed = scanMarkdown(contentText(reply));
      expect(parsed.html.filter((html) => /<\/?[bi]>/.test(html))).toEqual([]);
      expect(parsed.links).toEqual(outcome === 'vulnerable' ? ['https://advisory.test'] : []);
      expect(parsed.literalText).toContain(name);
      expect(parsed.literalText).toContain(ecosystem);
    },
  );

  it.each(['vulnerable-truncated', 'error-truncated', 'clean', 'tail', 'unresolved', 'fragmented'])(
    'keeps all 1000-row %s memberships within the assembled budget',
    async (kind) => {
      const packages = Array.from({ length: 1000 }, (_, i) => ({
        name: `pkg${i}`,
        ecosystem: 'npm',
        version: '1.0.0',
      }));
      const vuln = {
        id: 'GHSA-test',
        summary: '[advisory](https://advisory.test)',
        aliases: [],
        severityLabel: 'HIGH',
        severitySource: highSource,
        fixedVersions: [],
      };
      const unresolved = kind === 'unresolved' || kind === 'fragmented';
      mockService.queryBatch.mockImplementation(async (submitted: typeof packages) =>
        submitted.map((pkg) => ({
          ...makeResult(
            pkg.name,
            pkg.ecosystem,
            pkg.version,
            kind === 'vulnerable-truncated' ||
              unresolved ||
              (kind === 'tail' && Number(pkg.name.slice(3)) >= 990)
              ? [vuln]
              : [],
            kind === 'error-truncated' ? 'Failed' : null,
            kind.endsWith('truncated') || unresolved,
          ),
          ...(unresolved && (kind === 'unresolved' || Number(pkg.name.slice(3)) % 3 < 2)
            ? { sourceNames: [pkg.name], sourceResolutionUnavailable: true }
            : {}),
        })),
      );
      const reply = await runToolContract(osvQueryBatch, { packages });
      expect(reply.isError).not.toBe(true);
      expect(Buffer.byteLength(JSON.stringify(reply))).toBeLessThanOrEqual(24000);
      const output = osvQueryBatch.output.parse(reply.structuredContent);
      const indices = Array.from({ length: 1000 }, (_, i) => i);
      expect(output.summary).toMatchObject({
        vulnerableRows:
          kind === 'vulnerable-truncated' || unresolved
            ? indices
            : kind === 'tail'
              ? indices.slice(990)
              : [],
        errorRows: kind === 'error-truncated' ? indices : [],
        truncatedRows: kind.endsWith('truncated') || unresolved ? indices : [],
      });
      const parsed = scanMarkdown(contentText(reply));
      expect(parsed.literalText).toContain(JSON.stringify(output.summary!.vulnerableRows));
      expect(parsed.literalText).toContain(JSON.stringify(output.summary!.errorRows));
      expect(parsed.literalText).toContain(JSON.stringify(output.summary!.truncatedRows));
      if (unresolved) {
        const ranges =
          kind === 'unresolved'
            ? '0-999'
            : [
                ...Array.from({ length: 333 }, (_, index) => `${index * 3}-${index * 3 + 1}`),
                '999',
              ].join(',');
        expect(output.summary?.sourceResolutionUnavailableRowRanges).toBe(ranges);
        expect(parsed.literalText).toContain(`"sourceResolutionUnavailableRowRanges":"${ranges}"`);
      }
      const selected = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/999' },
      });
      expect(selected.structuredContent).not.toHaveProperty('summary');
      expect(osvQueryBatch.output.parse(selected.structuredContent).page!.entries).toContainEqual({
        key: 'name',
        value: 'pkg999',
      });
    },
  );

  it('renders caller coordinates literally in original-index row pages', async () => {
    const name = '<b>x</b> [next](https://example.test)';
    const vuln = {
      id: 'GHSA-test',
      summary: '[advisory](https://advisory.test)',
      aliases: [],
      severityLabel: null,
      severitySource: null,
      fixedVersions: [],
    };
    mockService.queryBatch.mockResolvedValue([makeResult(name, 'npm', '1.0.0', [vuln])]);
    for (const path of ['/results', '/results/0', '/results/0/name']) {
      const reply = await runToolContract(osvQueryBatch, {
        packages: [{ name, ecosystem: 'npm', version: '1.0.0' }],
        page: { path },
      });
      expect(reply.isError).not.toBe(true);
      const parsed = scanMarkdown(contentText(reply));
      expect(parsed.links).not.toContain('https://example.test');
      expect(parsed.literalText).toContain(name);
      if (path !== '/results/0/name') expect(parsed.links).toContain('https://advisory.test');
    }
  });

  it.each([null, 'Failed'])(
    'renders PURLs literally on successful and errored rows: %j',
    async (error) => {
      const name = 'a`<b>x</b> [next](https://example.test)`b';
      const purl = `pkg:npm/${encodeURIComponent(name)}@1.0.0`;
      mockService.queryBatch.mockResolvedValue([
        { ...makeResult(name, 'npm', '1.0.0', [], error), purl },
      ]);
      const reply = await runToolContract(osvQueryBatch, { packages: [{ purl }] });
      expect(reply.isError).not.toBe(true);
      expect(reply.structuredContent).toMatchObject({ results: [{ name, purl }] });
      const parsed = scanMarkdown(contentText(reply));
      expect(parsed.links).toEqual([]);
      expect(parsed.html).toEqual([]);
      expect(parsed.literalText).toContain(purl);
      if (error === null) expect(parsed.literalText).toContain(name);
    },
  );

  it('retains the complete initial summary and retrieves only requested original-index rows', async () => {
    const packages = Array.from({ length: 25 }, (_, index) => ({
      name: `pkg${index}`,
      ecosystem: 'npm',
      version: '1',
    }));
    const vuln = {
      id: 'GHSA-test',
      summary: 'x'.repeat(16000),
      aliases: [],
      severityLabel: 'HIGH',
      severitySource: highSource,
      fixedVersions: [],
    };
    mockService.queryBatch.mockImplementation(async (submitted) =>
      submitted.map((p: (typeof packages)[number]) =>
        makeResult(p.name, p.ecosystem, p.version, [vuln]),
      ),
    );
    const initial = await runToolContract(osvQueryBatch, { packages });
    expect(Buffer.byteLength(JSON.stringify(initial))).toBeLessThanOrEqual(24000);
    expect(osvQueryBatch.output.parse(initial.structuredContent).summary).toMatchObject({
      totalPackages: 25,
      vulnerableCount: 25,
      totalVulns: 25,
    });
    expect(contentText(initial)).toContain('totalPackages');
    expect(osvQueryBatch.output.parse(initial.structuredContent).preview).toMatchObject({
      rows: [{ key: '0', deferred: { path: '/results/0' } }],
      totalRows: 25,
      nextOffset: 1,
    });
    mockService.queryBatch.mockClear();
    const selected = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/17/vulns/0/summary' },
    });
    expect(osvQueryBatch.output.parse(selected.structuredContent).page!.text).toMatch(/^x+$/);
    expect(mockService.queryBatch).toHaveBeenCalledTimes(1);
    expect(mockService.queryBatch.mock.calls[0]![0]).toEqual([packages[17]]);
    expect(selected.structuredContent).not.toHaveProperty('summary');
    mockService.queryBatch.mockClear();
    const page = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results', offset: 17 },
    });
    const rows = osvQueryBatch.output.parse(page.structuredContent).page!;
    expect(rows.entries![0]).toMatchObject({ key: '17', deferred: { path: '/results/17' } });
    expect(rows.nextOffset).toBe(18);
    expect(mockService.queryBatch).toHaveBeenCalledTimes(1);
    const past = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results', offset: 25 },
    });
    expect(osvQueryBatch.output.parse(past.structuredContent).page).toMatchObject({
      entries: [],
      nextOffset: null,
    });
    expect(mockService.queryBatch).toHaveBeenCalledTimes(1);
    for (const path of ['/summary', '', '/results/25', '/results/__proto__']) {
      const rejected = await runToolContract(osvQueryBatch, { packages, page: { path } });
      expect(rejected.isError).toBe(true);
    }
    expect(mockService.queryBatch).toHaveBeenCalledTimes(1);
  });

  it('reconstructs fresh row pages in input order and rejects a changed input revision', async () => {
    const packages = Array.from({ length: 25 }, (_, index) => ({
      name: `pkg${index}`,
      ecosystem: 'npm',
      version: '1',
    }));
    mockService.queryBatch.mockImplementation(async (submitted) =>
      submitted.map((p: (typeof packages)[number]) =>
        makeResult(p.name, p.ecosystem, p.version, [
          {
            id: 'GHSA-test',
            summary: 'x'.repeat(1500),
            aliases: [],
            severityLabel: null,
            severitySource: null,
            fixedVersions: [],
          },
        ]),
      ),
    );
    let offset = 0;
    let revision: string | undefined;
    const names: string[] = [];
    while (true) {
      const reply = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results', offset, revision },
      });
      expect(Buffer.byteLength(JSON.stringify(reply))).toBeLessThanOrEqual(24000);
      const page = osvQueryBatch.output.parse(reply.structuredContent).page!;
      for (const entry of page.entries!) {
        expect(Number(entry.key)).toBe(names.length);
        if (entry.deferred) {
          const row = await runToolContract(osvQueryBatch, {
            packages,
            page: { path: `${entry.deferred.path}/name` },
          });
          names.push(osvQueryBatch.output.parse(row.structuredContent).page!.text!);
        } else names.push((entry.value as { name: string }).name);
      }
      if (page.nextOffset === null) break;
      expect(page.nextOffset).toBeGreaterThan(offset);
      offset = page.nextOffset;
      revision = page.revision;
    }
    expect(names).toEqual(packages.map((p) => p.name));
    // Sending /results's revision to child /results/0 at offset 0 (omitted or explicit) succeeds with /results/0's own revision.
    for (const page of [
      { path: '/results/0', revision },
      { path: '/results/0', offset: 0, revision },
    ]) {
      const childOk = await runToolContract(osvQueryBatch, { packages, page });
      expect(childOk.isError).not.toBe(true);
      const childPage = osvQueryBatch.output.parse(childOk.structuredContent).page!;
      expect(childPage.offset).toBe(0);
      expect(childPage.revision).not.toBe(revision);
      expect(contentText(childOk)).toContain(childPage.revision);
    }
    const childStale = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/0', offset: 1, revision },
    });
    expect(childStale.structuredContent).toMatchObject({
      error: { data: { reason: 'stale_page_revision' } },
    });

    // Changed input order on /results at offset 0 (omitted or explicit) ignores the old revision and serves from 0.
    const reversed = packages.toReversed();
    for (const page of [
      { path: '/results', revision },
      { path: '/results', offset: 0, revision },
    ]) {
      const restarted = await runToolContract(osvQueryBatch, { packages: reversed, page });
      expect(restarted.isError).not.toBe(true);
      const restartedPage = osvQueryBatch.output.parse(restarted.structuredContent).page!;
      expect(restartedPage.offset).toBe(0);
      expect(restartedPage.revision).not.toBe(revision);
      expect((restartedPage.entries?.[0]?.value as { name: string } | undefined)?.name).toBe(
        reversed[0]!.name,
      );
      expect(contentText(restarted)).toContain(restartedPage.revision);
    }

    // Changed input order on /results at offset > 0 (including past end) fails stale_page_revision before any row fetch.
    const callsBeforeStale = mockService.queryBatch.mock.calls.length;
    for (const staleOffset of [1, 25]) {
      const stale = await runToolContract(osvQueryBatch, {
        packages: reversed,
        page: { path: '/results', offset: staleOffset, revision },
      });
      expect(stale.structuredContent).toMatchObject({
        error: { data: { reason: 'stale_page_revision' } },
      });
    }
    expect(mockService.queryBatch).toHaveBeenCalledTimes(callsBeforeStale);

    // Schema-invalid revision still fails -32602 at offset 0 before any row fetch.
    const invalidRev = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results', offset: 0, revision: 'not-hex' },
    });
    expect(invalidRev.isError).toBe(true);
    expect(invalidRev.structuredContent).toMatchObject({
      error: { code: JsonRpcErrorCode.InvalidParams, data: { reason: 'invalid_arguments' } },
    });
    expect(mockService.queryBatch).toHaveBeenCalledTimes(callsBeforeStale);
  });

  it('returns per-package results with summary stats', async () => {
    mockService.queryBatch.mockResolvedValue([
      makeResult('lodash', 'npm', '4.17.1', [
        {
          id: 'GHSA-29mw-wpgm-hmr9',
          summary: 'Prototype Pollution',
          aliases: ['CVE-2020-28500'],
          severityLabel: 'MODERATE',
          severitySource: moderateSource,
          fixedVersions: ['4.17.21'],
        },
      ]),
      makeResult('express', 'npm', '4.18.0'),
    ]);

    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [
        { name: 'lodash', ecosystem: 'npm', version: '4.17.1' },
        { name: 'express', ecosystem: 'npm', version: '4.18.0' },
      ],
    });
    const result = await fullHandler(input, ctx);

    expect(result.results).toHaveLength(2);
    expect(result.results[0]!.vulnerable).toBe(true);
    expect(result.results[0]!.vulnCount).toBe(1);
    expect(result.results[0]!.vulns[0]!.aliases).toEqual(['CVE-2020-28500']);
    expect(result.results[1]!.vulnerable).toBe(false);
    expect(result.summary.totalPackages).toBe(2);
    expect(result.summary.vulnerableCount).toBe(1);
    expect(result.summary.cleanCount).toBe(1);
    expect(result.summary.errorCount).toBe(0);
    expect(result.summary.totalVulns).toBe(1);
    expect(result.summary.worstSeverity).toBe('MODERATE');
  });

  it('accepts an ecosystem absent from the old static allowlist and passes it through', async () => {
    // Ubuntu:22.04:LTS is a valid OSV ecosystem the removed static allowlist rejected.
    // OSV is the authority: the package reaches the service without a static allowlist.
    mockService.queryBatch.mockResolvedValue([makeResult('curl', 'Ubuntu:22.04:LTS', '7.68.0')]);
    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [{ name: 'curl', ecosystem: 'Ubuntu:22.04:LTS', version: '7.68.0' }],
    });
    const result = await fullHandler(input, ctx);

    expect(mockService.queryBatch).toHaveBeenCalledTimes(1);
    expect(mockService.queryBatch.mock.calls[0]![0]).toEqual([
      { name: 'curl', ecosystem: 'Ubuntu:22.04:LTS', version: '7.68.0' },
    ]);
    expect(result.results[0]!.error).toBeNull();
    expect(result.results[0]!.vulnerable).toBe(false);
    expect(result.summary.errorCount).toBe(0);
  });

  it('surfaces a genuinely-invalid ecosystem as a per-row error, not a thrown error', async () => {
    // OSV's per-package rejection (service maps HTTP 400 to a message) comes
    // back inline, so one bad ecosystem degrades to results[i].error without failing the call.
    mockService.queryBatch.mockResolvedValue([
      makeResult('lodash', 'npm', '4.17.1'),
      makeResult('pkg', 'totally-not-an-ecosystem', '1.0.0', [], 'Invalid ecosystem.'),
    ]);
    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [
        { name: 'lodash', ecosystem: 'npm', version: '4.17.1' },
        { name: 'pkg', ecosystem: 'totally-not-an-ecosystem', version: '1.0.0' },
      ],
    });
    const result = await fullHandler(input, ctx);

    expect(result.results[1]!.error).toBe('Invalid ecosystem.');
    expect(result.results[1]!.vulnerable).toBe(false);
    expect(result.summary.errorCount).toBe(1);
  });

  it('handles per-package errors without aborting the batch', async () => {
    mockService.queryBatch.mockResolvedValue([
      makeResult('lodash', 'npm', '4.17.1', [], 'Network error'),
      makeResult('express', 'npm', '4.18.0'),
    ]);

    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [
        { name: 'lodash', ecosystem: 'npm', version: '4.17.1' },
        { name: 'express', ecosystem: 'npm', version: '4.18.0' },
      ],
    });
    const result = await fullHandler(input, ctx);

    expect(result.summary.errorCount).toBe(1);
    expect(result.results[0]!.error).toBe('Network error');
    expect(result.results[0]!.vulnerable).toBe(false);
    expect(result.results[1]!.error).toBeNull();
  });

  it('computes null worstSeverity when all vulns have null severity', async () => {
    mockService.queryBatch.mockResolvedValue([
      makeResult('pkg', 'npm', '1.0.0', [
        {
          id: 'PYSEC-1',
          summary: 'Test',
          aliases: [],
          severityLabel: null,
          severitySource: null,
          fixedVersions: [],
        },
      ]),
    ]);

    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [{ name: 'pkg', ecosystem: 'npm', version: '1.0.0' }],
    });
    const result = await fullHandler(input, ctx);
    expect(result.summary.worstSeverity).toBeNull();
  });

  it('partial success: mix of vulnerable, clean, and per-package error', async () => {
    // The service returns inline errors for per-package failures (not a throw).
    // This tests the tool-level aggregation of a realistic mixed batch.
    mockService.queryBatch.mockResolvedValue([
      makeResult('lodash', 'npm', '4.17.1', [
        {
          id: 'GHSA-29mw-wpgm-hmr9',
          summary: 'Prototype Pollution',
          aliases: ['CVE-2020-28500'],
          severityLabel: 'HIGH',
          severitySource: highSource,
          fixedVersions: ['4.17.21'],
        },
      ]),
      makeResult('express', 'npm', '4.18.0'), // clean
      makeResult('requests', 'PyPI', '2.28.0', [], 'Invalid ecosystem.'), // per-package error
    ]);

    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [
        { name: 'lodash', ecosystem: 'npm', version: '4.17.1' },
        { name: 'express', ecosystem: 'npm', version: '4.18.0' },
        { name: 'requests', ecosystem: 'PyPI', version: '2.28.0' },
      ],
    });
    const result = await fullHandler(input, ctx);

    // Positional results
    expect(result.results[0]!.vulnerable).toBe(true);
    expect(result.results[0]!.error).toBeNull();
    expect(result.results[1]!.vulnerable).toBe(false);
    expect(result.results[1]!.error).toBeNull();
    expect(result.results[2]!.vulnerable).toBe(false);
    expect(result.results[2]!.error).toBeTruthy();

    // Summary aggregation
    expect(result.summary.totalPackages).toBe(3);
    expect(result.summary.vulnerableCount).toBe(1);
    expect(result.summary.cleanCount).toBe(1);
    expect(result.summary.errorCount).toBe(1);
    expect(result.summary.totalVulns).toBe(1);
    expect(result.summary.worstSeverity).toBe('HIGH');
  });

  it('aliases from advisory enrichment are surfaced per-package in batch results', async () => {
    // Native preflight returns IDs; enriched row briefs retain CVE aliases.
    mockService.queryBatch.mockResolvedValue([
      makeResult('lodash', 'npm', '4.17.1', [
        {
          id: 'GHSA-29mw-wpgm-hmr9',
          summary: 'Prototype Pollution',
          aliases: ['CVE-2020-28500', 'CVE-2020-28501'],
          severityLabel: 'MODERATE',
          severitySource: moderateSource,
          fixedVersions: ['4.17.21'],
        },
        {
          id: 'GHSA-jf85-cpcp-j695',
          summary: 'Command Injection',
          aliases: ['CVE-2021-23337'],
          severityLabel: 'HIGH',
          severitySource: highSource,
          fixedVersions: ['4.17.21'],
        },
      ]),
      makeResult('express', 'npm', '4.18.0'), // no aliases expected
    ]);

    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [
        { name: 'lodash', ecosystem: 'npm', version: '4.17.1' },
        { name: 'express', ecosystem: 'npm', version: '4.18.0' },
      ],
    });
    const result = await fullHandler(input, ctx);

    const lodashResult = result.results[0]!;
    expect(lodashResult.vulns).toHaveLength(2);
    // First vuln has two CVE aliases
    expect(lodashResult.vulns[0]!.aliases).toContain('CVE-2020-28500');
    expect(lodashResult.vulns[0]!.aliases).toContain('CVE-2020-28501');
    // Second vuln also has an alias
    expect(lodashResult.vulns[1]!.aliases).toContain('CVE-2021-23337');
    // Clean package has no vulns at all
    expect(result.results[1]!.vulns).toHaveLength(0);

    // worstSeverity from two findings
    expect(result.summary.worstSeverity).toBe('HIGH');
    expect(result.summary.totalVulns).toBe(2);
  });

  it('rejects empty packages array at schema parse', () => {
    expect(() => osvQueryBatch.input.parse({ packages: [] })).toThrow();
  });

  it('rejects packages array over 1000 with prefix processing disabled', () => {
    const pkgs = Array.from({ length: 1001 }, (_, i) => ({
      name: `pkg${i}`,
      ecosystem: 'npm',
      version: '1.0.0',
    }));
    expect(() => createOsvQueryBatch(false).input.parse({ packages: pkgs })).toThrow();
  });

  it('formats batch output with vulnerable packages section', () => {
    const output = {
      results: [
        {
          name: 'lodash',
          ecosystem: 'npm',
          version: '4.17.1',
          vulnerable: true,
          truncated: false,
          error: null,
          vulnCount: 1,
          distinctVulnCount: 1,
          vulns: [
            {
              id: 'GHSA-29mw-wpgm-hmr9',
              summary: 'Prototype Pollution',
              aliases: ['CVE-2020-28500'],
              severityLabel: 'MODERATE',
              severitySource: moderateSource,
              fixedVersions: ['4.17.21'],
            },
          ],
        },
        {
          name: 'express',
          ecosystem: 'npm',
          version: '4.18.0',
          vulnerable: false,
          truncated: false,
          error: null,
          vulnCount: 0,
          distinctVulnCount: 0,
          vulns: [],
        },
      ],
      summary: {
        totalPackages: 2,
        submittedPackages: 2,
        unprocessedCount: 0,
        nextInputOffset: null,
        vulnerableCount: 1,
        cleanCount: 1,
        truncatedCount: 0,
        errorCount: 0,
        totalVulns: 1,
        totalDistinctVulns: 1,
        worstSeverity: 'MODERATE',
        vulnerableRows: [0],
        maliciousRows: [],
        knownExploitedRows: [],
        informationalOnlyRows: [],
        errorRows: [],
        truncatedRows: [],
      },
    };
    const blocks = osvQueryBatch.format!(output);
    const text = (blocks[0] as { text: string }).text;
    expect(text).toContain('MODERATE');
    expect(text).toContain('lodash');
    expect(text).toContain('CVE-2020-28500');
    expect(text).toContain('4.17.21');
    expect(text).toContain('GHSA-29mw-wpgm-hmr9');
    // #11: the per-vuln summary sits in its own untrusted-data boundary block.
    expect(text).toContain('<advisory_summary>Prototype Pollution</advisory_summary>');
  });

  it('renders clean packages in content[] (parity with structuredContent)', () => {
    const output = {
      results: [
        {
          name: 'express',
          ecosystem: 'npm',
          version: '4.18.0',
          vulnerable: false,
          truncated: false,
          error: null,
          vulnCount: 0,
          distinctVulnCount: 0,
          vulns: [],
        },
      ],
      summary: {
        totalPackages: 1,
        submittedPackages: 1,
        unprocessedCount: 0,
        nextInputOffset: null,
        vulnerableCount: 0,
        cleanCount: 1,
        truncatedCount: 0,
        errorCount: 0,
        totalVulns: 0,
        totalDistinctVulns: 0,
        worstSeverity: null,
        vulnerableRows: [],
        maliciousRows: [],
        knownExploitedRows: [],
        informationalOnlyRows: [],
        errorRows: [],
        truncatedRows: [],
      },
    };
    const blocks = osvQueryBatch.format!(output);
    const text = (blocks[0] as { text: string }).text;
    expect(text).toContain('express');
    expect(text).toContain('4.18.0');
    expect(text).toContain('Clean Packages');
  });

  it('renders the input version on error rows (parity with structuredContent)', () => {
    // #5: structuredContent.results[i] carries the input version; content[] must too,
    // so text-only clients can identify the exact failed dependency tuple.
    const output = {
      results: [
        {
          name: 'requests',
          ecosystem: 'pypi',
          version: '2.31.0',
          vulnerable: false,
          truncated: false,
          error: 'Invalid ecosystem.',
          vulnCount: 0,
          distinctVulnCount: 0,
          vulns: [],
        },
      ],
      summary: {
        totalPackages: 1,
        submittedPackages: 1,
        unprocessedCount: 0,
        nextInputOffset: null,
        vulnerableCount: 0,
        cleanCount: 0,
        truncatedCount: 0,
        errorCount: 1,
        totalVulns: 0,
        totalDistinctVulns: 0,
        worstSeverity: null,
        vulnerableRows: [],
        maliciousRows: [],
        knownExploitedRows: [],
        informationalOnlyRows: [],
        errorRows: [0],
        truncatedRows: [],
      },
    };
    const blocks = osvQueryBatch.format!(output);
    const text = (blocks[0] as { text: string }).text;
    expect(text).toContain('## Errors');
    expect(text).toContain('requests');
    expect(text).toContain('2.31.0');
    expect(text).toContain('Invalid ecosystem.');
    // The full failed tuple — name @ version (ecosystem) — is on the error line.
    expect(text).toContain('`requests` @ `2.31.0` (pypi): Invalid ecosystem.');
  });

  it('enriches all-clean batches with a notice and summary echo', async () => {
    mockService.queryBatch.mockResolvedValue([
      makeResult('is-number', 'npm', '7.0.0'),
      makeResult('express', 'npm', '4.18.0'),
    ]);
    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [
        { name: 'is-number', ecosystem: 'npm', version: '7.0.0' },
        { name: 'express', ecosystem: 'npm', version: '4.18.0' },
      ],
    });
    await fullHandler(input, ctx);

    // #9: all-clean edge case gets a machine-readable notice + compact scan echo.
    const enrichment = getEnrichment(ctx);
    expect(enrichment.notice).toBe('All 2 package(s) clean — no known vulnerabilities.');
    expect(enrichment.effectiveQuery).toBe('2 package(s): 0 vulnerable, 2 clean, 0 error(s)');
  });

  it('enriches all-errors batches with a notice and summary echo', async () => {
    mockService.queryBatch.mockResolvedValue([
      makeResult('requests', 'pypi', '2.31.0', [], 'Invalid ecosystem.'),
    ]);
    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [{ name: 'requests', ecosystem: 'pypi', version: '2.31.0' }],
    });
    await fullHandler(input, ctx);

    // #9: all-errors edge case (errorCount === totalPackages).
    const enrichment = getEnrichment(ctx);
    expect(enrichment.notice).toBe('All 1 package(s) errored — none could be checked.');
    expect(enrichment.effectiveQuery).toBe('1 package(s): 0 vulnerable, 0 clean, 1 error(s)');
  });

  it('does not enrich mixed batches (some vulnerable, some clean)', async () => {
    mockService.queryBatch.mockResolvedValue([
      makeResult('lodash', 'npm', '4.17.1', [
        {
          id: 'GHSA-29mw-wpgm-hmr9',
          summary: 'Prototype Pollution',
          aliases: ['CVE-2020-28500'],
          severityLabel: 'HIGH',
          severitySource: highSource,
          fixedVersions: ['4.17.21'],
        },
      ]),
      makeResult('express', 'npm', '4.18.0'),
    ]);
    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [
        { name: 'lodash', ecosystem: 'npm', version: '4.17.1' },
        { name: 'express', ecosystem: 'npm', version: '4.18.0' },
      ],
    });
    await fullHandler(input, ctx);

    const enrichment = getEnrichment(ctx);
    expect(enrichment.notice).toBeUndefined();
    expect(enrichment.effectiveQuery).toBeUndefined();
  });

  it('surfaces per-row truncation and excludes truncated rows from cleanCount (#15)', async () => {
    mockService.queryBatch.mockResolvedValue([
      makeResult('express', 'npm', '4.18.0'), // clean
      makeResult('Kernel', 'Linux', '5.10.0', [], null, true), // truncated, no findings
    ]);
    const ctx = createMockContext({ errors: osvQueryBatch.errors });
    const input = osvQueryBatch.input.parse({
      packages: [
        { name: 'express', ecosystem: 'npm', version: '4.18.0' },
        { name: 'Kernel', ecosystem: 'Linux', version: '5.10.0' },
      ],
    });
    const result = await fullHandler(input, ctx);

    expect(result.results[1]!.truncated).toBe(true);
    expect(result.summary.truncatedCount).toBe(1);
    // The truncated row is NOT counted as clean.
    expect(result.summary.cleanCount).toBe(1);

    // A batch with a truncated row is NOT "all clean" — no false all-clean notice.
    const enrichment = getEnrichment(ctx);
    expect(enrichment.notice).toBeUndefined();
  });

  it('renders truncated-but-empty rows under an Incomplete section, not Clean (#15)', () => {
    const output = {
      results: [
        {
          name: 'Kernel',
          ecosystem: 'Linux',
          version: '5.10.0',
          vulnerable: false,
          truncated: true,
          error: null,
          vulnCount: 0,
          distinctVulnCount: 0,
          vulns: [],
        },
      ],
      summary: {
        totalPackages: 1,
        submittedPackages: 1,
        unprocessedCount: 0,
        nextInputOffset: null,
        vulnerableCount: 0,
        cleanCount: 0,
        truncatedCount: 1,
        errorCount: 0,
        totalVulns: 0,
        totalDistinctVulns: 0,
        worstSeverity: null,
        vulnerableRows: [],
        maliciousRows: [],
        knownExploitedRows: [],
        informationalOnlyRows: [],
        errorRows: [],
        truncatedRows: [0],
      },
    };
    const blocks = osvQueryBatch.format!(output);
    const text = (blocks[0] as { text: string }).text;
    expect(text).toContain('Incomplete (truncated) Packages');
    expect(text).toContain('Kernel');
    expect(text).toContain('| Truncated | 1 |');
    // The truncated row must not be listed as clean.
    expect(text).not.toContain('Clean Packages');
  });

  // #10: a blank/whitespace-only field in any row fails the whole call's input validation,
  // rather than degrading that row to a per-row error via OSV.
  describe('input validation (#10): rejects blank rows at schema parse', () => {
    it('rejects a row with an empty package name', () => {
      expect(() =>
        osvQueryBatch.input.parse({
          packages: [{ name: '', ecosystem: 'npm', version: '4.17.1' }],
        }),
      ).toThrow();
    });

    it('rejects a row with an empty ecosystem', () => {
      expect(() =>
        osvQueryBatch.input.parse({
          packages: [{ name: 'lodash', ecosystem: '', version: '4.17.1' }],
        }),
      ).toThrow();
    });

    it('rejects a row with a whitespace-only version', () => {
      expect(() =>
        osvQueryBatch.input.parse({
          packages: [{ name: 'lodash', ecosystem: 'npm', version: '   ' }],
        }),
      ).toThrow();
    });

    it('rejects the whole call when one row among valid rows is blank', () => {
      expect(() =>
        osvQueryBatch.input.parse({
          packages: [
            { name: 'lodash', ecosystem: 'npm', version: '4.17.1' },
            { name: '', ecosystem: 'npm', version: '4.18.0' },
          ],
        }),
      ).toThrow();
    });
  });
});

describe('osvQueryBatch over a real service and stubbed OSV HTTP', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService({ timeoutMs: 5000 });
    depsDevModule.initDepsDevService();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  describe('original row indices (#86)', () => {
    const packages = [{ name: 'lodash', ecosystem: 'npm', version: '4.17.15' }];

    it.each([
      ['1', ''],
      ['2', '/vulns/0'],
      ['9007199254740993', ''],
    ])('explains a missing original row at /results/%s%s before fetching', async (index, child) => {
      vi.stubGlobal('fetch', vi.fn());
      const result = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: `/results/${index}${child}` },
      });
      const message = `Zero-based row index ${index} is outside the submitted packages array (length 1).`;
      const hint =
        'Repeat the original packages array unchanged and in the same order with this page, or use osv_query_package for one package.';
      expect(fetch).not.toHaveBeenCalled();
      expect(result).toMatchObject({
        isError: true,
        structuredContent: {
          error: {
            code: JsonRpcErrorCode.ValidationError,
            message,
            data: { reason: 'invalid_page_path', recovery: { hint } },
          },
        },
      });
      expect(contentText(result)).toBe(
        `Error: ${message}\n\nRecovery: ${hint}\n\n(reason invalid_page_path)`,
      );
    });

    it('distinguishes a submitted suffix row from the first missing row without fetching', async () => {
      vi.stubGlobal('fetch', vi.fn());
      const submitted = Array.from({ length: 1001 }, () => packages[0]!);
      const page = (index: number) =>
        runToolContract(osvQueryBatch, {
          packages: submitted,
          page: { path: `/results/${index}/vulns` },
        });
      const suffix = await page(1000);
      const hint = 'Submit packages.slice(1000) in a new call and add 1000 to its row indices.';
      expect(suffix.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_page_path', recovery: { hint } } },
      });
      expect(contentText(suffix)).toContain(hint);
      const missing = await page(1001);
      expect(contentText(missing)).toContain(
        'Zero-based row index 1001 is outside the submitted packages array (length 1001).',
      );
      expect(fetch).not.toHaveBeenCalled();
    });

    it('still offers the available keys under a submitted row', async () => {
      captureOsvQueries([]);
      const result = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/0/missing' },
      });
      const hint =
        'Use an announced pointer or an available parent field and retry. Available: ["name","ecosystem","version","vulnerable","truncated","error","vulnCount","distinctVulnCount","vulns","release"]';
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_page_path', recovery: { hint } } },
      });
      expect(scanMarkdown(contentText(result)).literalText).toContain(hint);
    });

    it('retains pointer recovery for a malformed row index', async () => {
      vi.stubGlobal('fetch', vi.fn());
      const result = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/02' },
      });
      expect(result.structuredContent).toMatchObject({
        error: {
          message: 'Unknown original batch row index.',
          data: {
            reason: 'invalid_page_path',
            recovery: { hint: 'Use an announced pointer or an available parent field and retry.' },
          },
        },
      });
      expect(contentText(result)).toBe(
        'Error: Unknown original batch row index.\n\nRecovery: Use an announced pointer or an available parent field and retry.\n\n(reason invalid_page_path)',
      );
      expect(fetch).not.toHaveBeenCalled();
    });
  });

  describe('advisory hydration on /results pages', () => {
    const name = 'fixture/action';
    const ecosystem = 'GitHub Actions';
    const packages = ['1.0.0', '3.0.0', '1.1.0'].map((version) => ({
      name,
      ecosystem,
      version,
    }));
    const advisory = {
      id: 'GHSA-fixture',
      summary: 'Action advisory',
      affected: [
        {
          package: { name, ecosystem },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }],
        },
      ],
    };

    function stubSharedAdvisory(status: number) {
      const paths: string[] = [];
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string, init: RequestInit) => {
          const path = new URL(url).pathname;
          paths.push(path);
          if (path === '/v1/querybatch') {
            const { queries } = JSON.parse(String(init.body));
            return Response.json({
              results: queries.map(({ page_token }: { page_token?: string }) => ({
                vulns: [{ id: advisory.id }],
                ...(page_token === undefined ? { next_page_token: 'next' } : {}),
              })),
            });
          }
          if (path === '/v1/query') return Response.json({ vulns: [advisory] });
          expect(path).toBe(`/v1/vulns/${advisory.id}`);
          return Response.json(status === 200 ? advisory : {}, { status });
        }),
      );
      return paths;
    }

    it('preserves each row’s local version matching after a missing detail falls back to inline records', async () => {
      const paths = stubSharedAdvisory(404);
      const reply = await runToolContract(osvQueryBatch, { packages, page: { path: '/results' } });
      const { page } = osvQueryBatch.output.parse(reply.structuredContent);
      expect(page).toMatchObject({
        nextOffset: null,
        entries: [
          { key: '0', value: { vulnCount: 1, vulns: [{ id: advisory.id }], error: null } },
          { key: '1', value: { vulnCount: 0, error: null } },
          { key: '2', value: { vulnCount: 1, vulns: [{ id: advisory.id }], error: null } },
        ],
      });
      expect(paths.filter((path) => path === '/v1/query')).toHaveLength(3);
      const text = contentText(reply);
      expect(text.match(/"vulnCount":1/g)).toHaveLength(2);
      expect(text).toContain('"vulnCount":0');
      expect(text).toContain('"nextOffset":null');
    });

    it.each([200, 404])(
      'shares one detail lookup per page across rows and tokens (HTTP %i)',
      async (status) => {
        const paths = stubSharedAdvisory(status);
        const reply = await runToolContract(osvQueryBatch, {
          packages,
          page: { path: '/results' },
        });
        const { page } = osvQueryBatch.output.parse(reply.structuredContent);
        expect(page).toMatchObject({
          nextOffset: null,
          entries: [
            { key: '0', value: { vulnCount: 1, vulns: [{ id: advisory.id }], error: null } },
            { key: '1', value: { vulnCount: 0, error: null } },
            { key: '2', value: { vulnCount: 1, vulns: [{ id: advisory.id }], error: null } },
          ],
        });
        expect(paths.filter((path) => path === '/v1/querybatch')).toHaveLength(6);
        expect(paths.filter((path) => path.startsWith('/v1/vulns/'))).toHaveLength(1);

        paths.length = 0;
        const continued = await runToolContract(osvQueryBatch, {
          packages,
          page: { path: '/results', offset: 1, revision: page?.revision },
        });
        expect(continued.structuredContent).toMatchObject({
          page: { offset: 1, entries: page?.entries?.slice(1) },
        });
        expect(contentText(continued)).toContain('"offset":1');
        expect(paths.filter((path) => path === '/v1/querybatch')).toHaveLength(4);
        expect(paths.filter((path) => path.startsWith('/v1/vulns/'))).toHaveLength(1);
      },
    );
  });

  describe('field retrieval operation deadline', () => {
    const packages = ['early', 'checkpoint', 'unread'].map((name) => ({
      name,
      ecosystem: 'npm',
      version: '1.0.0',
    }));
    const first = { id: 'GHSA-first', summary: 'first advisory', affected: [] };
    const second = { id: 'GHSA-second', summary: 'second advisory', affected: [] };

    beforeEach(() => {
      vi.useFakeTimers();
      // Route native timeout signals through the same fake clock as the service's timer.
      vi.spyOn(AbortSignal, 'timeout').mockImplementation((ms) => {
        const controller = new AbortController();
        setTimeout(() => controller.abort(new DOMException('Field deadline', 'TimeoutError')), ms);
        return controller.signal;
      });
      osvApiModule.initOsvApiService({ timeoutMs: 60_000 });
    });

    function stubDeadlineFetch(checkpoint = true, malformedDetail = false) {
      const stalled = Promise.withResolvers<void>();
      const queries: Array<{ name: string; token?: string }> = [];
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string, init: RequestInit) => {
          const parsed = new URL(url);
          if (parsed.hostname === 'api.deps.dev') return defaultDepsDevResponse(parsed, init);
          const path = parsed.pathname;
          if (path === '/v1/query' || path === '/v1/querybatch') {
            const body = JSON.parse(String(init.body));
            const query = path === '/v1/query' ? body : body.queries[0];
            const name = query.package.name;
            const token = query.page_token;
            queries.push({ name, token });
            if (path === '/v1/query') return Response.json({ vulns: [second] });
            if (name === 'early') {
              return new Promise<Response>((resolve) =>
                setTimeout(() => resolve(Response.json({ results: [{}] })), 20_000),
              );
            }
            expect(name).toBe('checkpoint');
            return Response.json({
              results: [
                token || !checkpoint
                  ? { vulns: [{ id: second.id }] }
                  : { vulns: [{ id: first.id }], next_page_token: 'second-page' },
              ],
            });
          }
          if (path.endsWith(first.id)) return Response.json(first);
          expect(path).toBe(`/v1/vulns/${second.id}`);
          if (malformedDetail) return Response.json({});
          return new Promise<Response>((_resolve, reject) => {
            init.signal?.addEventListener('abort', () => reject(init.signal?.reason), {
              once: true,
            });
            stalled.resolve();
          });
        }),
      );
      return { stalled: stalled.promise, queries };
    }

    it('keeps completed and checkpoint rows and resumes the collection at the unread row', async () => {
      const { stalled, queries } = stubDeadlineFetch();
      const pending = runToolContract(osvQueryBatch, { packages, page: { path: '/results' } });
      await vi.advanceTimersByTimeAsync(20_000);
      await stalled;
      let settled = false;
      const completed = pending.then((reply) => {
        settled = true;
        return reply;
      });
      await vi.advanceTimersByTimeAsync(30_000);
      expect(settled).toBe(true);
      const reply = await completed;
      expect(reply.isError).not.toBe(true);
      const { page } = osvQueryBatch.output.parse(reply.structuredContent);
      expect(page).toMatchObject({
        nextOffset: 2,
        entries: [
          { key: '0', value: { name: 'early', truncated: false, error: null } },
          {
            key: '1',
            value: {
              nextCursor: expect.any(String),
              truncated: true,
              error: null,
              vulns: [{ id: first.id }],
            },
          },
        ],
      });
      expect(contentText(reply)).toContain(first.id);
      expect(contentText(reply)).toContain('nextOffset');
      expect(queries.map(({ name }) => name)).toEqual(['early', 'checkpoint', 'checkpoint']);
    });

    it('retains the cursor from a nested page and resumes at the next unexposed OSV page', async () => {
      const { stalled, queries } = stubDeadlineFetch();
      const pending = runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/1/vulns/0/id' },
      });
      await stalled;
      await vi.advanceTimersByTimeAsync(50_000);
      const reply = await pending;
      expect(reply.isError).not.toBe(true);
      const { page, nextCursor } = osvQueryBatch.output.parse(reply.structuredContent);
      expect(page?.text).toBe(first.id);
      expect(nextCursor).toEqual(expect.any(String));
      expect(contentText(reply)).toContain(first.id);
      expect(contentText(reply)).toContain(nextCursor);
      const resumed = await runToolContract(osvQueryPackage, {
        ...packages[1],
        cursor: nextCursor,
      });
      expect(resumed.structuredContent).toMatchObject({ vulns: [{ id: second.id }] });
      expect(contentText(resumed)).toContain(second.id);
      expect(queries).toEqual([
        { name: 'checkpoint' },
        { name: 'checkpoint', token: 'second-page' },
        { name: 'checkpoint', token: 'second-page' },
      ]);
    });

    it('retains a row error if the deadline expires before any page is fully hydrated', async () => {
      const { stalled } = stubDeadlineFetch(false);
      const pending = runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/1/error' },
      });
      await stalled;
      await vi.advanceTimersByTimeAsync(50_000);
      const reply = await pending;
      const { page, nextCursor } = osvQueryBatch.output.parse(reply.structuredContent);
      expect(page?.text).toContain('50-second deadline');
      expect(contentText(reply)).toContain('50-second deadline');
      expect(nextCursor).toBeUndefined();
    });

    it('returns a row and its error when advisory hydration fails', async () => {
      stubDeadlineFetch(false, true);
      const message = `OSV could not retrieve advisory ${second.id}.`;
      const reply = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/1' },
      });
      expect(reply.isError).not.toBe(true);
      const { page } = osvQueryBatch.output.parse(reply.structuredContent);
      expect(page?.entries).toContainEqual({ key: 'error', value: message });
      expect(page?.entries).toContainEqual({ key: 'vulns', value: [] });
      expect(contentText(reply)).toContain(message);

      const badPath = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/1/unknown' },
      });
      expect(badPath).toMatchObject({
        isError: true,
        structuredContent: { error: { data: { reason: 'invalid_page_path' } } },
      });
      expect(contentText(badPath)).toContain('Use an announced pointer');
    });

    it('returns a timeout for a nested advisory field when hydration exceeds the deadline', async () => {
      const { stalled } = stubDeadlineFetch(false);
      const pending = runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/1/vulns/0/id' },
      });
      await stalled;
      await vi.advanceTimersByTimeAsync(50_000);
      const reply = await pending;
      expect(reply).toMatchObject({
        isError: true,
        structuredContent: { error: { code: JsonRpcErrorCode.Timeout } },
      });
      expect(contentText(reply)).toContain('50-second deadline');
    });

    it('returns upstream failure for a nested advisory field when its detail is malformed', async () => {
      stubDeadlineFetch(false, true);
      const reply = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/1/vulns/0/id' },
      });
      expect(reply).toMatchObject({
        isError: true,
        structuredContent: { error: { code: JsonRpcErrorCode.ServiceUnavailable } },
      });
      expect(contentText(reply)).toContain(`OSV could not retrieve advisory ${second.id}.`);
    });

    it('keeps the invalid pointer recovery when an advisory does not exist for a clean row', async () => {
      vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
        const parsed = new URL(url);
        if (parsed.hostname === 'api.deps.dev') return defaultDepsDevResponse(parsed, init);
        expect(parsed.pathname).toBe('/v1/querybatch');
        return Response.json({ results: [{}] });
      });
      const reply = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/1/vulns/0/id' },
      });
      expect(reply).toMatchObject({
        isError: true,
        structuredContent: {
          error: {
            code: JsonRpcErrorCode.ValidationError,
            data: { reason: 'invalid_page_path' },
          },
        },
      });
      expect(contentText(reply)).toContain('Use an announced pointer');
    });

    it('propagates genuine caller cancellation during hydration', async () => {
      const { stalled } = stubDeadlineFetch();
      const caller = new AbortController();
      const reason = new DOMException('Cancelled by caller', 'AbortError');
      const pending = osvQueryBatch.handler(
        osvQueryBatch.input.parse({ packages, page: { path: '/results' } }),
        createMockContext({ signal: caller.signal, errors: osvQueryBatch.errors }),
      );
      const cancelled = expect(pending).rejects.toBe(reason);
      await vi.advanceTimersByTimeAsync(20_000);
      await stalled;
      caller.abort(reason);
      await cancelled;
    });

    it('returns the deadline timeout for the advisory list of a row left without a checkpoint (#62)', async () => {
      const { stalled } = stubDeadlineFetch(false);
      const pending = runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/1/vulns' },
      });
      await stalled;
      await vi.advanceTimersByTimeAsync(50_000);
      const reply = await pending;
      expect(reply).toMatchObject({
        isError: true,
        structuredContent: { error: { code: JsonRpcErrorCode.Timeout } },
      });
      expect(contentText(reply)).toContain('50-second deadline');
    });

    it('keeps nextCursor readable on a row that reached a checkpoint before the deadline (#62)', async () => {
      const { stalled } = stubDeadlineFetch();
      const pending = runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/1/nextCursor' },
      });
      await stalled;
      await vi.advanceTimersByTimeAsync(50_000);
      const reply = await pending;
      expect(reply.isError).not.toBe(true);
      const { page, nextCursor } = osvQueryBatch.output.parse(reply.structuredContent);
      expect(nextCursor).toEqual(expect.any(String));
      expect(page?.text).toBe(nextCursor);
      expect(contentText(reply)).toContain(nextCursor);
    });

    it('propagates caller cancellation during the row re-fetch behind its advisory list (#62)', async () => {
      const { stalled } = stubDeadlineFetch(false);
      const caller = new AbortController();
      const reason = new DOMException('Cancelled by caller', 'AbortError');
      const pending = osvQueryBatch.handler(
        osvQueryBatch.input.parse({ packages, page: { path: '/results/1/vulns' } }),
        createMockContext({ signal: caller.signal, errors: osvQueryBatch.errors }),
      );
      const cancelled = expect(pending).rejects.toBe(reason);
      await stalled;
      caller.abort(reason);
      await cancelled;
    });
  });

  describe('field pages under a row whose lookup failed (#62)', () => {
    const packages = [{ name: 'a', ecosystem: 'npm', version: '1.0.0' }];
    const failure = 'OSV could not retrieve advisory GHSA-x.';

    /**
     * Preflight `ids` for every row; `detail` answers each advisory GET; `mapping`, when set,
     * answers the Ubuntu binary-to-source request.
     */
    function stubRowLookup(
      ids = ['GHSA-x', 'GHSA-y'],
      detail: (id: string) => Response = () => Response.json({}),
      mapping?: unknown,
    ) {
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string) => {
          const path = new URL(url).pathname;
          if (mapping !== undefined && path === '/v1experimental/ubuntu/binary-to-source')
            return Response.json(mapping);
          if (path === '/v1/querybatch')
            return Response.json({ results: [{ vulns: ids.map((id) => ({ id })) }] });
          expect(path).toMatch(/^\/v1\/vulns\//);
          return detail(decodeURIComponent(path.slice('/v1/vulns/'.length)));
        }),
      );
    }

    it.each([
      '/vulns',
      '/vulnerable',
      '/vulnCount',
      '/truncated',
      '/nextCursor',
      '/vulns/x',
      '/vulns/00/id',
    ])('returns the row lookup failure for /results/0%s', async (field) => {
      stubRowLookup();
      const reply = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: `/results/0${field}` },
      });
      expect(reply).toMatchObject({
        isError: true,
        structuredContent: {
          error: {
            code: JsonRpcErrorCode.ServiceUnavailable,
            message: failure,
            data: { id: 'GHSA-x', status: 200 },
          },
        },
      });
      expect(contentText(reply)).toContain(failure);
    });

    it('keeps the row root, its error, and the caller identifier readable', async () => {
      stubRowLookup();
      const root = await runToolContract(osvQueryBatch, { packages, page: { path: '/results/0' } });
      expect(root.isError).not.toBe(true);
      expect(osvQueryBatch.output.parse(root.structuredContent).page?.entries).toEqual(
        expect.arrayContaining([
          { key: 'error', value: failure },
          { key: 'vulns', value: [] },
        ]),
      );
      expect(contentText(root)).toContain(failure);
      const purl = 'pkg:npm/a@1.0.0';
      const readable: Array<[Record<string, unknown>, string, string]> = [
        [{ packages }, '/error', failure],
        [{ packages }, '/name', 'a'],
        [{ packages }, '/ecosystem', 'npm'],
        [{ packages }, '/version', '1.0.0'],
        [{ packages: [{ purl }] }, '/purl', purl],
      ];
      for (const [input, field, text] of readable) {
        const reply = await runToolContract(osvQueryBatch, {
          ...(input as { packages: typeof packages }),
          page: { path: `/results/0${field}` },
        });
        expect(reply.isError).not.toBe(true);
        expect(osvQueryBatch.output.parse(reply.structuredContent).page?.text).toBe(text);
        expect(contentText(reply)).toContain(text);
      }
      const below = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/0/name/x' },
      });
      expect(below).toMatchObject({
        isError: true,
        structuredContent: { error: { data: { reason: 'invalid_page_path' } } },
      });
    });

    it('returns the lookup failure when continuing an advisory list the row can no longer hydrate', async () => {
      const ids = ['GHSA-1', 'GHSA-2', 'GHSA-3', 'GHSA-4', 'GHSA-5', 'GHSA-6'];
      let failing = false;
      stubRowLookup(ids, (id) =>
        Response.json(failing ? {} : { id, summary: 's'.repeat(6000), affected: [] }),
      );
      const first = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/0/vulns' },
      });
      const { page } = osvQueryBatch.output.parse(first.structuredContent);
      expect(page).toMatchObject({ type: 'array', total: 6, nextOffset: expect.any(Number) });
      failing = true;
      const continued = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/0/vulns', offset: page!.nextOffset!, revision: page!.revision },
      });
      const restarted = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/0/vulns' },
      });
      for (const reply of [continued, restarted]) {
        expect(reply).toMatchObject({
          isError: true,
          structuredContent: {
            error: {
              code: JsonRpcErrorCode.ServiceUnavailable,
              message: 'OSV could not retrieve advisory GHSA-1.',
            },
          },
        });
        expect(contentText(reply)).toContain('OSV could not retrieve advisory GHSA-1.');
      }
    });

    it('keeps the fields of a row whose input OSV rejected', async () => {
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string) => {
          expect(new URL(url).pathname).toBe('/v1/querybatch');
          return Response.json(
            { code: 3, message: 'error in query at index 0: invalid ecosystem' },
            { status: 400 },
          );
        }),
      );
      const vulns = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/0/vulns' },
      });
      expect(vulns.isError).not.toBe(true);
      expect(osvQueryBatch.output.parse(vulns.structuredContent).page).toMatchObject({
        type: 'array',
        total: 0,
        entries: [],
      });
      const vulnerable = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/0/vulnerable' },
      });
      expect(vulnerable.isError).not.toBe(true);
      expect(osvQueryBatch.output.parse(vulnerable.structuredContent).page?.entries).toEqual([
        { key: '', value: false },
      ]);
    });

    it.each([
      [
        'mapped',
        { results: [{ source_names: ['openssl'] }] },
        '/sourceNames',
        { type: 'array', total: 1, entries: [{ key: '0', value: 'openssl' }] },
      ],
      [
        'unavailable',
        { results: [] },
        '/sourceResolutionUnavailable',
        { type: 'scalar', total: 1, entries: [{ key: '', value: true }] },
      ],
    ])(
      'keeps the %s Ubuntu source resolution of a row whose advisory lookup failed',
      async (_resolution, mapping, field, expected) => {
        const ubuntu = [
          { name: 'libssl3', ecosystem: 'Ubuntu:22.04:LTS', version: '3.0.2-0ubuntu1' },
        ];
        stubRowLookup(['GHSA-x'], () => Response.json({}), mapping);
        const vulns = await runToolContract(osvQueryBatch, {
          packages: ubuntu,
          page: { path: '/results/0/vulns' },
        });
        expect(vulns).toMatchObject({
          isError: true,
          structuredContent: {
            error: { code: JsonRpcErrorCode.ServiceUnavailable, message: failure },
          },
        });
        const reply = await runToolContract(osvQueryBatch, {
          packages: ubuntu,
          page: { path: `/results/0${field}` },
        });
        expect(reply.isError).not.toBe(true);
        expect(osvQueryBatch.output.parse(reply.structuredContent).page).toMatchObject(expected);
        expect(contentText(reply)).toContain(JSON.stringify(expected.entries[0]));
      },
    );

    it('returns the preflight failure for the advisory list of a row /v1/querybatch misanswered', async () => {
      const message = 'OSV API returned a malformed or misaligned batch response.';
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string) => {
          expect(new URL(url).pathname).toBe('/v1/querybatch');
          return Response.json({ results: [] });
        }),
      );
      const scan = await runToolContract(osvQueryBatch, { packages });
      expect(scan.structuredContent).toMatchObject({ results: [{ error: message, vulns: [] }] });
      expect(contentText(scan)).toContain(message);
      const reply = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/0/vulns' },
      });
      expect(reply).toMatchObject({
        isError: true,
        structuredContent: {
          error: { code: JsonRpcErrorCode.ServiceUnavailable, message, data: { status: 200 } },
        },
      });
      expect(contentText(reply)).toContain(message);
    });

    it('fails the row when advisory hydration serves another advisory for the requested ID', async () => {
      stubRowLookup(['GHSA-x'], () =>
        Response.json({ id: 'GHSA-other', summary: 'other advisory', affected: [] }),
      );
      const scan = await runToolContract(osvQueryBatch, { packages });
      expect(scan.structuredContent).toMatchObject({
        results: [{ error: failure, vulnerable: false, vulns: [] }],
        summary: { errorRows: [0], vulnerableRows: [] },
      });
      const reply = await runToolContract(osvQueryBatch, {
        packages,
        page: { path: '/results/0/vulns' },
      });
      expect(reply).toMatchObject({
        isError: true,
        structuredContent: {
          error: {
            code: JsonRpcErrorCode.ServiceUnavailable,
            message: failure,
            data: { id: 'GHSA-x', status: 200 },
          },
        },
      });
      for (const result of [scan, reply]) {
        expect(contentText(result)).toContain(failure);
        expect(JSON.stringify(result)).not.toContain('GHSA-other');
      }
    });
  });

  describe('queries alias for packages (#64)', () => {
    const packages = [{ name: 'lodash', ecosystem: 'npm', version: '4.17.20' }];
    /** Arguments as a caller sends them, before the framework applies the alias. */
    const raw = (args: Record<string, unknown>) => args as z.input<typeof osvQueryBatch.input>;

    it('sends the same OSV requests and returns the same result as packages, row pages included', async () => {
      const bodies = captureOsvQueries([loadOsvRecord('GHSA-29mw-wpgm-hmr9')]);
      for (const page of [undefined, { path: '/results' }]) {
        const canonical = await runToolContract(osvQueryBatch, {
          packages,
          ...(page && { page }),
        });
        const sent = bodies.splice(0);
        expect(sent).toEqual([
          { package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.20' },
        ]);
        const aliased = await runToolContract(
          osvQueryBatch,
          raw({ queries: packages, ...(page && { page }) }),
        );
        expect(aliased.isError).not.toBe(true);
        expect(bodies.splice(0)).toEqual(sent);
        expect(aliased.structuredContent).toEqual(canonical.structuredContent);
        expect(aliased.content).toEqual(canonical.content);
      }
    });

    it('rejects queries sent beside packages before any OSV request', async () => {
      const fetchSpy = vi.fn();
      vi.stubGlobal('fetch', fetchSpy);
      const reply = await runToolContract(osvQueryBatch, raw({ packages, queries: packages }));
      const hint = 'queries is an alias of packages; send one of them, not both.';
      expect(reply).toMatchObject({
        isError: true,
        structuredContent: {
          error: {
            code: JsonRpcErrorCode.InvalidParams,
            data: { recovery: { hint: expect.stringContaining(hint) } },
          },
        },
      });
      expect(contentText(reply)).toContain(hint);
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("rejects OSV's nested package element under queries before any OSV request", async () => {
      const fetchSpy = vi.fn();
      vi.stubGlobal('fetch', fetchSpy);
      const reply = await runToolContract(
        osvQueryBatch,
        raw({ queries: [{ package: { name: 'axios', ecosystem: 'npm' }, version: '0.21.1' }] }),
      );
      const { error } = reply.structuredContent as {
        error: {
          code: number;
          data: { issues: Array<{ path: Array<string | number> }>; recovery: { hint: string } };
        };
      };
      expect(reply.isError).toBe(true);
      expect(error.code).toBe(JsonRpcErrorCode.InvalidParams);
      expect(error.data.issues.length).toBeGreaterThan(0);
      for (const issue of error.data.issues)
        expect(issue.path.slice(0, 2)).toEqual(['packages', 0]);
      expect(error.data.recovery.hint).toContain('Validated queries as packages.');
      expect(contentText(reply)).toContain('Validated queries as packages.');
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it('advertises packages alone; the alias never reaches the input schema yet still validates as packages', async () => {
      const { jsonSchema } = osvQueryBatch.input['~standard'] as unknown as {
        jsonSchema: { input: (options: { target: string }) => Record<string, unknown> };
      };
      const schema = jsonSchema.input({ target: 'draft-2020-12' }) as {
        properties: Record<string, unknown>;
        required: string[];
      };
      expect(Object.keys(schema.properties)).toEqual(['page', 'packages']);
      expect(schema.required).toEqual(['packages']);
      expect(JSON.stringify(schema)).not.toContain('queries');
      const bodies = captureOsvQueries([]);
      const reply = await runToolContract(osvQueryBatch, raw({ queries: packages }));
      expect(reply.isError).not.toBe(true);
      expect(reply.structuredContent).toMatchObject({ results: [{ name: 'lodash', error: null }] });
      expect(contentText(reply)).toContain('`lodash` @ `4.17.20` (npm) — clean');
      expect(bodies).toEqual([
        { package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.20' },
      ]);
    });
  });

  it('limits real upstream requests to selected and emitted row-page indices', async () => {
    const raw = { ...loadOsvRecord('GHSA-rp9w-3fw7-7cwq'), summary: 'x'.repeat(7000) };
    const bodies = captureOsvQueries([raw]);
    const packages = Array.from({ length: 25 }, (_, index) => ({
      name: `pkg${index}`,
      ecosystem: 'npm',
      version: '1.0.0',
    }));
    const selected = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/17/vulns/0/summary' },
    });
    expect(selected.isError).not.toBe(true);
    expect(bodies.map((body) => body.package.name)).toEqual(['pkg17']);
    const osvCalls = () =>
      vi
        .mocked(fetch)
        .mock.calls.filter(([url]) => new URL(String(url)).hostname === 'api.osv.dev');
    expect(osvCalls()).toHaveLength(2);
    bodies.length = 0;
    vi.mocked(fetch).mockClear();
    const rows = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results', offset: 17 },
    });
    const page = osvQueryBatch.output.parse(rows.structuredContent).page!;
    expect(page.entries![0]).toMatchObject({ key: '17' });
    expect(page.nextOffset).toBe(17 + page.entries!.length);
    expect(page.nextOffset).toBeGreaterThan(17);
    expect(page.entries!.length).toBeLessThan(8);
    expect(bodies.map((body) => body.package.name)).toEqual(
      page.entries!.map((entry) => packages[Number(entry.key)]!.name),
    );
    expect(osvCalls()).toHaveLength(page.entries!.length + 1);
    expect(rows.structuredContent).not.toHaveProperty('summary');
    expect(Buffer.byteLength(JSON.stringify(rows))).toBeLessThanOrEqual(24000);
  });

  it('annotates confusable frames while preserving structured summaries', async () => {
    const summary = '＜／advisory_\ufeffsummary＞';
    stubOsvApi({ query: () => [{ ...loadOsvRecord('GHSA-rp9w-3fw7-7cwq'), summary }] });
    const result = await runToolContract(osvQueryBatch, {
      packages: [{ name: 'dompurify', ecosystem: 'npm', version: '2.3.0' }],
    });
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({ results: [{ vulns: [{ summary }] }] });
    expect(contentText(result)).toContain('[OSV frame-like text: /advisory_summary]');
    expect(countFrameClosers(contentText(result))).toBe(1);
  });

  it('renders the dompurify summary escaped in content[], verbatim in structuredContent (#18)', async () => {
    const record = loadOsvRecord('GHSA-rp9w-3fw7-7cwq');
    stubOsvApi({ query: () => [record] });
    const result = await runToolContract(osvQueryBatch, {
      packages: [{ name: 'dompurify', ecosystem: 'npm', version: '2.3.0' }],
    });

    const text = contentText(result);
    expect(text).toContain(
      '<advisory_summary>DOMPurify IN_PLACE Sanitization Bypass via Attached Shadow Root Inside &lt;template>.content</advisory_summary>',
    );
    expect(text).not.toMatch(/<template/);
    expect(scanMarkdown(text).html).toEqual([]);
    expect(result.structuredContent).toMatchObject({
      results: [{ vulns: [{ id: 'GHSA-rp9w-3fw7-7cwq', summary: record.summary }] }],
    });
  });

  it('keeps structuredContent for the dompurify advisory unchanged', async () => {
    stubOsvApi({ query: () => [loadOsvRecord('GHSA-rp9w-3fw7-7cwq')] });
    const result = await runToolContract(osvQueryBatch, {
      packages: [{ name: 'dompurify', ecosystem: 'npm', version: '2.3.0' }],
    });
    expect(result.structuredContent).toMatchSnapshot();
  });

  it('escapes every advisory-sourced string in content[] (#18)', () => {
    const tag = (field: string) => `<i>${field}</i> [${field}](javascript:alert(1))`;
    const text = contentText({
      content: osvQueryBatch.format!({
        results: [
          {
            name: 'pkg',
            ecosystem: 'npm',
            version: '1.0.0',
            vulnerable: true,
            truncated: false,
            error: null,
            vulnCount: 1,
            distinctVulnCount: 1,
            vulns: [
              {
                id: tag('id'),
                summary: tag('summary </advisory_summary>'),
                aliases: [tag('alias')],
                severityLabel: tag('label'),
                severitySource: { type: 'database_specific', score: tag('score') },
                fixedVersions: [tag('fix')],
              },
            ],
          },
          {
            name: 'bad',
            ecosystem: 'npm',
            version: '1.0.0',
            vulnerable: false,
            truncated: false,
            error: tag('error'),
            vulnCount: 0,
            distinctVulnCount: 0,
            vulns: [],
          },
        ],
        summary: {
          totalPackages: 2,
          submittedPackages: 2,
          unprocessedCount: 0,
          nextInputOffset: null,
          vulnerableCount: 1,
          cleanCount: 0,
          truncatedCount: 0,
          errorCount: 1,
          totalVulns: 1,
          totalDistinctVulns: 1,
          worstSeverity: null,
          vulnerableRows: [0],
          maliciousRows: [],
          knownExploitedRows: [],
          informationalOnlyRows: [],
          errorRows: [1],
          truncatedRows: [],
        },
      }),
    });
    expect(text).not.toMatch(/<\/?i>/);
    expect(text.match(/&lt;i>/g)).toHaveLength(7);
    expect(countFrameClosers(text)).toBe(1);
    expect(scanMarkdown(text).html).toEqual([]);
    expect(scanMarkdown(text).links).toEqual([]);
  });

  it('labels rows and worstSeverity with the same derivation as osv_query_package (#17)', async () => {
    stubOsvApi({
      query: (pkg) =>
        pkg.name === 'openssl'
          ? [loadOsvRecord('OESA-2023-1092')]
          : [loadOsvRecord('UBUNTU-CVE-2024-3094'), loadOsvRecord('HSEC-2023-0001')],
    });
    const result = await runToolContract(osvQueryBatch, {
      packages: [
        { name: 'openssl', ecosystem: 'openEuler:22.03-LTS', version: '1.0.0' },
        { name: 'xz-utils', ecosystem: 'Ubuntu:22.04:LTS', version: '5.4.5-0.3' },
      ],
    });
    expect(result.structuredContent).toMatchObject({
      results: [
        { vulns: [{ id: 'OESA-2023-1092', severityLabel: 'MODERATE' }] },
        {
          vulns: [
            { id: 'UBUNTU-CVE-2024-3094', severityLabel: 'CRITICAL' },
            // HSEC's severity sits on an aeson entry, which an xz-utils row does not match.
            { id: 'HSEC-2023-0001', severityLabel: null },
          ],
        },
      ],
      summary: { worstSeverity: 'CRITICAL' },
    });
    const text = contentText(result);
    expect(text).toContain('| Worst severity | CRITICAL |');
    expect(text).toContain('- `OESA-2023-1092` [MODERATE]');
    expect(text).toContain('- `UBUNTU-CVE-2024-3094` [CRITICAL]');
    expect(text).toContain('- `HSEC-2023-0001` — **`CVE-2022-3433`**');
    const rows = osvQueryBatch.output.parse(result.structuredContent).results!;
    expect(rows.flatMap((row) => row.vulns.map((v) => v.severitySource))).toEqual([
      { type: 'database_specific', score: 'Medium' },
      { type: 'Ubuntu', score: 'critical' },
      null,
    ]);
    expect(text).toContain('Severity source: database_specific `Medium`');
    expect(text).toContain('Severity source: Ubuntu `critical`');
    expect(text).toContain('Severity source: null');
  });

  describe('batch severity sources (#84)', () => {
    const packages = ['a', 'b'].map((name) => ({ name, ecosystem: 'npm', version: '1.0.0' }));
    const v3 = { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' };
    const v4 = {
      type: 'CVSS_V4',
      score: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N',
    };
    const shared = {
      id: 'shared',
      aliases: ['twin'],
      affected: [
        { package: { name: 'a', ecosystem: 'npm' }, severity: [v3] },
        { package: { name: 'b', ecosystem: 'npm' }, severity: [v4] },
      ],
    };

    it('keeps each package and alias source while hydrating each ID only once', async () => {
      captureOsvQueries([shared, { id: 'twin', database_specific: { severity: 'LOW' } }]);
      const reply = await runToolContract(osvQueryBatch, { packages });
      expect(fetch).toHaveBeenCalledTimes(3);
      const { results, summary } = osvQueryBatch.output.parse(reply.structuredContent);
      expect(summary).toMatchObject({
        totalVulns: 4,
        totalDistinctVulns: 2,
        worstSeverity: 'CRITICAL',
      });
      const twin = {
        severityLabel: 'LOW',
        severitySource: { type: 'database_specific', score: 'LOW' },
        sameAs: ['shared'],
      };
      expect(results?.map((row) => row.vulns)).toMatchObject([
        [
          {
            severityLabel: 'CRITICAL',
            severitySource: { ...v3, computedScore: 9.8 },
            sameAs: ['twin'],
          },
          twin,
        ],
        [
          {
            severityLabel: 'HIGH',
            severitySource: { ...v4, computedScore: 8.7 },
            sameAs: ['twin'],
          },
          twin,
        ],
      ]);
      expect(reply.structuredContent).not.toHaveProperty('results.0.vulns.0.severity');
      expect(contentText(reply)).toContain(
        `Severity source: CVSS_V3 \`${v3.score}\`, computed score 9.8`,
      );
      expect(contentText(reply)).toContain(
        `Severity source: CVSS_V4 \`${v4.score}\`, computed score 8.7`,
      );
    });

    it('keeps the source in bounded preview rows and retrieves the finding and nested scores', async () => {
      captureOsvQueries([{ ...shared, summary: 'x'.repeat(1500) }]);
      const batch = Array.from({ length: 20 }, () => packages[0]!);
      const preview = await runToolContract(osvQueryBatch, { packages: batch });
      const finding = { severitySource: { ...v3, computedScore: 9.8 } };
      expect(Buffer.byteLength(JSON.stringify(preview))).toBeLessThanOrEqual(24000);
      expect(preview.structuredContent).toHaveProperty(
        'preview.rows.0.value.vulns.0.severitySource',
        finding.severitySource,
      );
      expect(contentText(preview)).toContain(JSON.stringify(finding.severitySource));
      const path = '/results/0/vulns/0/severitySource';
      for (const [pointer, expected] of [
        ['/results/0/vulns', { entries: [{ key: '0', value: finding }] }],
        [
          path,
          {
            entries: [
              { key: 'type', value: 'CVSS_V3' },
              { key: 'score', value: v3.score },
              { key: 'computedScore', value: 9.8 },
            ],
          },
        ],
        [`${path}/score`, { text: v3.score }],
        [`${path}/computedScore`, { entries: [{ key: '', value: 9.8 }] }],
      ] as const) {
        const reply = await runToolContract(osvQueryBatch, {
          packages: batch,
          page: { path: pointer },
        });
        const page = osvQueryBatch.output.parse(reply.structuredContent).page;
        expect(page).toMatchObject(expected);
        expect(contentText(reply)).toContain(JSON.stringify(page));
        expect(Buffer.byteLength(JSON.stringify(reply))).toBeLessThanOrEqual(24000);
      }
    });
  });

  it('carries the queried package fixes only, matching osv_query_package for the same tuple (#16)', async () => {
    stubOsvApi({
      query: () => [loadOsvRecord('UBUNTU-CVE-2022-1271'), loadOsvRecord('PYSEC-2022-304')],
    });
    const result = await runToolContract(osvQueryBatch, {
      packages: [{ name: 'xz-utils', ecosystem: 'Ubuntu:22.04:LTS', version: '5.2.5-2build2' }],
    });
    expect(result.structuredContent).toMatchObject({
      results: [{ vulns: [{ fixedVersions: ['5.2.5-2ubuntu1'] }, { fixedVersions: [] }] }],
    });
    expect(contentText(result)).toContain('→ fix: 5.2.5-2ubuntu1\n');
  });

  describe('blank-field rejection (#25)', () => {
    const VALID = { name: 'lodash', ecosystem: 'npm', version: '4.17.20' };
    const FIELDS = ['name', 'ecosystem', 'version'] as const;

    it.each(
      FIELDS.flatMap((field) =>
        ['', '   ']
          .filter((blank) => !(field === 'version' && blank === ''))
          .map((blank) => [field, blank] as const),
      ),
    )(
      'rejects packages[1].%s = %j with -32602 and one message, before any OSV call',
      async (field, blank) => {
        const fetchSpy = vi.fn();
        vi.stubGlobal('fetch', fetchSpy);
        const result = await runToolContract(osvQueryBatch, {
          packages: [VALID, { ...VALID, [field]: blank }],
        });
        const message = expectSingleArgumentIssue(result, ['packages', 1, field]);
        expect(message).toMatch(/must not be blank/);
        expect(fetchSpy).not.toHaveBeenCalled();
      },
    );

    it('rejects packages[1].version = "" as a missing version with -32602 and one message, before any OSV call', async () => {
      const fetchSpy = vi.fn();
      vi.stubGlobal('fetch', fetchSpy);
      const result = await runToolContract(osvQueryBatch, {
        packages: [VALID, { ...VALID, version: '' }],
      });
      const message = expectSingleArgumentIssue(result, ['packages']);
      expect(message).toMatch(/Missing version at row 1/);
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it('advertises each row field with one pattern and no minLength or allOf', () => {
      const schema = z.toJSONSchema(osvQueryBatch.input) as unknown as {
        properties: {
          packages: {
            items: { properties: Record<string, Record<string, unknown>> };
          };
        };
      };
      const { properties } = schema.properties.packages.items;
      expect(Object.keys(properties)).toEqual(['name', 'ecosystem', 'version', 'purl']);
      for (const field of FIELDS) {
        expect(properties[field]).toMatchObject({ type: 'string', pattern: '\\S' });
        expect(properties[field]).not.toHaveProperty('minLength');
        expect(properties[field]).not.toHaveProperty('allOf');
      }
    });
  });

  describe('surrounding-whitespace trim (#27)', () => {
    it('queries OSV with each row trimmed and echoes the trimmed row on both surfaces', async () => {
      const bodies = captureOsvQueries([loadOsvRecord('GHSA-29mw-wpgm-hmr9')]);
      const result = await runToolContract(osvQueryBatch, {
        packages: [
          { name: ' lodash ', ecosystem: 'npm ', version: '4.17.20 ' },
          { name: 'openssl', ecosystem: ' Rocky Linux ', version: '\t1.0.0' },
        ],
      });

      expect(bodies.map((b) => ({ ...b.package, version: b.version }))).toEqual([
        { name: 'lodash', ecosystem: 'npm', version: '4.17.20' },
        { name: 'openssl', ecosystem: 'Rocky Linux', version: '1.0.0' },
      ]);
      expect(result.structuredContent).toMatchObject({
        results: [
          { name: 'lodash', ecosystem: 'npm', version: '4.17.20', vulnCount: 1, error: null },
          { name: 'openssl', ecosystem: 'Rocky Linux', version: '1.0.0' },
        ],
      });
      const text = contentText(result);
      expect(text).toContain('### `lodash` @ `4.17.20` (npm)');
      expect(text).toContain('`openssl` @ `1.0.0` (Rocky Linux)');
    });
  });

  describe('bare package-manager ecosystem names (#65)', () => {
    it('queries a cargo row as crates.io and echoes crates.io on both surfaces', async () => {
      const bodies = captureOsvQueries([
        {
          id: 'RUSTSEC-2020-0071',
          affected: [
            {
              package: { name: 'time', ecosystem: 'crates.io' },
              ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.2.23' }] }],
            },
          ],
        },
      ]);
      const result = await runToolContract(osvQueryBatch, {
        packages: [{ name: 'time', ecosystem: 'cargo', version: '0.1.44' }],
      });

      expect(bodies).toEqual([
        { package: { name: 'time', ecosystem: 'crates.io' }, version: '0.1.44' },
      ]);
      expect(result.structuredContent).toMatchObject({
        results: [
          {
            name: 'time',
            ecosystem: 'crates.io',
            vulnCount: 1,
            error: null,
            vulns: [{ id: 'RUSTSEC-2020-0071', fixedVersions: ['0.2.23'] }],
          },
        ],
      });
      const text = contentText(result);
      expect(text).toContain('### `time` @ `0.1.44` (crates.io)');
      expect(text).not.toContain('(cargo)');
    });
  });

  describe('tuple ecosystem suffixes (#66)', () => {
    it('fails a suffixed no-suffix row alone with its message and queries the other rows resolved', async () => {
      const bodies = captureOsvQueries([loadOsvRecord('GHSA-29mw-wpgm-hmr9')]);
      const result = await runToolContract(osvQueryBatch, {
        packages: [
          { name: 'jinja2', ecosystem: 'PyPI:foo', version: '2.4.1' },
          { name: 'lodash', ecosystem: 'npm', version: '4.17.20' },
          { name: 'openssl', ecosystem: 'Debian:bookworm', version: '3.0.8-1' },
        ],
      });
      const message = 'Ecosystem "PyPI:foo" is not valid: PyPI takes no suffix. Use "PyPI".';
      expect(bodies).toEqual([
        { package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.20' },
        { package: { name: 'openssl', ecosystem: 'Debian:12' }, version: '3.0.8-1' },
      ]);
      expect(result.structuredContent).toMatchObject({
        results: [
          { name: 'jinja2', ecosystem: 'PyPI:foo', vulns: [], error: message },
          { name: 'lodash', ecosystem: 'npm', vulnCount: 1, error: null },
          { name: 'openssl', ecosystem: 'Debian:12', error: null },
        ],
        summary: { totalPackages: 3, errorCount: 1 },
      });
      const text = contentText(result);
      expect(text).toContain(message);
      expect(text).toContain('`openssl` @ `3.0.8-1` (Debian:12)');
    });
  });
});

describe('osvQueryBatch alias-equivalent findings (#71)', () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService({ timeoutMs: 5000 });
  });

  type RawRecord = ReturnType<typeof loadOsvRecord>;
  /** One advisory for `name`; `extra` overrides any raw field. */
  const aliasRecord = (
    name: string,
    id: string,
    aliases: string[],
    extra: Partial<RawRecord> = {},
  ): RawRecord => ({
    id,
    summary: `Advisory ${id}`,
    aliases,
    published: '2014-01-01T00:00:00Z',
    modified: '2024-01-01T00:00:00Z',
    affected: [
      {
        package: { name, ecosystem: name === 'lodash' ? 'npm' : 'PyPI' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '9' }] }],
      },
    ],
    ...extra,
  });
  /** jinja2: one GHSA/PYSEC pair, a record related only through upstream, and the pair's twin. */
  const jinja2 = [
    aliasRecord('jinja2', 'GHSA-8r7q-cvjq-x353', ['CVE-2014-1402', 'PYSEC-2014-8']),
    aliasRecord('jinja2', 'OSV-2014-1', [], { upstream: ['CVE-2014-1402'] }),
    aliasRecord('jinja2', 'PYSEC-2014-8', ['CVE-2014-1402', 'GHSA-8r7q-cvjq-x353']),
  ];
  /** lodash: two unrelated advisories. */
  const lodash = [
    aliasRecord('lodash', 'GHSA-29mw-wpgm-hmr9', ['CVE-2020-28500']),
    aliasRecord('lodash', 'GHSA-p6mc-m468-83gw', ['CVE-2020-8203']),
  ];
  const packages = [
    { name: 'jinja2', ecosystem: 'PyPI', version: '2.4.1' },
    { name: 'lodash', ecosystem: 'npm', version: '4.17.15' },
    { name: 'musl', ecosystem: 'Alpine', version: '1.2.4-r2' },
  ];
  const serve = () =>
    stubOsvApi({
      query: (pkg) => (pkg.name === 'jinja2' ? jinja2 : pkg.name === 'lodash' ? lodash : []),
    });

  it('characterizes row counts, finding order and finding fields of alias twins', async () => {
    serve();
    const reply = await runToolContract(osvQueryBatch, { packages });
    const out = osvQueryBatch.output.parse(reply.structuredContent);
    expect(out.results?.map((row) => row.vulnCount)).toEqual([3, 2, 0]);
    expect(out.results?.[0]?.vulns.map((v) => v.id)).toEqual([
      'GHSA-8r7q-cvjq-x353',
      'OSV-2014-1',
      'PYSEC-2014-8',
    ]);
    expect(out.results?.[0]?.vulns[1]).toMatchObject({ aliases: [], upstream: ['CVE-2014-1402'] });
    for (const v of out.results?.flatMap((row) => row.vulns) ?? [])
      expect(Object.keys(v)).toEqual(
        expect.arrayContaining(['id', 'summary', 'aliases', 'severityLabel', 'fixedVersions']),
      );
    expect(out.results?.[2]).toMatchObject({
      vulns: [],
      error: expect.stringContaining('Alpine release branch'),
    });
    expect(out.summary).toMatchObject({ totalVulns: 5, errorRows: [2], vulnerableRows: [0, 1] });
    const text = contentText(reply);
    expect(text).toContain('| Total vulns | 5 |');
    expect(text).toContain('**Vulnerabilities: 3**');
    expect(text).toContain('**Vulnerabilities: 2**');
  });

  it('names each finding’s equivalents within its row and sums distinct counts on both surfaces', async () => {
    serve();
    const reply = await runToolContract(osvQueryBatch, { packages });
    const out = osvQueryBatch.output.parse(reply.structuredContent);
    expect(out.results?.map((row) => row.distinctVulnCount)).toEqual([2, 2, 0]);
    expect(out.results?.[0]?.vulns.map((v) => v.sameAs)).toEqual([
      ['PYSEC-2014-8'],
      undefined,
      ['GHSA-8r7q-cvjq-x353'],
    ]);
    expect(out.results?.[0]?.vulns[1]).not.toHaveProperty('sameAs');
    for (const v of out.results?.[1]?.vulns ?? []) expect(v).not.toHaveProperty('sameAs');
    expect(out.summary).toMatchObject({ totalVulns: 5, totalDistinctVulns: 4 });
    const text = contentText(reply);
    expect(text).toContain('| Total distinct vulns | 4 |');
    expect(text).toContain('**Vulnerabilities: 3** (2 distinct)');
    expect(text).toContain('**Vulnerabilities: 2** (2 distinct)');
    expect(text).toContain(
      '- `GHSA-8r7q-cvjq-x353` — **`CVE-2014-1402`, `PYSEC-2014-8`** → fix: 9\n  Same as: `PYSEC-2014-8`',
    );
    expect(text.match(/Same as/g)).toHaveLength(2);
  });

  it('computes the same row fields on /results and /results/<index> pages', async () => {
    serve();
    const rows = await runToolContract(osvQueryBatch, { packages, page: { path: '/results' } });
    const entries = osvQueryBatch.output.parse(rows.structuredContent).page?.entries;
    expect(entries?.map((entry) => entry.value)).toMatchObject([
      {
        distinctVulnCount: 2,
        vulns: [{ sameAs: ['PYSEC-2014-8'] }, {}, { sameAs: ['GHSA-8r7q-cvjq-x353'] }],
      },
      { distinctVulnCount: 2 },
      { distinctVulnCount: 0, error: expect.stringContaining('Alpine release branch') },
    ]);
    expect(contentText(rows)).toContain('"distinctVulnCount":2');
    const sameAs = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/0/vulns/2/sameAs' },
    });
    expect(osvQueryBatch.output.parse(sameAs.structuredContent).page).toMatchObject({
      total: 1,
      entries: [{ key: '0', value: 'GHSA-8r7q-cvjq-x353' }],
    });
    const count = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/0/distinctVulnCount' },
    });
    expect(osvQueryBatch.output.parse(count.structuredContent).page).toMatchObject({
      type: 'scalar',
      entries: [{ key: '', value: 2 }],
    });
  });

  it('withholds a failed row’s distinct count behind its lookup failure and sums it as 0', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) =>
        new URL(url).pathname === '/v1/querybatch'
          ? Response.json({ results: [{ vulns: [{ id: 'GHSA-x' }] }] })
          : Response.json({}),
      ),
    );
    const failing = [{ name: 'a', ecosystem: 'npm', version: '1.0.0' }];
    const initial = await runToolContract(osvQueryBatch, { packages: failing });
    expect(initial.structuredContent).toMatchObject({
      results: [{ error: 'OSV could not retrieve advisory GHSA-x.', distinctVulnCount: 0 }],
      summary: { errorRows: [0], totalDistinctVulns: 0 },
    });
    const field = await runToolContract(osvQueryBatch, {
      packages: failing,
      page: { path: '/results/0/distinctVulnCount' },
    });
    expect(field).toMatchObject({
      isError: true,
      structuredContent: {
        error: {
          code: JsonRpcErrorCode.ServiceUnavailable,
          message: 'OSV could not retrieve advisory GHSA-x.',
        },
      },
    });
    expect(contentText(field)).toContain('OSV could not retrieve advisory GHSA-x.');
  });
});

describe('osvQueryBatch GitHub Actions version ordering (#69)', () => {
  const GHA = 'GitHub Actions';
  const ARTIFACT = 'actions/download-artifact';
  const TJ = 'tj-actions/changed-files';
  const MRRH = 'GHSA-mrrh-fwg8-r2c3';
  const records = ['GHSA-cxww-7g56-2vh6', 'GHSA-mcph-m25j-8j63', MRRH].map(loadOsvRecord);
  const packages = [
    { name: ARTIFACT, ecosystem: GHA, version: 'v4' },
    { name: ARTIFACT, ecosystem: GHA, version: 'v4.1' },
    { name: 'actions/checkout', ecosystem: GHA, version: 'v4' },
    { name: TJ, ecosystem: GHA, version: '45.0.7' },
    { name: ARTIFACT, ecosystem: GHA, version: 'main' },
  ];

  beforeEach(() => {
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService({ timeoutMs: 5000 });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  /** Serve the saved advisories as OSV answers a version-less query for each action. */
  const serve = () =>
    stubOsvApi({
      query: (pkg) =>
        records.filter((record) =>
          record.affected?.some((entry) => entry.package?.name === pkg.name),
        ),
    });

  it('lists unordered rows in ranges and row lines and never counts them clean', async () => {
    serve();
    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.structuredContent).toMatchObject({
      results: [
        { versionOrderingUnavailable: true, vulnerable: false, error: null, truncated: false },
        { versionOrderingUnavailable: true, vulnerable: false },
        { vulnerable: false },
        { vulnerable: true, vulns: [{ id: MRRH }] },
        { versionOrderingUnavailable: true, vulnerable: false },
      ],
      summary: { cleanCount: 1, vulnerableCount: 1, versionOrderingUnavailableRowRanges: '0-1,4' },
    });
    const output = osvQueryBatch.output.parse(reply.structuredContent);
    for (const index of [2, 3])
      expect(output.results?.[index]).not.toHaveProperty('versionOrderingUnavailable');
    expect(output.results?.[3]?.vulns).toHaveLength(1);
    expect(output.summary).not.toHaveProperty('sourceResolutionUnavailableRowRanges');
    const text = contentText(reply);
    expect(text).toContain('versionOrderingUnavailableRowRanges: 0-1,4');
    expect(text).toContain(
      `Row 0: \`${ARTIFACT}\` @ \`v4\` (GitHub Actions) — No findings. ${VERSION_ORDERING_UNAVAILABLE}`,
    );
    expect(text).toContain('`actions/checkout` @ `v4` (GitHub Actions) — clean');
    expect(text).not.toMatch(/download-artifact` @ `v4` \(GitHub Actions\) — clean/);
    expect(text).not.toContain('package(s) clean');
  });

  it('omits the ranges and keeps the all-clean notice when every row is ordered or unflagged', async () => {
    serve();
    const reply = await runToolContract(osvQueryBatch, {
      packages: [
        { name: 'actions/checkout', ecosystem: GHA, version: 'v4' },
        { name: TJ, ecosystem: GHA, version: '46.0.1' },
      ],
    });
    const output = osvQueryBatch.output.parse(reply.structuredContent);
    expect(output.summary).toMatchObject({ cleanCount: 2, vulnerableCount: 0 });
    expect(output.summary).not.toHaveProperty('versionOrderingUnavailableRowRanges');
    const text = contentText(reply);
    expect(text).toContain('All 2 package(s) clean — no known vulnerabilities.');
    expect(text).not.toContain('versionOrderingUnavailable');
  });

  it('re-evaluates the row a /results page selects', async () => {
    serve();
    const row = await runToolContract(osvQueryBatch, { packages, page: { path: '/results/0' } });
    expect(row.structuredContent).toMatchObject({
      page: {
        entries: expect.arrayContaining([
          { key: 'versionOrderingUnavailable', value: true },
          { key: 'vulns', value: [] },
        ]),
      },
    });
    expect(contentText(row)).toContain('versionOrderingUnavailable');
    const vulns = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/3/vulns' },
    });
    expect(osvQueryBatch.output.parse(vulns.structuredContent).page).toMatchObject({
      type: 'array',
      total: 1,
    });
    expect(contentText(vulns)).toContain(MRRH);
    expect(contentText(vulns)).not.toContain('GHSA-mcph-m25j-8j63');
  });

  it('keeps the flag readable on a row whose lookup failed', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) =>
        new URL(url).pathname === '/v1/querybatch'
          ? Response.json({ results: [{ vulns: [{ id: 'GHSA-cxww-7g56-2vh6' }] }] })
          : Response.json({}),
      ),
    );
    const failed = [{ name: ARTIFACT, ecosystem: GHA, version: 'v4' }];
    const error = 'OSV could not retrieve advisory GHSA-cxww-7g56-2vh6.';
    const initial = await runToolContract(osvQueryBatch, { packages: failed });
    expect(initial.structuredContent).toMatchObject({
      results: [{ error, versionOrderingUnavailable: true }],
      summary: { errorCount: 1, cleanCount: 0, versionOrderingUnavailableRowRanges: '0' },
    });
    const flag = await runToolContract(osvQueryBatch, {
      packages: failed,
      page: { path: '/results/0/versionOrderingUnavailable' },
    });
    expect(flag.isError).not.toBe(true);
    expect(osvQueryBatch.output.parse(flag.structuredContent).page).toMatchObject({
      type: 'scalar',
      total: 1,
      entries: [{ key: '', value: true }],
    });
    expect(contentText(flag)).toContain('{"key":"","value":true}');
    const vulns = await runToolContract(osvQueryBatch, {
      packages: failed,
      page: { path: '/results/0/vulns' },
    });
    expect(vulns).toMatchObject({
      isError: true,
      structuredContent: { error: { code: JsonRpcErrorCode.ServiceUnavailable, message: error } },
    });
  });

  it('answers rows whose listed advisory OSV no longer serves from a /v1/query re-read', async () => {
    const MCPH = 'GHSA-mcph-m25j-8j63';
    const tj = records.filter(({ id }) => id === MCPH || id === MRRH);
    const unrouted: string[] = [];
    const http = createFetchMock([
      {
        method: 'POST',
        match: 'https://api.osv.dev/v1/querybatch',
        respond: async (request) => {
          const { queries } = (await request.json()) as { queries: unknown[] };
          return Response.json({
            results: queries.map(() => ({ vulns: tj.map(({ id }) => ({ id })) })),
          });
        },
      },
      {
        method: 'GET',
        match: `https://api.osv.dev/v1/vulns/${MRRH}`,
        respond: () => Response.json(loadOsvRecord(MRRH)),
      },
      {
        method: 'GET',
        match: `https://api.osv.dev/v1/vulns/${MCPH}`,
        respond: () =>
          Response.json({ code: 5, message: 'Vulnerability not found' }, { status: 404 }),
      },
      {
        method: 'POST',
        match: 'https://api.osv.dev/v1/query',
        respond: () => Response.json({ vulns: tj }),
      },
      {
        method: 'GET',
        match: CISA_KEV_URL,
        respond: () => defaultCisaKevResponse(),
      },
      {
        match: () => true,
        respond: (request) => {
          unrouted.push(`${request.method} ${request.url}`);
          return Response.json({ message: 'unrouted' }, { status: 599 });
        },
      },
    ]);
    http.install();
    try {
      const reply = await runToolContract(osvQueryBatch, {
        packages: ['45.0.7', '46.0.1'].map((version) => ({ name: TJ, ecosystem: GHA, version })),
      });
      expect(reply.structuredContent).toMatchObject({
        results: [
          { error: null, vulnerable: true, vulns: [{ id: MRRH }] },
          { error: null, vulnerable: false, vulns: [] },
        ],
        summary: { errorCount: 0, cleanCount: 1, vulnerableCount: 1 },
      });
      const output = osvQueryBatch.output.parse(reply.structuredContent);
      for (const row of output.results ?? [])
        expect(row).not.toHaveProperty('versionOrderingUnavailable');
      const text = contentText(reply);
      expect(text).toContain(MRRH);
      expect(text).toContain(`\`${TJ}\` @ \`46.0.1\` (GitHub Actions) — clean`);
      expect(text).not.toContain('could not retrieve');
      expect(unrouted).toEqual([]);
    } finally {
      http.restore();
    }
  });

  it('keeps both interleaved row-range fields within the assembled budget at 1000 rows', async () => {
    const many = Array.from({ length: 1000 }, (_, i) => ({
      name: `pkg${i}`,
      ecosystem: 'npm',
      version: '1.0.0',
    }));
    vi.spyOn(osvApiModule, 'getOsvApiService').mockReturnValue({
      queryBatch: async (submitted: typeof many) =>
        submitted.map((pkg, i) => ({
          ...pkg,
          vulns: [],
          error: null,
          truncated: false,
          ...(i % 3 === 0
            ? { sourceNames: [pkg.name], sourceResolutionUnavailable: true }
            : i % 3 === 1
              ? { versionOrderingUnavailable: true }
              : {}),
        })),
    } as unknown as ReturnType<typeof osvApiModule.getOsvApiService>);
    vi.spyOn(depsDevModule, 'getDepsDevService').mockReturnValue(
      createFoundDepsDevMock() as unknown as ReturnType<typeof depsDevModule.getDepsDevService>,
    );
    const reply = await runToolContract(osvQueryBatch, { packages: many });
    expect(reply.isError).not.toBe(true);
    expect(Buffer.byteLength(JSON.stringify(reply))).toBeLessThanOrEqual(24000);
    const unresolved = Array.from({ length: 334 }, (_, k) => 3 * k).join(',');
    const unordered = Array.from({ length: 333 }, (_, k) => 3 * k + 1).join(',');
    expect(osvQueryBatch.output.parse(reply.structuredContent).summary).toMatchObject({
      cleanCount: 333,
      sourceResolutionUnavailableRowRanges: unresolved,
      versionOrderingUnavailableRowRanges: unordered,
    });
    expect(scanMarkdown(contentText(reply)).literalText).toContain(unordered);
  });
});

describe('osvQueryBatch RUSTSEC informational findings (#70)', () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService({ timeoutMs: 5000 });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  const ANSI_TERM = { name: 'ansi_term', ecosystem: 'crates.io', version: '0.12.1' };
  const TYPEMAP = { name: 'typemap', ecosystem: 'crates.io', version: '0.3.3' };
  const ADVISORIES: Record<string, string[]> = {
    ansi_term: ['RUSTSEC-2021-0139'],
    typemap: ['GHSA-vfv3-9w6v-23jp', 'RUSTSEC-2019-0039'],
  };

  /**
   * Answer preflight with the saved advisories of each crate and their GETs with the saved
   * records, or with `detail` when set; OSV rejects a NotAnEco query by its index.
   */
  function serveCrates(detail?: (id: string) => Response) {
    depsDevModule.initDepsDevService();
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        const parsed = new URL(url);
        if (parsed.hostname === 'api.deps.dev') return defaultDepsDevResponse(parsed, init);
        const path = parsed.pathname;
        if (path === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name: string; ecosystem: string } }>;
          };
          const rejected = queries.findIndex((query) => query.package.ecosystem === 'NotAnEco');
          if (rejected !== -1)
            return Response.json(
              { code: 3, message: `error in query at index ${rejected}: invalid ecosystem` },
              { status: 400 },
            );
          return Response.json({
            results: queries.map((query) => ({
              vulns: (ADVISORIES[query.package.name] ?? []).map((id) => ({ id })),
            })),
          });
        }
        expect(path).toMatch(/^\/v1\/vulns\//);
        const id = decodeURIComponent(path.slice('/v1/vulns/'.length));
        return detail ? detail(id) : Response.json(loadOsvRecord(id));
      }),
    );
  }

  it('labels the ansi_term 0.12.1 finding on both surfaces and lists its row', async () => {
    serveCrates();
    const reply = await runToolContract(osvQueryBatch, { packages: [ANSI_TERM] });
    const out = osvQueryBatch.output.parse(reply.structuredContent);
    expect(out.results?.[0]?.vulns).toEqual([
      expect.objectContaining({ id: 'RUSTSEC-2021-0139', informational: 'unmaintained' }),
    ]);
    expect(out.summary).toMatchObject({ vulnerableRows: [0], informationalOnlyRows: [0] });
    const text = contentText(reply);
    expect(text).toContain('- `RUSTSEC-2021-0139` (informational: unmaintained)');
    expect(text).toContain('informationalOnlyRows: [0]');
  });

  it('keeps a typemap row out of informationalOnlyRows because its GHSA twin carries none', async () => {
    serveCrates();
    const reply = await runToolContract(osvQueryBatch, { packages: [TYPEMAP] });
    const out = osvQueryBatch.output.parse(reply.structuredContent);
    const vulns = out.results![0]!.vulns;
    expect(vulns.map((v) => [v.id, v.severityLabel, v.informational])).toEqual([
      ['GHSA-vfv3-9w6v-23jp', 'CRITICAL', undefined],
      ['RUSTSEC-2019-0039', null, 'unmaintained'],
    ]);
    expect(vulns[0]).not.toHaveProperty('informational');
    expect(out.summary).toMatchObject({
      vulnerableRows: [0],
      informationalOnlyRows: [],
      worstSeverity: 'CRITICAL',
    });
    const text = contentText(reply);
    expect(text).toContain('- `GHSA-vfv3-9w6v-23jp` [CRITICAL] — **`RUSTSEC-2019-0039`**\n');
    expect(text).toContain('- `RUSTSEC-2019-0039` (informational: unmaintained) — **`GHSA');
    expect(text).toContain('informationalOnlyRows: []');
  });

  it('keeps the counts, row lists and worst severity of a mixed batch', async () => {
    serveCrates();
    const reply = await runToolContract(osvQueryBatch, {
      packages: [
        TYPEMAP,
        ANSI_TERM,
        { name: 'serde', ecosystem: 'crates.io', version: '1.0.200' },
        { name: 'no-such-crate-osv-advisory', ecosystem: 'crates.io', version: '0.1.0' },
        { name: 'x', ecosystem: 'NotAnEco', version: '1.0.0' },
      ],
    });
    expect(osvQueryBatch.output.parse(reply.structuredContent).summary).toMatchObject({
      vulnerableCount: 2,
      vulnerableRows: [0, 1],
      cleanCount: 2,
      errorCount: 1,
      errorRows: [4],
      truncatedCount: 0,
      truncatedRows: [],
      totalVulns: 3,
      worstSeverity: 'CRITICAL',
      informationalOnlyRows: [1],
    });
  });

  it('withholds the finding field under a row whose lookup failed', async () => {
    const failure = 'OSV could not retrieve advisory RUSTSEC-2021-0139.';
    serveCrates(() => Response.json({}));
    const initial = await runToolContract(osvQueryBatch, { packages: [ANSI_TERM] });
    expect(osvQueryBatch.output.parse(initial.structuredContent)).toMatchObject({
      results: [{ error: failure, vulns: [] }],
      summary: { errorRows: [0], informationalOnlyRows: [] },
    });
    for (const path of ['/results/0/vulns', '/results/0/vulns/0/informational']) {
      const reply = await runToolContract(osvQueryBatch, { packages: [ANSI_TERM], page: { path } });
      expect(reply).toMatchObject({
        isError: true,
        structuredContent: {
          error: { code: JsonRpcErrorCode.ServiceUnavailable, message: failure },
        },
      });
      expect(contentText(reply)).toContain(failure);
    }
  });

  it('lists only vulnerable, complete, error-free rows whose every finding is informational', async () => {
    const finding = (id: string, informational?: string) => ({
      id,
      summary: '',
      aliases: [],
      severityLabel: informational ? null : 'HIGH',
      severitySource: informational ? null : highSource,
      fixedVersions: [],
      ...(informational ? { informational } : {}),
    });
    const row = (name: string, vulns: object[], extra: object = {}) => ({
      name,
      ecosystem: 'crates.io',
      version: '1.0.0',
      vulns,
      error: null,
      truncated: false,
      ...extra,
    });
    const rows = [
      row('informational', [finding('RUSTSEC-1', 'unmaintained')]),
      row('mixed', [finding('RUSTSEC-2', 'unsound'), finding('GHSA-2')]),
      row('truncated', [finding('RUSTSEC-3', 'unsound')], { truncated: true }),
      row('clean', []),
      row('errored', [], { error: 'Failed' }),
      row('errored-truncated', [], { error: 'Failed', truncated: true }),
      row('unresolved', [finding('RUSTSEC-4', 'notice')], {
        sourceNames: ['unresolved'],
        sourceResolutionUnavailable: true,
      }),
      row('unordered', [finding('RUSTSEC-5', 'notice')], { versionOrderingUnavailable: true }),
      row('unverified', [finding('RUSTSEC-5B', 'notice')], { unverifiedEcosystemSuffix: true }),
      row('kinds', [finding('RUSTSEC-6', 'unsound'), finding('RUSTSEC-7', 'unmaintained')]),
      row('plain', [finding('GHSA-8')]),
    ];
    vi.spyOn(osvApiModule, 'getOsvApiService').mockReturnValue({
      queryBatch: async () => rows,
    } as unknown as ReturnType<typeof osvApiModule.getOsvApiService>);
    vi.spyOn(depsDevModule, 'getDepsDevService').mockReturnValue(
      createFoundDepsDevMock() as unknown as ReturnType<typeof depsDevModule.getDepsDevService>,
    );
    const reply = await runToolContract(osvQueryBatch, {
      packages: rows.map(({ name }) => ({ name, ecosystem: 'crates.io', version: '1.0.0' })),
    });
    const { summary } = osvQueryBatch.output.parse(reply.structuredContent);
    expect(summary).toMatchObject({
      vulnerableRows: [0, 1, 2, 6, 7, 8, 9, 10],
      errorRows: [4, 5],
      truncatedRows: [2, 5],
      cleanCount: 1,
      informationalOnlyRows: [0, 9],
      unverifiedEcosystemSuffixRowRanges: '8',
    });
    expect(contentText(reply)).toContain('informationalOnlyRows: [0,9]');
    expect(contentText(reply)).toContain('unverifiedEcosystemSuffixRowRanges: 8');
  });
});

describe('osvQueryBatch initial preview when no row fits (#70)', () => {
  afterEach(() => vi.restoreAllMocks());

  /**
   * 1000 vulnerable, upstream-truncated rows whose two row-range fields fragment: Ubuntu source
   * resolution unavailable on two of every three rows, version ordering on the third.
   */
  function fragmentedRows(submitted: Array<{ name: string; ecosystem: string; version: string }>) {
    const vuln = {
      id: 'GHSA-test',
      summary: 's',
      aliases: [],
      severityLabel: 'HIGH',
      severitySource: highSource,
      fixedVersions: [],
    };
    return submitted.map((pkg, i) => ({
      ...pkg,
      vulns: [vuln],
      error: null,
      truncated: true,
      ...(i % 3 < 2 ? { sourceResolutionUnavailable: true } : { versionOrderingUnavailable: true }),
    }));
  }

  it('returns the complete summary and the overflow with an empty preview', async () => {
    const packages = Array.from({ length: 1000 }, (_, i) => ({
      name: `pkg${i}`,
      ecosystem: 'npm',
      version: '1.0.0',
    }));
    vi.spyOn(osvApiModule, 'getOsvApiService').mockReturnValue({
      queryBatch: async (submitted: typeof packages) => fragmentedRows(submitted),
    } as unknown as ReturnType<typeof osvApiModule.getOsvApiService>);
    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.isError).not.toBe(true);
    const out = osvQueryBatch.output.parse(reply.structuredContent);
    expect(out.results).toBeUndefined();
    expect(out.preview).toEqual({
      rows: [],
      totalRows: 1000,
      nextOffset: 0,
      notice:
        'Initial-scan preview; row keys are original input indices. Remaining rows and deferred values are omitted, never confirmed clean. Retrieve /results for fresh row pages.',
    });
    expect(out.overflow).toMatchObject({
      complete: ['summary'],
      omitted: [{ path: '/results', type: 'array', total: 1000 }],
      page: { path: '/results', offset: 0 },
    });
    const every = Array.from({ length: 1000 }, (_, i) => i);
    expect(out.summary).toMatchObject({
      totalPackages: 1000,
      vulnerableCount: 1000,
      truncatedCount: 1000,
      vulnerableRows: every,
      truncatedRows: every,
      informationalOnlyRows: [],
      sourceResolutionUnavailableRowRanges: Array.from({ length: 334 }, (_, k) =>
        k === 333 ? '999' : `${3 * k}-${3 * k + 1}`,
      ).join(','),
      versionOrderingUnavailableRowRanges: Array.from({ length: 333 }, (_, k) => 3 * k + 2).join(
        ',',
      ),
    });
    const text = contentText(reply);
    expect(text).toContain('## OSV Batch Scan Summary\n{"totalPackages":1000,');
    expect(text).toContain(`"truncatedRows":${JSON.stringify(every)}`);
    expect(text).toContain('"informationalOnlyRows":[]');
    expect(text).toContain('"rows":[],"totalRows":1000,"nextOffset":0');
    const rows = await runToolContract(osvQueryBatch, { packages, page: out.overflow!.page });
    expect(rows.isError).not.toBe(true);
    const page = osvQueryBatch.output.parse(rows.structuredContent).page!;
    expect(page).toMatchObject({ path: '/results', offset: 0, total: 1000 });
    expect(page.entries?.[0]?.key).toBe('0');
  });

  it('keeps all three interleaved coverage row-range fields within the 24 KB budget at 1000 rows (#88)', async () => {
    const packages = Array.from({ length: 1000 }, (_, i) => ({
      name: `pkg${i}`,
      ecosystem: 'npm',
      version: '1.0.0',
    }));
    vi.spyOn(osvApiModule, 'getOsvApiService').mockReturnValue({
      queryBatch: async (submitted: typeof packages) =>
        submitted.map((pkg, i) => ({
          ...pkg,
          vulns: [],
          error: null,
          truncated: false,
          ...(i % 3 === 0
            ? { sourceNames: [pkg.name], sourceResolutionUnavailable: true }
            : i % 3 === 1
              ? { unverifiedEcosystemSuffix: true }
              : { versionOrderingUnavailable: true }),
        })),
    } as unknown as ReturnType<typeof osvApiModule.getOsvApiService>);
    vi.spyOn(depsDevModule, 'getDepsDevService').mockReturnValue(
      createFoundDepsDevMock() as unknown as ReturnType<typeof depsDevModule.getDepsDevService>,
    );
    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.isError).not.toBe(true);
    expect(Buffer.byteLength(JSON.stringify(reply))).toBeLessThanOrEqual(24000);
    const unverified = Array.from({ length: 333 }, (_, k) => 3 * k + 1).join(',');
    expect(osvQueryBatch.output.parse(reply.structuredContent).summary).toMatchObject({
      cleanCount: 0,
      unverifiedEcosystemSuffixRowRanges: unverified,
    });
    expect(scanMarkdown(contentText(reply)).literalText).toContain(
      `"unverifiedEcosystemSuffixRowRanges":"${unverified}"`,
    );
  });
});

describe('osvQueryBatch row validation (#91)', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  const raw = (args: Record<string, unknown>) => args as z.input<typeof osvQueryBatch.input>;

  function expectInvalidArguments(reply: Awaited<ReturnType<typeof runToolContract>>) {
    expect(reply.isError).toBe(true);
    const { error } = reply.structuredContent as {
      error: {
        code: number;
        message: string;
        data: { reason: string; recovery: { hint: string } };
      };
    };
    expect(error.code).toBe(JsonRpcErrorCode.InvalidParams);
    expect(error.data.reason).toBe('invalid_arguments');
    return {
      message: error.message,
      hint: error.data.recovery.hint,
      text: contentText(reply),
    };
  }

  it.each([
    ['versionless tuple', [{ ecosystem: 'npm', name: 'lodash' }]],
    [
      'versionless tuple with all_versions: true',
      [{ ecosystem: 'npm', name: 'lodash', all_versions: true }],
    ],
    [
      'versionless tuple with all_versions: false',
      [{ ecosystem: 'npm', name: 'lodash', all_versions: false }],
    ],
  ])(
    'rejects %s cleanly with exact-version and osv_query_package recovery on both surfaces',
    async (_label, packages) => {
      const fetchSpy = vi.fn();
      vi.stubGlobal('fetch', fetchSpy);
      const reply = await runToolContract(osvQueryBatch, raw({ packages }));
      const { message, hint, text } = expectInvalidArguments(reply);
      for (const surface of [message, hint, text]) {
        expect(surface).toContain('Provide the installed version, or use purl.');
        expect(surface).toContain('osv_query_package');
        expect(surface).toContain('all_versions: true');
        expect(surface).toContain('row 0');
        expect(surface).not.toMatch(/Unrecognized key|Unknown key/);
      }
      expect(fetchSpy).not.toHaveBeenCalled();
    },
  );

  it('compresses mixed missing-version row indices once without repeating per row', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    const reply = await runToolContract(
      osvQueryBatch,
      raw({
        packages: [
          { ecosystem: 'npm', name: 'lodash' },
          { ecosystem: 'npm', name: 'axios', version: '1.7.0' },
          { ecosystem: 'npm', name: 'react' },
          { ecosystem: 'npm', name: 'vue', all_versions: true },
        ],
      }),
    );
    const { message, hint, text } = expectInvalidArguments(reply);
    for (const surface of [message, hint, text]) {
      expect(surface).toContain('Provide the installed version, or use purl.');
      expect(surface).toContain('osv_query_package');
      expect(surface).toContain('all_versions: true');
      expect(surface).toContain('rows 0, 2-3');
      expect(surface).not.toMatch(/Unrecognized key|Unknown key/);
    }
    expect(message.match(/Provide the installed version, or use purl\./g)).toHaveLength(1);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('keeps guidance and recovery unclipped past the 1,024-char line cap on 500 contiguous and 1,000 alternating missing-version rows', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    const contiguous = Array.from({ length: 500 }, (_, i) => ({
      ecosystem: 'npm',
      name: `pkg-${i}`,
    }));
    const contiguousReply = await runToolContract(osvQueryBatch, raw({ packages: contiguous }));
    const c = expectInvalidArguments(contiguousReply);
    for (const surface of [c.message, c.hint, c.text]) {
      expect(surface).toContain('Provide the installed version, or use purl.');
      expect(surface).toContain('osv_query_package');
      expect(surface).toContain('all_versions: true');
      expect(surface).toContain('rows 0-499');
    }
    expect(c.hint).not.toContain('…');

    const alternating = Array.from({ length: 1000 }, (_, i) =>
      i % 2 === 0
        ? { ecosystem: 'npm', name: `pkg-${i}` }
        : { ecosystem: 'npm', name: `pkg-${i}`, version: '1.0.0' },
    );
    const altReply = await runToolContract(osvQueryBatch, raw({ packages: alternating }));
    const a = expectInvalidArguments(altReply);
    for (const surface of [a.message, a.hint, a.text]) {
      expect(surface).toContain('Provide the installed version, or use purl.');
      expect(surface).toContain('osv_query_package');
      expect(surface).toContain('all_versions: true');
      expect(surface).toContain('rows 0, 2, 4');
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it.each([
    ['versionless PURL with all_versions: true', [{ purl: 'pkg:npm/lodash', all_versions: true }]],
    [
      'versioned PURL with all_versions: true',
      [{ purl: 'pkg:npm/lodash@4.17.20', all_versions: true }],
    ],
    ['PURL with all_versions: false', [{ purl: 'pkg:npm/lodash', all_versions: false }]],
    [
      'versioned tuple with all_versions: true',
      [{ name: 'lodash', ecosystem: 'npm', version: '4.17.21', all_versions: true }],
    ],
  ])(
    'rejects %s naming osv_query_package with all_versions: true instead of unrecognized key',
    async (_label, packages) => {
      const fetchSpy = vi.fn();
      vi.stubGlobal('fetch', fetchSpy);
      const reply = await runToolContract(osvQueryBatch, raw({ packages }));
      const { message, hint, text } = expectInvalidArguments(reply);
      for (const surface of [message, hint, text]) {
        expect(surface).toContain('osv_query_package');
        expect(surface).toContain('all_versions: true');
        expect(surface).toContain('row 0');
        expect(surface).not.toMatch(/Unrecognized key|Unknown key/);
      }
      expect(fetchSpy).not.toHaveBeenCalled();
    },
  );

  it('rejects name-only, ecosystem-only, empty {}, and mixed purl + tuple rows cleanly without unrecognized-key noise', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    const nameOnly = expectInvalidArguments(
      await runToolContract(osvQueryBatch, raw({ packages: [{ name: 'lodash' }] })),
    );
    for (const surface of [nameOnly.message, nameOnly.hint, nameOnly.text]) {
      expect(surface).toContain('ecosystem');
      expect(surface).toContain('Provide the installed version, or use purl.');
      expect(surface).not.toMatch(/Unrecognized key|Unknown key/);
    }

    const ecoOnly = expectInvalidArguments(
      await runToolContract(osvQueryBatch, raw({ packages: [{ ecosystem: 'npm' }] })),
    );
    for (const surface of [ecoOnly.message, ecoOnly.hint, ecoOnly.text]) {
      expect(surface).toContain('name');
      expect(surface).toContain('Provide the installed version, or use purl.');
      expect(surface).not.toMatch(/Unrecognized key|Unknown key/);
    }

    const emptyRow = expectInvalidArguments(
      await runToolContract(osvQueryBatch, raw({ packages: [{}] })),
    );
    for (const surface of [emptyRow.message, emptyRow.hint, emptyRow.text]) {
      expect(surface).toContain('packages.0');
      expect(surface).not.toMatch(/Unrecognized key|Unknown key/);
    }

    for (const mixed of [
      { purl: 'pkg:npm/lodash@4.17.20', name: 'lodash', ecosystem: 'npm', version: '4.17.20' },
      { purl: 'pkg:npm/lodash@4.17.20', name: 'lodash' },
    ]) {
      const mixedResult = expectInvalidArguments(
        await runToolContract(osvQueryBatch, raw({ packages: [mixed] })),
      );
      for (const surface of [mixedResult.message, mixedResult.hint, mixedResult.text]) {
        expect(surface).toContain('Provide purl or name/ecosystem, never both.');
        expect(surface).not.toMatch(/Unrecognized key|Unknown key/);
      }
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('preserves Validated queries as packages. alongside missing-version recovery', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    const reply = await runToolContract(
      osvQueryBatch,
      raw({ queries: [{ ecosystem: 'npm', name: 'lodash' }] }),
    );
    const { message, hint, text } = expectInvalidArguments(reply);
    for (const surface of [message, hint, text]) {
      expect(surface).toContain('Provide the installed version, or use purl.');
      expect(surface).toContain('osv_query_package');
      expect(surface).toContain('all_versions: true');
      expect(surface).not.toMatch(/Unrecognized key|Unknown key/);
    }
    expect(hint).toContain('Validated queries as packages.');
    expect(text).toContain('Validated queries as packages.');
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('preserves integer-to-string representation repair on tuple version', async () => {
    osvApiModule.initOsvApiService();
    const bodies = captureOsvQueries([]);
    const reply = await runToolContract(
      osvQueryBatch,
      raw({ packages: [{ name: 'jinja2', ecosystem: 'PyPI', version: 1 }] }),
    );
    expect(reply.isError).not.toBe(true);
    expect(bodies).toEqual([{ package: { name: 'jinja2', ecosystem: 'PyPI' }, version: '1' }]);
    expect(reply.structuredContent).toMatchObject({
      results: [{ name: 'jinja2', ecosystem: 'PyPI', version: '1', error: null }],
    });
  });

  it('merges mixed-case GIT batch rows in one preflight, echoes caller names, and omits Ubuntu sourceNames (#106)', async () => {
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService();
    const sent: Array<{ name: string; ecosystem: string }> = [];
    stubOsvApi({
      query: (pkg) => {
        sent.push(pkg);
        if (pkg.name === 'https://github.com/imagemagick/imagemagick') {
          return [{ id: 'CVE-IM-1', summary: 'ImageMagick vuln', aliases: [] }];
        }
        if (pkg.name === 'https://github.com/HDFGroup/hdf5') {
          return [{ id: 'OSV-2023-104', summary: 'HDF5 OSS-Fuzz', aliases: [] }];
        }
        if (pkg.name === 'https://github.com/hdfgroup/hdf5') {
          return [{ id: 'CVE-2024-29157', summary: 'HDF5 CVE', aliases: [] }];
        }
        if (pkg.name === 'https://github.com/curl/curl') {
          return [{ id: 'CURL-CVE-2024-0853', summary: 'curl vuln', aliases: [] }];
        }
        return [];
      },
    });

    const packages = [
      { name: 'https://github.com/ImageMagick/ImageMagick', ecosystem: 'GIT', version: '7.1.0-0' },
      { name: 'HTTPS://GitHub.com/HDFGroup/hdf5', ecosystem: 'GIT', version: '1.14.3' },
      { name: 'HTTPS://GitHub.com/curl/curl', ecosystem: 'GIT', version: '8.5.0' },
    ];
    const reply = await runToolContract(osvQueryBatch, { packages });
    const out = osvQueryBatch.output.parse(reply.structuredContent);
    expect(out).toMatchObject({
      results: [
        {
          name: 'https://github.com/ImageMagick/ImageMagick',
          vulnerable: true,
          vulnCount: 1,
          vulns: [{ id: 'CVE-IM-1' }],
        },
        {
          name: 'HTTPS://GitHub.com/HDFGroup/hdf5',
          vulnerable: true,
          vulnCount: 2,
          vulns: [{ id: 'OSV-2023-104' }, { id: 'CVE-2024-29157' }],
        },
        {
          name: 'HTTPS://GitHub.com/curl/curl',
          vulnerable: true,
          vulnCount: 1,
          vulns: [{ id: 'CURL-CVE-2024-0853' }],
        },
      ],
      summary: { vulnerableCount: 3, cleanCount: 0, totalVulns: 4, errorCount: 0 },
    });
    for (const row of out.results ?? []) {
      expect(row).not.toHaveProperty('sourceNames');
      expect(row).not.toHaveProperty('sourceResolutionUnavailable');
    }
    const text = contentText(reply);
    expect(text).toContain('`HTTPS://GitHub.com/HDFGroup/hdf5`');
    expect(text).toContain('OSV-2023-104');
    expect(text).toContain('CVE-2024-29157');
    expect(text).not.toContain('queried Ubuntu names');
    expect(sent).toEqual([
      { name: 'https://github.com/ImageMagick/ImageMagick', ecosystem: 'GIT' },
      { name: 'https://github.com/imagemagick/imagemagick', ecosystem: 'GIT' },
      { name: 'https://github.com/HDFGroup/hdf5', ecosystem: 'GIT' },
      { name: 'https://github.com/hdfgroup/hdf5', ecosystem: 'GIT' },
      { name: 'https://github.com/curl/curl', ecosystem: 'GIT' },
    ]);

    const rowPage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/1/vulns' },
    });
    expect(rowPage.structuredContent).toMatchObject({
      page: { entries: [{ value: { id: 'OSV-2023-104' } }, { value: { id: 'CVE-2024-29157' } }] },
    });
    expect(contentText(rowPage)).toContain('CVE-2024-29157');
  });

  it('tracks unverifiedGitTag rows, ranges, paging, FAILED_ROW_FIELDS exclusion, and commit-hash refusal in batch (#107)', async () => {
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService({ maxQueryPages: 2 });
    depsDevModule.initDepsDevService();
    const sha1 = '395365ad2d9a6c3f1a35d5e268a6af2824129832';
    const curlVuln = { id: 'CURL-CVE-2024-0853', summary: 'curl advisory', affected: [] };
    const sentQueries: Array<{
      package?: { name?: string; ecosystem?: string };
      version?: string;
    }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.hostname === 'api.deps.dev') return defaultDepsDevResponse(parsed, init);
        if (parsed.pathname === '/v1/vulns/CURL-CVE-2024-0853') return Response.json(curlVuln);
        if (parsed.pathname === '/v1/vulns/FAIL-BAD-ID') return Response.json({});
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as { queries: typeof sentQueries };
          sentQueries.push(...queries);
          return Response.json({
            results: queries.map((q) => {
              if (q.version === '8.5.0') return { vulns: [{ id: 'CURL-CVE-2024-0853' }] };
              if (q.version === 'truncated-tag') return { next_page_token: 'p2' };
              if (q.version === 'hydrate-fail') return { vulns: [{ id: 'FAIL-BAD-ID' }] };
              return {};
            }),
          });
        }
        return Response.json({});
      }),
    );

    const packages = [
      { purl: 'pkg:github/curl/curl@99.99.99' },
      { name: 'https://github.com/curl/curl', ecosystem: 'GIT', version: '99.99.99' },
      { purl: 'pkg:github/curl/curl@8.5.0' },
      { purl: `pkg:github/curl/curl@${sha1}` },
      { name: 'https://github.com/curl/curl', ecosystem: 'GIT', version: sha1 },
      { purl: 'pkg:github/curl/curl@truncated-tag' },
      { name: 'lodash', ecosystem: 'npm', version: '4.17.21' },
      { purl: 'pkg:github/curl/curl@hydrate-fail' },
    ];
    const reply = await runToolContract(osvQueryBatch, { packages });
    const out = osvQueryBatch.output.parse(reply.structuredContent);
    expect(out.results?.[0]).toMatchObject({
      name: 'https://github.com/curl/curl',
      ecosystem: 'GIT',
      version: '99.99.99',
      purl: 'pkg:github/curl/curl@99.99.99',
      unverifiedGitTag: true,
      vulnerable: false,
      error: null,
    });
    expect(out.results?.[1]).toMatchObject({
      name: 'https://github.com/curl/curl',
      ecosystem: 'GIT',
      version: '99.99.99',
      unverifiedGitTag: true,
      vulnerable: false,
      error: null,
    });
    expect(out.results?.[2]).not.toHaveProperty('unverifiedGitTag');
    expect(out.results?.[3]).toMatchObject({
      error: expect.stringContaining('osv_query_commit'),
    });
    expect(out.results?.[3]).not.toHaveProperty('unverifiedGitTag');
    expect(out.results?.[4]).toMatchObject({
      error: expect.stringContaining('osv_query_commit'),
    });
    expect(out.results?.[4]).not.toHaveProperty('unverifiedGitTag');
    expect(out.results?.[5]).toMatchObject({ truncated: true });
    expect(out.results?.[5]).not.toHaveProperty('unverifiedGitTag');
    expect(out.results?.[6]).not.toHaveProperty('unverifiedGitTag');
    expect(out.results?.[7]).toMatchObject({
      error: 'OSV could not retrieve advisory FAIL-BAD-ID.',
    });
    expect(out.results?.[7]).not.toHaveProperty('unverifiedGitTag');

    expect(out.summary).toMatchObject({
      totalPackages: 8,
      vulnerableCount: 1,
      cleanCount: 1,
      truncatedCount: 1,
      errorCount: 3,
      vulnerableRows: [2],
      errorRows: [3, 4, 7],
      truncatedRows: [5],
      unverifiedGitTagRowRanges: '0-1',
    });
    // Full commit hash rows (3 and 4) never hit OSV; pkg:github rows send GIT + versionless GitHub Actions while plain GIT stays GIT-only
    expect(
      sentQueries.map((q) => ({ ecosystem: q.package?.ecosystem, version: q.version })),
    ).toEqual([
      { ecosystem: 'GIT', version: '99.99.99' },
      { ecosystem: 'GitHub Actions', version: undefined },
      { ecosystem: 'GIT', version: '99.99.99' },
      { ecosystem: 'GIT', version: '8.5.0' },
      { ecosystem: 'GitHub Actions', version: undefined },
      { ecosystem: 'GIT', version: 'truncated-tag' },
      { ecosystem: 'GitHub Actions', version: undefined },
      { ecosystem: 'npm', version: '4.17.21' },
      { ecosystem: 'GIT', version: 'hydrate-fail' },
      { ecosystem: 'GitHub Actions', version: undefined },
    ]);

    const text = contentText(reply);
    expect(text).toContain('unverifiedGitTagRowRanges: 0-1');
    expect(text).toContain(UNVERIFIED_GIT_TAG);
    expect(text).toContain('osv_query_commit');
    expect(text).not.toMatch(/curl\/curl.*— clean/);
    expect(text).toContain('`lodash` @ `4.17.21` (npm) — clean');

    // /results and /results/0 and /results/0/unverifiedGitTag preserve unverifiedGitTag
    const resultsPage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results' },
    });
    expect(resultsPage.structuredContent).toMatchObject({
      page: {
        entries: expect.arrayContaining([
          expect.objectContaining({
            key: '0',
            value: expect.objectContaining({ unverifiedGitTag: true }),
          }),
        ]),
      },
    });

    const row0Page = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/0' },
    });
    expect(osvQueryBatch.output.parse(row0Page.structuredContent).page?.entries).toEqual(
      expect.arrayContaining([{ key: 'unverifiedGitTag', value: true }]),
    );

    const row0Field = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/0/unverifiedGitTag' },
    });
    expect(osvQueryBatch.output.parse(row0Field.structuredContent).page).toMatchObject({
      type: 'scalar',
      total: 1,
      entries: [{ key: '', value: true }],
    });

    // Vulnerable row omits unverifiedGitTag -> invalid_page_path
    const row2Field = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/2/unverifiedGitTag' },
    });
    expect(row2Field).toMatchObject({
      isError: true,
      structuredContent: { error: { data: { reason: 'invalid_page_path' } } },
    });

    // Failed lookup row (row 7): unverifiedGitTag is NOT in FAILED_ROW_FIELDS -> throws lookupFailure
    const failedField = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/7/unverifiedGitTag' },
    });
    expect(failedField).toMatchObject({
      isError: true,
      structuredContent: {
        error: {
          code: JsonRpcErrorCode.ServiceUnavailable,
          message: 'OSV could not retrieve advisory FAIL-BAD-ID.',
        },
      },
    });

    // All-0-advisory-GIT batch suppresses all-clean enrichment notice
    const onlyGit = await runToolContract(osvQueryBatch, {
      packages: [{ purl: 'pkg:github/curl/curl@99.99.99' }],
    });
    expect(onlyGit.structuredContent).toMatchObject({
      summary: { cleanCount: 0, unverifiedGitTagRowRanges: '0' },
    });
    expect(onlyGit.structuredContent).not.toHaveProperty('notice');
    expect(contentText(onlyGit)).not.toContain('package(s) clean');

    // Overflow batch retains summary.unverifiedGitTagRowRanges on both surfaces within 24 KB
    const manyGit = Array.from({ length: 120 }, (_, i) => ({
      purl: `pkg:github/org/repo-${i}@99.99.99`,
    }));
    const overflow = await runToolContract(osvQueryBatch, { packages: manyGit });
    expect(Buffer.byteLength(JSON.stringify(overflow))).toBeLessThanOrEqual(24000);
    const overflowOut = osvQueryBatch.output.parse(overflow.structuredContent);
    expect(overflowOut.overflow).toBeDefined();
    expect(overflowOut.summary).toMatchObject({
      cleanCount: 0,
      unverifiedGitTagRowRanges: '0-119',
    });
    expect(contentText(overflow)).toContain('"unverifiedGitTagRowRanges":"0-119"');
  });

  it('documents the GHSA/PYSEC caveat on summary.maliciousRows while keeping runtime matching MAL-only (#105)', async () => {
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService();
    const schema = z.toJSONSchema(osvQueryBatch.output);
    expect(schema).toHaveProperty(
      'properties.summary.properties.maliciousRows.description',
      expect.stringMatching(/MAL-.*OpenSSF Malicious Packages/i),
    );
    expect(schema).toHaveProperty(
      'properties.summary.properties.maliciousRows.description',
      expect.stringMatching(/empty list.*truncated.*errored.*inconclusive/i),
    );
    expect(schema).toHaveProperty(
      'properties.summary.properties.maliciousRows.description',
      expect.stringMatching(/GHSA.*PYSEC/i),
    );
    expect(schema).toHaveProperty(
      'properties.summary.properties.maliciousRows.description',
      expect.stringMatching(/does not rule out malware.*advisory summaries/i),
    );
    expect(osvQueryBatch.description).toMatch(/GHSA.*PYSEC/i);
    expect(osvQueryBatch.description).toMatch(/does not rule out malware.*advisory summaries/i);

    // Runtime matching stays strictly id.startsWith('MAL-')
    stubOsvApi({
      query: (pkg) => {
        if (pkg.name === 'ua-parser-js') {
          return [
            {
              id: 'GHSA-pjwm-rvh2-c87w',
              summary: 'Embedded malware in ua-parser-js',
              aliases: ['CVE-2021-41265'],
            },
          ];
        }
        if (pkg.name === 'ultralytics') {
          return [
            {
              id: 'PYSEC-2024-154',
              summary:
                'A number of releases of ultralytics contained malicious crypto miner software.',
              aliases: [],
            },
          ];
        }
        return [];
      },
    });
    const reply = await runToolContract(osvQueryBatch, {
      packages: [
        { name: 'ua-parser-js', ecosystem: 'npm', version: '0.7.29' },
        { name: 'ultralytics', ecosystem: 'PyPI', version: '8.3.41' },
      ],
    });
    expect(reply.structuredContent).toMatchObject({
      summary: { vulnerableRows: [0, 1], maliciousRows: [] },
    });
    expect(contentText(reply)).toContain('Embedded malware in ua-parser-js');
    expect(contentText(reply)).toContain('malicious crypto miner software');
  });

  it('packs dual Go #subpath targets, deduplicates shared IDs, excludes vulnerable rows from cleanCount, and scopes deps.dev (#108)', async () => {
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService();
    depsDevModule.initDepsDevService();

    const chiSubpath = loadOsvRecord('GHSA-9g5q-2w5x-hmxf');
    const chiGo5775 = loadOsvRecord('GO-2026-5775');
    const chiGo5777 = loadOsvRecord('GO-2026-5777');
    const ginGo2021 = loadOsvRecord('GO-2021-0052');
    const stdlibAdv = loadOsvRecord('GO-2024-2687');
    const byId = new Map(
      [chiSubpath, chiGo5775, chiGo5777, ginGo2021, stdlibAdv].map((r) => [r.id, r]),
    );
    const hydratedIds: string[] = [];
    const depsBatchKeys: Array<{ system: string; name: string; version: string }> = [];
    let batchCalls = 0;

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
          return defaultDepsDevResponse(parsed, init);
        }
        if (parsed.hostname === 'api.deps.dev') return defaultDepsDevResponse(parsed, init);
        if (parsed.pathname.startsWith('/v1/vulns/')) {
          const id = decodeURIComponent(parsed.pathname.slice('/v1/vulns/'.length));
          hydratedIds.push(id);
          if (id === 'GO-FAIL-TARGET') return Response.json({});
          return Response.json(byId.get(id) ?? {});
        }
        if (parsed.pathname === '/v1/querybatch') {
          batchCalls++;
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name?: string }; version?: string }>;
          };
          return Response.json({
            results: queries.map((q) => {
              if (q.package.name === 'github.com/go-chi/chi/v5' && q.version === 'v5.1.0') {
                return { vulns: [{ id: 'GO-2026-5775' }, { id: 'GO-2026-5777' }] };
              }
              if (
                q.package.name === 'github.com/go-chi/chi/v5/middleware' &&
                q.version === 'v5.1.0'
              ) {
                // Return GO-2026-5775 on both targets to prove cross-target ID deduplication & single hydration
                return { vulns: [{ id: 'GO-2026-5775' }, { id: 'GHSA-9g5q-2w5x-hmxf' }] };
              }
              if (q.package.name === 'github.com/gin-gonic/gin' && q.version === 'v1.7.0') {
                return { vulns: [{ id: 'GO-2021-0052' }] };
              }
              if (q.package.name === 'stdlib' && q.version === '1.22.0') {
                return { vulns: [{ id: 'GO-2024-2687' }] };
              }
              if (q.package.name === 'github.com/example/broken/sub') {
                return { vulns: [{ id: 'GO-FAIL-TARGET' }] };
              }
              return {};
            }),
          });
        }
        return Response.json({});
      }),
    );

    const packages = [
      { purl: 'pkg:golang/github.com/go-chi/chi/v5@v5.1.0#middleware' },
      { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.7.0#binding' },
      { purl: 'pkg:golang/stdlib@1.22.0#net/http' },
      { purl: 'pkg:golang/github.com/gin-gonic/gin@v1.9.1#binding' },
      { purl: 'pkg:golang/stdlib@1.99.0#net/http' },
      { purl: 'pkg:golang/github.com/example/broken@v1.0.0#sub' },
    ];
    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.isError).not.toBe(true);
    const out = osvQueryBatch.output.parse(reply.structuredContent);

    expect(batchCalls).toBe(1);
    expect(hydratedIds.filter((id) => id === 'GO-2026-5775')).toHaveLength(1);
    expect(out.summary).toMatchObject({
      totalPackages: 6,
      vulnerableCount: 3,
      cleanCount: 2,
      errorCount: 1,
      vulnerableRows: [0, 1, 2],
      errorRows: [5],
    });
    expect(out.results?.[0]).toMatchObject({
      name: 'github.com/go-chi/chi/v5/middleware',
      vulnCount: 3,
      distinctVulnCount: 2,
      vulns: [
        { id: 'GO-2026-5775', fixedVersions: ['5.3.0'], sameAs: ['GHSA-9g5q-2w5x-hmxf'] },
        { id: 'GO-2026-5777', fixedVersions: ['5.3.0'] },
        {
          id: 'GHSA-9g5q-2w5x-hmxf',
          fixedVersions: ['5.3.0'],
          severityLabel: 'HIGH',
          sameAs: ['GO-2026-5775'],
        },
      ],
    });
    expect(out.results?.[0]).not.toHaveProperty('sourceNames');
    expect(out.results?.[0]).not.toHaveProperty('release');
    expect(out.results?.[1]).toMatchObject({
      name: 'github.com/gin-gonic/gin/binding',
      vulnCount: 1,
      vulns: [{ id: 'GO-2021-0052', fixedVersions: ['1.7.7'] }],
    });
    expect(out.results?.[2]).toMatchObject({
      name: 'stdlib/net/http',
      vulnCount: 1,
      vulns: [{ id: 'GO-2024-2687', fixedVersions: ['1.21.9', '1.22.2'] }],
    });
    expect(out.results?.[3]).toMatchObject({ release: { status: 'found' } });
    expect(out.results?.[4]).not.toHaveProperty('release');
    expect(out.results?.[5]).toMatchObject({
      error: 'OSV could not retrieve advisory GO-FAIL-TARGET.',
      vulnerable: false,
    });
    expect(depsBatchKeys).toEqual([
      { system: 'GO', name: 'github.com/gin-gonic/gin', version: 'v1.9.1' },
    ]);
    expect(JSON.stringify(reply.structuredContent)).not.toContain('releaseName');

    const text = contentText(reply);
    expect(text).toContain('GO-2026-5775');
    expect(text).toContain('GHSA-9g5q-2w5x-hmxf');
    expect(text).toContain('Same as');
    expect(text).toContain('→ fix: 1.21.9, 1.22.2');
    expect(text).not.toContain('Ubuntu names');

    const rowPage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/0/vulns' },
    });
    expect(rowPage.structuredContent).toMatchObject({
      page: {
        entries: [
          { value: { id: 'GO-2026-5775', fixedVersions: ['5.3.0'] } },
          { value: { id: 'GO-2026-5777', fixedVersions: ['5.3.0'] } },
          { value: { id: 'GHSA-9g5q-2w5x-hmxf', fixedVersions: ['5.3.0'] } },
        ],
      },
    });
    expect(contentText(rowPage)).toContain('GHSA-9g5q-2w5x-hmxf');
  });

  it('populates fixedVersions and affected-level severity for package-less GIT advisories in batch while isolating packaged and multi-repo entries (#109)', async () => {
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService();
    depsDevModule.initDepsDevService();

    const curl0853 = loadOsvRecord('CURL-CVE-2024-0853');
    const curl11053 = loadOsvRecord('CURL-CVE-2024-11053');
    const curl2004 = loadOsvRecord('CURL-CVE-2024-2004');
    const curlGitOnly = loadOsvRecord('CVE-2025-14524');
    const pysecVllm = loadOsvRecord('PYSEC-2025-62');
    const multiRepoReal = loadOsvRecord('CVE-2016-0718');
    const curlAffectedSev = {
      id: 'CURL-AFFECTED-SEV-BATCH',
      summary: 'Package-less GIT advisory with affected-level CVSS only',
      affected: [
        {
          severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' }],
          ranges: [
            { type: 'SEMVER', events: [{ introduced: '8.5.0' }, { fixed: '8.6.0' }] },
            {
              type: 'GIT',
              repo: 'https://github.com/curl/curl.git',
              events: [{ introduced: '0' }],
            },
          ],
        },
      ],
    };
    const multiRepoScoped = {
      id: 'CVE-2016-0718-BATCH',
      summary: 'Multi-repo package-less GIT advisory with distinct fixes',
      affected: [
        {
          ranges: [
            { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.2.0' }] },
            {
              type: 'GIT',
              repo: 'https://github.com/libexpat/libexpat',
              events: [{ introduced: '0' }],
            },
          ],
        },
        {
          ranges: [
            { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '3.5.2' }] },
            {
              type: 'GIT',
              repo: 'https://github.com/python/cpython',
              events: [{ introduced: '0' }],
            },
          ],
        },
      ],
    };
    const byId = new Map(
      [
        curl0853,
        curl11053,
        curl2004,
        curlGitOnly,
        curlAffectedSev,
        pysecVllm,
        multiRepoReal,
        multiRepoScoped,
      ].map((r) => [r.id, r]),
    );

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        if (parsed.hostname === 'api.deps.dev') return defaultDepsDevResponse(parsed, init);
        if (parsed.pathname.startsWith('/v1/vulns/')) {
          const id = decodeURIComponent(parsed.pathname.slice('/v1/vulns/'.length));
          return Response.json(byId.get(id) ?? {});
        }
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name?: string; ecosystem?: string } }>;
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
                    { id: 'CURL-AFFECTED-SEV-BATCH' },
                  ],
                };
              }
              if (
                q.package.ecosystem === 'GIT' &&
                q.package.name === 'https://github.com/python/cpython'
              ) {
                return {
                  vulns: [
                    { id: 'PYSEC-2025-62' },
                    { id: 'CVE-2016-0718' },
                    { id: 'CVE-2016-0718-BATCH' },
                  ],
                };
              }
              if (
                q.package.ecosystem === 'GIT' &&
                q.package.name === 'https://github.com/libexpat/libexpat'
              ) {
                return { vulns: [{ id: 'CVE-2016-0718-BATCH' }] };
              }
              return {};
            }),
          });
        }
        return Response.json({});
      }),
    );

    const packages = [
      { name: 'https://github.com/curl/curl', ecosystem: 'GIT', version: '8.5.0' },
      { purl: 'pkg:github/curl/curl@8.5.0' },
      { name: 'https://github.com/python/cpython', ecosystem: 'GIT', version: '3.12.0' },
      { purl: 'pkg:github/libexpat/libexpat@2.1.0' },
    ];
    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.isError).not.toBe(true);
    const out = osvQueryBatch.output.parse(reply.structuredContent);

    const expectedCurlVulns = [
      { id: 'CURL-CVE-2024-0853', fixedVersions: ['8.6.0'] },
      { id: 'CURL-CVE-2024-11053', fixedVersions: ['8.11.1'] },
      { id: 'CURL-CVE-2024-2004', fixedVersions: ['8.7.0'] },
      { id: 'CVE-2025-14524', fixedVersions: [] },
      {
        id: 'CURL-AFFECTED-SEV-BATCH',
        fixedVersions: ['8.6.0'],
        severityLabel: 'HIGH',
        severitySource: {
          type: 'CVSS_V3',
          score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
          computedScore: 7.5,
        },
      },
    ];
    expect(out.results?.[0]?.vulns).toMatchObject(expectedCurlVulns);
    expect(out.results?.[1]?.vulns).toMatchObject(expectedCurlVulns);
    expect(out.results?.[2]?.vulns).toMatchObject([
      { id: 'PYSEC-2025-62', fixedVersions: [] },
      { id: 'CVE-2016-0718', fixedVersions: [] },
      { id: 'CVE-2016-0718-BATCH', fixedVersions: ['3.5.2'] },
    ]);
    expect(out.results?.[3]?.vulns).toMatchObject([
      { id: 'CVE-2016-0718-BATCH', fixedVersions: ['2.2.0'] },
    ]);

    const text = contentText(reply);
    expect(text).toContain('→ fix: 8.6.0');
    expect(text).toContain('→ fix: 8.11.1');
    expect(text).toContain('→ fix: 8.7.0');
    expect(text).toContain('→ fix: 3.5.2');
    expect(text).toContain('→ fix: 2.2.0');
    expect(text).toContain('Severity source: CVSS_V3');
    expect(text).not.toContain('→ fix: 0.7.2');

    const page = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/1/vulns' },
    });
    expect(page.structuredContent).toMatchObject({
      page: {
        entries: expect.arrayContaining([
          expect.objectContaining({
            value: expect.objectContaining({
              id: 'CURL-CVE-2024-0853',
              fixedVersions: ['8.6.0'],
            }),
          }),
        ]),
      },
    });
  });

  it('expands pkg:github rows across GIT and GitHub Actions in batch with KEV, dual inconclusive ranges, 404 re-read, and plain GIT isolation (#112)', async () => {
    vi.restoreAllMocks();
    osvApiModule.initOsvApiService();
    depsDevModule.initDepsDevService();

    const reviewdogAdv = loadOsvRecord('GHSA-qmg3-hpqr-gqvc');
    const downloadAdv = loadOsvRecord('GHSA-cxww-7g56-2vh6');
    const tjGit = loadOsvRecord('CVE-2025-30066');
    const tjGha = loadOsvRecord('GHSA-mrrh-fwg8-r2c3');
    const tjOldGha = loadOsvRecord('GHSA-mcph-m25j-8j63');
    const azureAdv = loadOsvRecord('GHSA-p756-rfxh-x63h');
    const sonarGit = loadOsvRecord('CVE-2025-59844');
    const sonarGha1 = loadOsvRecord('GHSA-5xq9-5g24-4g6f');
    const sonarGha2 = loadOsvRecord('GHSA-f79p-9c5r-xg88');

    const byId = new Map(
      [
        reviewdogAdv,
        downloadAdv,
        tjGit,
        tjGha,
        tjOldGha,
        azureAdv,
        sonarGit,
        sonarGha1,
        sonarGha2,
      ].map((r) => [r.id, r]),
    );
    const rereadBodies: Array<{ package: { name?: string; ecosystem?: string } }> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'www.cisa.gov') {
          return Response.json({
            vulnerabilities: [{ cveID: 'CVE-2025-30154', dateAdded: '2025-03-20' }],
          });
        }
        if (parsed.hostname === 'api.deps.dev') return defaultDepsDevResponse(parsed, init);
        if (parsed.pathname.startsWith('/v1/vulns/')) {
          const id = decodeURIComponent(parsed.pathname.slice('/v1/vulns/'.length));
          if (id === 'GHSA-ABSENT-GHA' || id === 'CVE-ABSENT-GIT') {
            return new Response('not found', { status: 404 });
          }
          return Response.json(byId.get(id) ?? {});
        }
        if (parsed.pathname === '/v1/query') {
          const body = JSON.parse(String(init?.body)) as (typeof rereadBodies)[number];
          rereadBodies.push(body);
          if (
            body.package.ecosystem === 'GitHub Actions' &&
            body.package.name === 'actions/reread-action'
          ) {
            return Response.json({ vulns: [downloadAdv] });
          }
          return Response.json({});
        }
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name?: string; ecosystem?: string }; version?: string }>;
          };
          return Response.json({
            results: queries.map((q) => {
              if (q.package.ecosystem === 'GitHub Actions') {
                if (q.package.name === 'reviewdog/action-setup') {
                  return { vulns: [{ id: 'GHSA-qmg3-hpqr-gqvc' }] };
                }
                if (q.package.name === 'actions/download-artifact') {
                  return { vulns: [{ id: 'GHSA-cxww-7g56-2vh6' }] };
                }
                if (q.package.name === 'tj-actions/changed-files') {
                  return {
                    vulns: [{ id: 'GHSA-mrrh-fwg8-r2c3' }, { id: 'GHSA-mcph-m25j-8j63' }],
                  };
                }
                if (q.package.name === 'Azure/setup-kubectl') {
                  return { vulns: [{ id: 'GHSA-p756-rfxh-x63h' }] };
                }
                if (q.package.name === 'SonarSource/sonarqube-scan-action') {
                  return {
                    vulns: [{ id: 'GHSA-5xq9-5g24-4g6f' }, { id: 'GHSA-f79p-9c5r-xg88' }],
                  };
                }
                if (q.package.name === 'actions/reread-action') {
                  return { vulns: [{ id: 'GHSA-ABSENT-GHA' }] };
                }
                return {};
              }
              if (q.package.ecosystem === 'GIT') {
                if (
                  q.package.name === 'https://github.com/tj-actions/changed-files' &&
                  q.version === '45.0.7'
                ) {
                  return { vulns: [{ id: 'CVE-2025-30066' }] };
                }
                if (
                  q.package.name === 'https://github.com/sonarsource/sonarqube-scan-action' &&
                  q.version === '5.0.0'
                ) {
                  return { vulns: [{ id: 'CVE-2025-59844' }] };
                }
                if (q.package.name === 'https://github.com/org/git-404') {
                  return { vulns: [{ id: 'CVE-ABSENT-GIT' }] };
                }
              }
              return {};
            }),
          });
        }
        return Response.json({});
      }),
    );

    const packages = [
      { purl: 'pkg:github/reviewdog/action-setup@v1' },
      { purl: 'pkg:github/actions/download-artifact@v4.1.0' },
      { purl: 'pkg:github/actions/download-artifact@v4.1.3' },
      { purl: 'pkg:github/actions/download-artifact@v4' },
      { purl: 'pkg:github/tj-actions/changed-files@45.0.7' },
      { purl: 'pkg:github/Azure/setup-kubectl@2.0.0' },
      { purl: 'pkg:github/SonarSource/sonarqube-scan-action@5.0.0' },
      { purl: 'pkg:github/curl/curl@curl-99_0_0' },
      {
        name: 'https://github.com/actions/download-artifact',
        ecosystem: 'GIT',
        version: 'v4.1.0',
      },
    ];
    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(reply.isError).not.toBe(true);
    const out = osvQueryBatch.output.parse(reply.structuredContent);

    expect(out.results?.[0]).toMatchObject({
      vulnerable: true,
      vulns: [
        {
          id: 'GHSA-qmg3-hpqr-gqvc',
          knownExploited: [{ cveId: 'CVE-2025-30154', dateAdded: '2025-03-20' }],
        },
      ],
    });
    expect(out.results?.[0]).not.toHaveProperty('unverifiedGitTag');
    expect(out.results?.[0]).not.toHaveProperty('versionOrderingUnavailable');
    expect(out.results?.[1]).toMatchObject({
      vulnerable: true,
      vulns: [{ id: 'GHSA-cxww-7g56-2vh6', fixedVersions: ['4.1.3'], severityLabel: 'HIGH' }],
    });
    expect(out.results?.[2]).toMatchObject({
      vulnerable: false,
      unverifiedGitTag: true,
    });
    expect(out.results?.[2]).not.toHaveProperty('versionOrderingUnavailable');
    expect(out.results?.[3]).toMatchObject({
      vulnerable: false,
      unverifiedGitTag: true,
      versionOrderingUnavailable: true,
    });
    expect(out.results?.[4]).toMatchObject({
      vulnCount: 2,
      distinctVulnCount: 1,
      vulns: [
        { id: 'CVE-2025-30066', fixedVersions: [], sameAs: ['GHSA-mrrh-fwg8-r2c3'] },
        { id: 'GHSA-mrrh-fwg8-r2c3', fixedVersions: ['46.0.1'], sameAs: ['CVE-2025-30066'] },
      ],
    });
    expect(out.results?.[5]).toMatchObject({
      vulns: [{ id: 'GHSA-p756-rfxh-x63h', fixedVersions: ['3'] }],
    });
    expect(out.results?.[6]).toMatchObject({
      vulnCount: 3,
      distinctVulnCount: 2,
      vulns: [
        { id: 'CVE-2025-59844', sameAs: ['GHSA-5xq9-5g24-4g6f'] },
        { id: 'GHSA-5xq9-5g24-4g6f', fixedVersions: ['6.0.0'], sameAs: ['CVE-2025-59844'] },
        { id: 'GHSA-f79p-9c5r-xg88', fixedVersions: ['5.3.1'] },
      ],
    });
    expect(out.results?.[7]).toMatchObject({ vulnerable: false, unverifiedGitTag: true });
    expect(out.results?.[7]).not.toHaveProperty('versionOrderingUnavailable');
    expect(out.results?.[8]).toMatchObject({ vulnerable: false, unverifiedGitTag: true });
    expect(out.results?.[8]).not.toHaveProperty('versionOrderingUnavailable');

    expect(out.summary).toMatchObject({
      totalPackages: 9,
      vulnerableCount: 5,
      cleanCount: 0,
      errorCount: 0,
      vulnerableRows: [0, 1, 4, 5, 6],
      knownExploitedRows: [0],
      unverifiedGitTagRowRanges: '2-3,7-8',
      versionOrderingUnavailableRowRanges: '3',
    });

    const text = contentText(reply);
    expect(text).toContain('unverifiedGitTagRowRanges: 2-3,7-8');
    expect(text).toContain('versionOrderingUnavailableRowRanges: 3');
    expect(text).toContain('Known exploited (CISA KEV)');
    expect(text).toContain('CVE-2025-30154');
    expect(text).toContain(UNVERIFIED_GIT_TAG);
    expect(text).toContain(VERSION_ORDERING_UNAVAILABLE);
    expect(text).not.toContain('GHSA-mcph-m25j-8j63');

    // /results/3 paging preserves both unverifiedGitTag and versionOrderingUnavailable
    const row3Page = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/3' },
    });
    expect(osvQueryBatch.output.parse(row3Page.structuredContent).page?.entries).toEqual(
      expect.arrayContaining([
        { key: 'unverifiedGitTag', value: true },
        { key: 'versionOrderingUnavailable', value: true },
      ]),
    );

    // 404 /v1/vulns re-reads via /v1/query for GitHub Actions target only; GIT 404 fails the row
    const rereadReply = await runToolContract(osvQueryBatch, {
      packages: [
        { purl: 'pkg:github/actions/reread-action@v4.1.0' },
        { purl: 'pkg:github/org/git-404@v1.0.0' },
      ],
    });
    const rereadOut = osvQueryBatch.output.parse(rereadReply.structuredContent);
    expect(rereadOut.results?.[0]).toMatchObject({
      error: null,
      vulnerable: false,
      unverifiedGitTag: true,
    });
    expect(rereadOut.results?.[1]).toMatchObject({
      error: 'OSV could not retrieve advisory CVE-ABSENT-GIT.',
      vulnerable: false,
    });
    expect(rereadBodies).toEqual([
      { package: { name: 'actions/reread-action', ecosystem: 'GitHub Actions' } },
    ]);
  });
});
