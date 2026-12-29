/**
 * @fileoverview Tests for OsvApiService — HTTP fetch, normalization, and error handling.
 * @module tests/services/osv-api-service.test
 */

import { readdirSync } from 'node:fs';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { gitTargetNames, normalizeGitWireUrl } from '@/services/osv-api/git-url.js';
import {
  NOT_FOUND_ALIAS_PREFIX,
  OsvApiService,
  parseNotFoundAliases,
} from '@/services/osv-api/osv-api-service.js';
import { packageBody, resolvePackage } from '@/services/osv-api/package-identifier.js';
import { encodeQueryCursor, encodeSourceCursor } from '@/services/osv-api/query-cursor.js';
import type { RawOsvVulnerability } from '@/services/osv-api/types.js';
import { defaultCisaKevResponse, loadOsvRecord, stubOsvApi } from '../helpers/osv-fixtures.js';

// ---------------------------------------------------------------------------
// Fixture responses
// ---------------------------------------------------------------------------

const QUERY_RESPONSE_WITH_VULN = {
  vulns: [
    {
      id: 'GHSA-29mw-wpgm-hmr9',
      summary: 'Prototype Pollution in lodash',
      details: 'lodash before 4.17.21 allows prototype pollution.',
      aliases: ['CVE-2020-28500'],
      published: '2022-01-06T20:30:46Z',
      modified: '2025-09-29T21:12:31Z',
      schema_version: '1.7.3',
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L' }],
      database_specific: {
        severity: 'MODERATE',
        cwe_ids: ['CWE-1333'],
      },
      affected: [
        {
          package: { name: 'lodash', ecosystem: 'npm', purl: 'pkg:npm/lodash' },
          ranges: [
            {
              type: 'SEMVER',
              events: [{ introduced: '0' }, { fixed: '4.17.21' }],
            },
          ],
        },
      ],
      references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2020-28500' }],
    },
  ],
};

const EMPTY_QUERY_RESPONSE = {}; // OSV returns {} (not { vulns: [] }) when nothing found

const INVALID_ECOSYSTEM_RESPONSE = { code: 3, message: 'Invalid ecosystem.' };

const VULN_DETAIL_RESPONSE = QUERY_RESPONSE_WITH_VULN.vulns[0]!;

const VULN_NOT_FOUND_RESPONSE = { code: 5, message: 'Bug not found.' };

// ---------------------------------------------------------------------------
// Fetch mock helper
// ---------------------------------------------------------------------------

function jsonResponse(status: number, body: unknown, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function mockFetch(
  responses: Array<{ status: number; body: unknown; headers?: Record<string, string> }>,
) {
  let callIndex = 0;
  return vi.fn().mockImplementation((url?: string | URL) => {
    if (url !== undefined && new URL(String(url)).hostname === 'www.cisa.gov') {
      return Promise.resolve(defaultCisaKevResponse());
    }
    const res = responses[callIndex++];
    if (!res) throw new Error('Unexpected fetch call');
    return Promise.resolve(jsonResponse(res.status, res.body, res.headers));
  });
}

describe('OsvApiService', () => {
  let service: OsvApiService;

  beforeEach(() => {
    service = new OsvApiService({ timeoutMs: 5000 });
    vi.restoreAllMocks();
  });

  describe('queryPackage', () => {
    it('returns normalized vulns for a vulnerable package', async () => {
      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: QUERY_RESPONSE_WITH_VULN }]));
      const ctx = createMockContext();
      const result = await service.queryPackage('lodash', 'npm', '4.17.1', ctx);

      expect(result.invalid).toBe(false);
      if (result.invalid) return;
      expect(result.vulns).toHaveLength(1);
      const vuln = result.vulns[0]!;
      expect(vuln.id).toBe('GHSA-29mw-wpgm-hmr9');
      expect(vuln.aliases).toEqual(['CVE-2020-28500']);
      expect(vuln.severityLabel).toBe('MODERATE');
      expect(vuln.fixedVersions).toEqual(['4.17.21']);
      expect(vuln.cweIds).toEqual(['CWE-1333']);
    });

    it('returns empty vulns array when OSV returns {} (no vulns key)', async () => {
      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: EMPTY_QUERY_RESPONSE }]));
      const ctx = createMockContext();
      const result = await service.queryPackage('lodash', 'npm', '99.99.99', ctx);

      expect(result.invalid).toBe(false);
      if (result.invalid) return;
      expect(result.vulns).toHaveLength(0);
    });

    it('returns invalid: true for HTTP 400 (invalid ecosystem)', async () => {
      const fetch = mockFetch([{ status: 400, body: INVALID_ECOSYSTEM_RESPONSE }]);
      vi.stubGlobal('fetch', fetch);
      const ctx = createMockContext();
      const result = await service.queryPackage('lodash', 'NPM', '4.17.1', ctx);

      expect(result.invalid).toBe(true);
      if (!result.invalid) return;
      expect(result.message).toBe('Invalid ecosystem.');
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('extracts affected ranges correctly', async () => {
      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: QUERY_RESPONSE_WITH_VULN }]));
      const ctx = createMockContext();
      const result = await service.queryPackage('lodash', 'npm', '4.17.1', ctx);

      if (result.invalid) return;
      const vuln = result.vulns[0]!;
      expect(vuln.affectedRanges).toHaveLength(1);
      expect(vuln.affectedRanges[0]!.rangeType).toBe('SEMVER');
      expect(vuln.affectedRanges[0]!.introduced).toBe('0');
      expect(vuln.affectedRanges[0]!.fixed).toBe('4.17.21');
    });
  });

  describe('getVulnerability', () => {
    it('returns normalized full record for a known ID', async () => {
      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: VULN_DETAIL_RESPONSE }]));
      const ctx = createMockContext();
      const result = await service.getVulnerability('GHSA-29mw-wpgm-hmr9', ctx);

      expect(result.found).toBe(true);
      if (!result.found) return;
      expect(result.vulnerability.id).toBe('GHSA-29mw-wpgm-hmr9');
      expect(result.vulnerability.aliases).toEqual(['CVE-2020-28500']);
    });

    it('returns found: false with empty aliases for a plain HTTP 404', async () => {
      const fetch = mockFetch([{ status: 404, body: VULN_NOT_FOUND_RESPONSE }]);
      vi.stubGlobal('fetch', fetch);
      const ctx = createMockContext();
      const result = await service.getVulnerability('GHSA-xxxx-xxxx-xxxx', ctx);
      expect(result).toEqual({ found: false, aliases: [] });
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('extracts deduplicated alias IDs in upstream order from a 404 alias body', async () => {
      const fetch = mockFetch([
        {
          status: 404,
          body: {
            code: 5,
            message: `${NOT_FOUND_ALIAS_PREFIX}BIT-dotnet-2026-42899  BIT-dotnet-sdk-2026-42899 BIT-dotnet-2026-42899 GHSA-9v76-4qcc-frgh `,
          },
        },
        {
          status: 404,
          body: {
            message: `${NOT_FOUND_ALIAS_PREFIX}MAL-2025-47141`,
          },
        },
      ]);
      vi.stubGlobal('fetch', fetch);
      await expect(
        service.getVulnerability('CVE-2026-42899', createMockContext()),
      ).resolves.toEqual({
        found: false,
        aliases: ['BIT-dotnet-2026-42899', 'BIT-dotnet-sdk-2026-42899', 'GHSA-9v76-4qcc-frgh'],
      });
      await expect(
        service.getVulnerability('GHSA-qjqf-7j6f-82c4', createMockContext()),
      ).resolves.toEqual({
        found: false,
        aliases: ['MAL-2025-47141'],
      });
      expect(fetch).toHaveBeenCalledTimes(2);
    });

    it.each([
      ['null', null],
      ['array', []],
      ['string', 'not found'],
      ['missing message', { code: 5 }],
      ['numeric message', { code: 5, message: 123 }],
      ['non-5 code', { code: 3, message: `${NOT_FOUND_ALIAS_PREFIX}GHSA-1` }],
      ['string code', { code: '5', message: `${NOT_FOUND_ALIAS_PREFIX}GHSA-1` }],
      ['plain message', { code: 5, message: 'Vulnerability not found' }],
      ['missing trailing space on prefix', { code: 5, message: NOT_FOUND_ALIAS_PREFIX.trimEnd() }],
      ['empty alias tail', { code: 5, message: NOT_FOUND_ALIAS_PREFIX }],
      ['whitespace-only alias tail', { code: 5, message: `${NOT_FOUND_ALIAS_PREFIX} \t\r\n ` }],
    ])('ignores 404 alias body with %s', (_label, payload) => {
      expect(parseNotFoundAliases(payload)).toEqual([]);
    });

    it('preserves prototype-named tokens safely and splits ASCII whitespace', () => {
      expect(
        parseNotFoundAliases({
          code: 5,
          message: `${NOT_FOUND_ALIAS_PREFIX}__proto__\tconstructor\r\ntoString __proto__`,
        }),
      ).toEqual(['__proto__', 'constructor', 'toString']);
    });

    it('parses 404 alias payloads linearly across a 64-fold input span', () => {
      const shapes = [
        (size: number) => `${NOT_FOUND_ALIAS_PREFIX}${'CVE-'.repeat(size / 4)}`,
        (size: number) => `${NOT_FOUND_ALIAS_PREFIX}${'['.repeat(size)}`,
        (size: number) => `${NOT_FOUND_ALIAS_PREFIX}${' '.repeat(size)}GHSA-1`,
        (size: number) => `${NOT_FOUND_ALIAS_PREFIX}${' \t '.repeat(Math.floor(size / 3))}`,
        (size: number) =>
          `${NOT_FOUND_ALIAS_PREFIX}${'CVE-1 GHSA-2 '.repeat(Math.floor(size / 13))}`,
        (size: number) => `${NOT_FOUND_ALIAS_PREFIX}${'1-'.repeat(size / 2)}`,
        (size: number) => `${NOT_FOUND_ALIAS_PREFIX}${'§1 x'.repeat(size)}\ny`,
        (size: number) => `${NOT_FOUND_ALIAS_PREFIX}${'  \r\n'.repeat(size)}`,
      ];
      const measure = (run: () => void) => {
        const start = process.threadCpuUsage();
        for (let i = 0; i < 8; i++) run();
        const { user, system } = process.threadCpuUsage(start);
        return (user + system) / 8;
      };
      for (const build of shapes) {
        const run = (size: number) => {
          const payload = { code: 5, message: build(size) };
          return () => {
            parseNotFoundAliases(payload);
          };
        };
        const base = run(5_000);
        for (const size of [10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
          const sample = run(size);
          let leastGrowth = Number.POSITIVE_INFINITY;
          for (let trial = 0; trial < 5; trial++) {
            const baseline = measure(base);
            const cpu = measure(sample);
            if (baseline > 0) leastGrowth = Math.min(leastGrowth, cpu / baseline);
          }
          expect(leastGrowth).toBeLessThan(4 * (size / 5_000));
        }
      }
    }, 0);
  });

  describe('framework HTTP handling', () => {
    it('retries transient OSV failures for three total attempts and preserves Retry-After', async () => {
      const fetch = mockFetch([
        { status: 503, body: { error: 'temporary outage' }, headers: { 'Retry-After': '0' } },
        { status: 503, body: { error: 'temporary outage' }, headers: { 'Retry-After': '0' } },
        { status: 503, body: { error: 'temporary outage' }, headers: { 'Retry-After': '0' } },
      ]);
      vi.stubGlobal('fetch', fetch);

      await expect(
        service.queryPackage('lodash', 'npm', '4.17.1', createMockContext()),
      ).rejects.toMatchObject({
        data: expect.objectContaining({ retryAfter: 0, retryAttempts: 3, status: 503 }),
      });
      expect(fetch).toHaveBeenCalledTimes(3);
    });

    it('stops immediately when the caller cancels instead of retrying', async () => {
      const controller = new AbortController();
      controller.abort();
      const fetch = vi
        .fn()
        .mockImplementation(() =>
          Promise.reject(new DOMException('The operation was aborted.', 'AbortError')),
        );
      vi.stubGlobal('fetch', fetch);

      await expect(
        service.queryPackage(
          'lodash',
          'npm',
          '4.17.1',
          createMockContext({ signal: controller.signal }),
        ),
      ).rejects.toThrow();
      expect(fetch).not.toHaveBeenCalled();
    });
  });

  describe('queryBatch', () => {
    it('returns partial-success results across packages', async () => {
      vi.stubGlobal(
        'fetch',
        mockFetch([
          {
            status: 400,
            body: { code: 3, message: 'error in query at index 2: Invalid ecosystem.' },
          },
          { status: 200, body: { results: [{ vulns: [{ id: VULN_DETAIL_RESPONSE.id }] }, {}] } },
          { status: 200, body: VULN_DETAIL_RESPONSE },
        ]),
      );

      const ctx = createMockContext();
      const results = await service.queryBatch(
        [
          { name: 'lodash', ecosystem: 'npm', version: '4.17.1' },
          { name: 'express', ecosystem: 'npm', version: '4.18.0' },
          { name: 'requests', ecosystem: 'NPM', version: '2.0.0' },
        ],
        ctx,
      );

      expect(results).toHaveLength(3);
      expect(results[0]!.vulns).toHaveLength(1);
      expect(results[0]!.error).toBeNull();
      expect(results[1]!.vulns).toHaveLength(0);
      expect(results[1]!.error).toBeNull();
      // Third package got invalid ecosystem error surfaced inline
      expect(results[2]!.vulns).toHaveLength(0);
      expect(results[2]!.error).toBeTruthy();
    });

    it('surfaces CVE aliases in batch brief from advisory enrichment', async () => {
      // Native preflight supplies IDs; the raw advisory GET supplies aliases.
      vi.stubGlobal(
        'fetch',
        mockFetch([
          { status: 200, body: { results: [{ vulns: [{ id: VULN_DETAIL_RESPONSE.id }] }] } },
          { status: 200, body: VULN_DETAIL_RESPONSE },
        ]),
      );

      const ctx = createMockContext();
      const results = await service.queryBatch(
        [{ name: 'lodash', ecosystem: 'npm', version: '4.17.1' }],
        ctx,
      );

      expect(results[0]!.vulns).toHaveLength(1);
      expect(results[0]!.vulns[0]!.aliases).toEqual(['CVE-2020-28500']);
      expect(results[0]!.error).toBeNull();
    });
  });

  describe('queryBatch concurrency', () => {
    /** Build packages p0..p{n-1} for concurrency tests. */
    function makePackages(n: number) {
      return Array.from({ length: n }, (_, i) => ({
        name: `p${i}`,
        ecosystem: 'npm',
        version: '1.0.0',
      }));
    }

    it('preserves positional result mapping under out-of-order completion', async () => {
      const total = 6;
      // Even-indexed packages are vulnerable, odd are clean; higher indices resolve
      // sooner (delay = total - idx) so completion order is the reverse of input order.
      // A positional bug (writing results in completion order) would scramble the parities.
      vi.stubGlobal(
        'fetch',
        vi.fn().mockImplementation((url: string, init: RequestInit) => {
          const parsed = new URL(url);
          if (parsed.hostname === 'www.cisa.gov') {
            return Promise.resolve(defaultCisaKevResponse());
          }
          if (parsed.pathname === '/v1/querybatch') {
            const queries = JSON.parse(String(init.body)).queries as Array<{
              package: { name: string };
            }>;
            return Promise.resolve(
              jsonResponse(200, {
                results: queries.map(({ package: pkg }) =>
                  Number(pkg.name.slice(1)) % 2 === 0 ? { vulns: [{ id: pkg.name }] } : {},
                ),
              }),
            );
          }
          const idx = Number(parsed.pathname.split('/').at(-1)!.slice(1));
          return new Promise((resolve) =>
            setTimeout(
              () => resolve(jsonResponse(200, { ...VULN_DETAIL_RESPONSE, id: `p${idx}` })),
              total - idx,
            ),
          );
        }),
      );

      const svc = new OsvApiService({ timeoutMs: 5000, batchConcurrency: 2 });
      const ctx = createMockContext();
      const results = await svc.queryBatch(makePackages(total), ctx);

      expect(results).toHaveLength(total);
      results.forEach((r, i) => {
        expect(r.name).toBe(`p${i}`);
        expect(r.error).toBeNull();
        expect(r.vulns.length > 0).toBe(i % 2 === 0);
      });
    });

    it('never exceeds the configured concurrency cap', async () => {
      const cap = 3;
      const total = 12;
      let inFlight = 0;
      let maxInFlight = 0;
      vi.stubGlobal(
        'fetch',
        vi.fn().mockImplementation((url: string, init: RequestInit) => {
          if (new URL(url).pathname === '/v1/querybatch') {
            const queries = JSON.parse(String(init.body)).queries as Array<{
              package: { name: string };
            }>;
            return Promise.resolve(
              jsonResponse(200, {
                results: queries.map(({ package: pkg }) => ({ vulns: [{ id: pkg.name }] })),
              }),
            );
          }
          inFlight++;
          maxInFlight = Math.max(maxInFlight, inFlight);
          return new Promise((resolve) =>
            setTimeout(() => {
              inFlight--;
              resolve(jsonResponse(200, { id: new URL(url).pathname.split('/').at(-1) }));
            }, 5),
          );
        }),
      );

      const svc = new OsvApiService({ timeoutMs: 5000, batchConcurrency: cap });
      const ctx = createMockContext();
      const results = await svc.queryBatch(makePackages(total), ctx);

      expect(results).toHaveLength(total);
      expect(maxInFlight).toBeLessThanOrEqual(cap);
      // More packages than the cap, so the pool saturates exactly at the cap.
      expect(maxInFlight).toBe(cap);
    });

    it('honors a custom concurrency cap (cap of 1 serializes requests)', async () => {
      let inFlight = 0;
      let maxInFlight = 0;
      vi.stubGlobal(
        'fetch',
        vi.fn().mockImplementation((url: string, init: RequestInit) => {
          if (new URL(url).pathname === '/v1/querybatch') {
            const queries = JSON.parse(String(init.body)).queries as Array<{
              package: { name: string };
            }>;
            return Promise.resolve(
              jsonResponse(200, {
                results: queries.map(({ package: pkg }) => ({ vulns: [{ id: pkg.name }] })),
              }),
            );
          }
          inFlight++;
          maxInFlight = Math.max(maxInFlight, inFlight);
          return new Promise((resolve) =>
            setTimeout(() => {
              inFlight--;
              resolve(jsonResponse(200, { id: new URL(url).pathname.split('/').at(-1) }));
            }, 3),
          );
        }),
      );

      const svc = new OsvApiService({ timeoutMs: 5000, batchConcurrency: 1 });
      const ctx = createMockContext();
      const results = await svc.queryBatch(makePackages(5), ctx);

      expect(results).toHaveLength(5);
      expect(maxInFlight).toBe(1);
    });
  });

  describe('normalization', () => {
    it('normalizes lastAffected range event (no fix exists)', async () => {
      const responseWithLastAffected = {
        vulns: [
          {
            id: 'RUSTSEC-2024-0001',
            summary: 'No fix available',
            details: '',
            aliases: [],
            published: '2024-01-01T00:00:00Z',
            modified: '2024-01-10T00:00:00Z',
            schema_version: '1.7.3',
            severity: [],
            affected: [
              {
                package: { name: 'unsafe-lib', ecosystem: 'crates.io' },
                ranges: [
                  {
                    type: 'SEMVER',
                    events: [{ introduced: '0' }, { last_affected: '1.2.3' }],
                  },
                ],
              },
            ],
            references: [],
          },
        ],
      };

      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: responseWithLastAffected }]));
      const ctx = createMockContext();
      const result = await service.queryPackage('unsafe-lib', 'crates.io', '1.2.0', ctx);

      expect(result.invalid).toBe(false);
      if (result.invalid) return;

      const vuln = result.vulns[0]!;
      expect(vuln.fixedVersions).toHaveLength(0); // no fix
      const range = vuln.affectedRanges[0]!;
      expect(range.lastAffected).toBe('1.2.3');
      expect(range.fixed).toBeUndefined();
      expect(range.introduced).toBe('0');
    });

    it('handles sparse upstream vuln with no affected, no severity, no aliases', async () => {
      const sparseResponse = {
        vulns: [
          {
            id: 'PYSEC-2024-999',
            summary: 'Sparse record',
            // No: details, aliases, severity, affected, references, database_specific, schema_version
          },
        ],
      };

      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: sparseResponse }]));
      const ctx = createMockContext();
      const result = await service.queryPackage('some-pkg', 'PyPI', '1.0.0', ctx);

      expect(result.invalid).toBe(false);
      if (result.invalid) return;

      const vuln = result.vulns[0]!;
      expect(vuln.id).toBe('PYSEC-2024-999');
      expect(vuln.aliases).toEqual([]);
      expect(vuln.severity).toEqual([]);
      expect(vuln.severityLabel).toBeNull();
      expect(vuln.affectedRanges).toEqual([]);
      expect(vuln.fixedVersions).toEqual([]);
      expect(vuln.cweIds).toEqual([]);
      expect(vuln.references).toEqual([]);
      expect(vuln.details).toBe('');
      expect(vuln.schemaVersion).toBe('');
    });

    it('surfaces affected entries with no package identity (CVE GIT-range-only records)', async () => {
      // #13: Live CVE records (e.g. CVE-2020-28500) have affected entries with no `package`
      // field — only a GIT range. Normalization must PRESERVE these (empty packageName/
      // ecosystem, the GIT repo, and ordered events) so the only affected source range is
      // not silently lost.
      const cveStyleResponse = {
        vulns: [
          {
            id: 'CVE-2020-28500',
            summary: null, // CVE records often have no summary
            details: 'Lodash versions prior to 4.17.21 are vulnerable.',
            aliases: ['GHSA-29mw-wpgm-hmr9'],
            published: '2021-02-15T11:15:12Z',
            modified: '2026-04-10T04:25:46Z',
            schema_version: '1.7.5',
            severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L' }],
            // No database_specific — CVE record, no GHSA severity label
            affected: [
              {
                // No `package` field — GIT-range-only entry (real CVE shape)
                ranges: [
                  {
                    type: 'GIT',
                    repo: 'https://github.com/lodash/lodash',
                    events: [{ introduced: '0' }, { fixed: 'c6e281b' }],
                  },
                ],
              },
            ],
            references: [],
          },
        ],
      };

      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: cveStyleResponse }]));
      const ctx = createMockContext();
      const result = await service.queryPackage('lodash', 'npm', '4.17.20', ctx);

      expect(result.invalid).toBe(false);
      if (result.invalid) return;

      const vuln = result.vulns[0]!;
      expect(vuln.id).toBe('CVE-2020-28500');
      // The package-less GIT entry is preserved, not dropped.
      expect(vuln.affected).toHaveLength(1);
      const entry = vuln.affected[0]!;
      expect(entry.packageName).toBe('');
      expect(entry.ecosystem).toBe('');
      const range = entry.ranges[0]!;
      expect(range.rangeType).toBe('GIT');
      expect(range.repo).toBe('https://github.com/lodash/lodash');
      // Ordered events preserved, in order.
      expect(range.events).toEqual([
        { type: 'introduced', value: '0' },
        { type: 'fixed', value: 'c6e281b' },
      ]);
      // The flat affectedRanges view surfaces the package-less range too.
      expect(vuln.affectedRanges).toHaveLength(1);
      expect(vuln.affectedRanges[0]!.repo).toBe('https://github.com/lodash/lodash');
      expect(vuln.affectedRanges[0]!.packageName).toBe('');
      // summary is null upstream → normalized to empty string
      expect(vuln.summary).toBe('');
      // No database_specific.severity — the label comes from the CVSS_V3 vector (5.3).
      expect(vuln.severityLabel).toBe('MODERATE');
      expect(vuln.severitySource).toMatchObject({ type: 'CVSS_V3', computedScore: 5.3 });
    });

    it('preserves explicit versions[] and multi-interval ordered events (#13)', async () => {
      const response = {
        vulns: [
          {
            id: 'GHSA-multi-interval',
            summary: 'Advisory with explicit versions and two intervals',
            schema_version: '1.7.3',
            affected: [
              {
                package: { name: 'lodash-rails', ecosystem: 'RubyGems' },
                versions: ['1.0.0', '1.0.1', '1.1.0'],
                ranges: [
                  {
                    type: 'ECOSYSTEM',
                    events: [
                      { introduced: '0' },
                      { fixed: '1.2.0' },
                      { introduced: '2.0.0' },
                      { fixed: '2.1.0' },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      };

      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: response }]));
      const ctx = createMockContext();
      const result = await service.queryPackage('lodash-rails', 'RubyGems', '1.0.0', ctx);
      if (result.invalid) return;

      const entry = result.vulns[0]!.affected[0]!;
      // Explicit affected versions preserved.
      expect(entry.versions).toEqual(['1.0.0', '1.0.1', '1.1.0']);
      // Ordered events preserve BOTH intervals — the scalar view would collapse them.
      expect(entry.ranges[0]!.events).toEqual([
        { type: 'introduced', value: '0' },
        { type: 'fixed', value: '1.2.0' },
        { type: 'introduced', value: '2.0.0' },
        { type: 'fixed', value: '2.1.0' },
      ]);
      // Scalar convenience view keeps the last-value collapse (back-compat, unchanged).
      expect(entry.ranges[0]!.introduced).toBe('2.0.0');
      expect(entry.ranges[0]!.fixed).toBe('2.1.0');
      // Flat range carries versions + ordered events as well.
      expect(result.vulns[0]!.affectedRanges[0]!.versions).toEqual(['1.0.0', '1.0.1', '1.1.0']);
      expect(result.vulns[0]!.affectedRanges[0]!.events).toHaveLength(4);
    });

    it('preserves the withdrawn timestamp when present, omits it otherwise (#14)', async () => {
      const withdrawnResponse = {
        id: 'CVE-2024-0968',
        summary: 'Withdrawn advisory',
        withdrawn: '2024-05-15T05:33:02.244296Z',
        schema_version: '1.7.3',
      };
      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: withdrawnResponse }]));
      let ctx = createMockContext();
      const withdrawn = await service.getVulnerability('CVE-2024-0968', ctx);
      expect(withdrawn.found && withdrawn.vulnerability.withdrawn).toBe(
        '2024-05-15T05:33:02.244296Z',
      );

      // An active advisory (no withdrawn field) must not carry the field.
      vi.stubGlobal('fetch', mockFetch([{ status: 200, body: VULN_DETAIL_RESPONSE }]));
      ctx = createMockContext();
      const active = await service.getVulnerability('GHSA-29mw-wpgm-hmr9', ctx);
      expect(active.found).toBe(true);
      if (active.found) expect(active.vulnerability.withdrawn).toBeUndefined();
    });
  });

  describe('fixedVersions scoped to the queried package (#16)', () => {
    /** Query one saved live record as `name` in `ecosystem`; returns that vuln. */
    async function queryRecord(id: string, name: string, ecosystem: string) {
      stubOsvApi({ query: () => [loadOsvRecord(id)] });
      const result = await service.queryPackage(name, ecosystem, '0', createMockContext());
      if (result.invalid) throw new Error(result.message);
      return result.vulns[0]!;
    }

    it.each(['Ubuntu:22.04:LTS', 'Ubuntu:22.04'])(
      'lists only the xz-utils Ubuntu 22.04 fix of a gzip + xz-utils advisory (%s)',
      async (ecosystem) => {
        const vuln = await queryRecord('UBUNTU-CVE-2022-1271', 'xz-utils', ecosystem);
        expect(vuln.fixedVersions).toEqual(['5.2.5-2ubuntu1']);
      },
    );

    it('lists the fix of every Ubuntu release for a bare Ubuntu query, and no gzip fix', async () => {
      const vuln = await queryRecord('UBUNTU-CVE-2022-1271', 'xz-utils', 'Ubuntu');
      expect(vuln.fixedVersions).toEqual([
        '5.1.1alpha+20120614-2ubuntu2.14.04.1+esm1',
        '5.1.1alpha+20120614-2ubuntu2.16.04.1+esm1',
        '5.2.2-1.3ubuntu0.1',
        '5.2.4-1ubuntu1.1',
        '5.2.5-2ubuntu1',
      ]);
    });

    it('lists every fixed event of a multi-interval range, in record order', async () => {
      const vuln = await queryRecord('PYSEC-2022-190', 'Django', 'PyPI');
      expect(vuln.fixedVersions).toEqual(['4.0.4', '3.2.13', '2.2.28']);
    });

    it('excludes GIT commit fixes but keeps the GIT range in affectedRanges', async () => {
      const vuln = await queryRecord('PYSEC-2022-304', 'Django', 'PyPI');
      expect(vuln.fixedVersions).toEqual(['3.2.16', '4.0.8', '4.1.2']);
      expect(vuln.affectedRanges.map((r) => r.rangeType)).toEqual(['GIT', 'ECOSYSTEM']);
      expect(vuln.affectedRanges[0]!.fixed).toBe('5b6b257fa7ec37ff27965358800c67e2dd11c924');
    });

    it('matches release-suffixed Debian entries from a base Debian query, one release from a suffixed one', async () => {
      expect(
        (await queryRecord('DEBIAN-CVE-2025-31115', 'xz-utils', 'Debian')).fixedVersions,
      ).toEqual(['5.4.1-1', '5.8.1-1']);
      expect(
        (await queryRecord('DEBIAN-CVE-2025-31115', 'xz-utils', 'Debian:12')).fixedVersions,
      ).toEqual(['5.4.1-1']);
    });

    it.each([
      ['GHSA-6757-jp84-gxfx', 'PyYAML', ['5.3.1']],
      ['GHSA-2jv5-9r88-3w3p', 'python_multipart', ['0.0.7']],
    ])('matches PyPI entries by PEP 503 name (%s queried as %s)', async (id, name, fixes) => {
      expect((await queryRecord(id, name, 'PyPI')).fixedVersions).toEqual(fixes);
    });

    it('returns an empty list, with no fallback to other entries, when no entry matches', async () => {
      const vuln = await queryRecord('UBUNTU-CVE-2022-1271', 'xz-utils', 'Alpine:v3.15');
      expect(vuln.fixedVersions).toEqual([]);
    });

    it('keeps every entry and range in affectedRanges, other packages included', async () => {
      const vuln = await queryRecord('UBUNTU-CVE-2022-1271', 'xz-utils', 'Ubuntu:22.04:LTS');
      expect(vuln.affectedRanges).toHaveLength(10);
      expect(vuln.affectedRanges.map((r) => r.packageName)).toEqual(
        Array.from({ length: 5 }, () => ['gzip', 'xz-utils']).flat(),
      );
      expect(vuln.affectedRanges.map((r) => r.fixed)).toContain('1.10-4ubuntu4');
    });

    it('carries the same list into a batch row as queryPackage does for the same tuple', async () => {
      stubOsvApi({ query: () => [loadOsvRecord('UBUNTU-CVE-2022-1271')] });
      const [row] = await service.queryBatch(
        [{ name: 'xz-utils', ecosystem: 'Ubuntu:22.04:LTS', version: '5.2.5-2build2' }],
        createMockContext(),
      );
      expect(row!.vulns[0]!.fixedVersions).toEqual(['5.2.5-2ubuntu1']);
    });

    it('does not attach fixedVersions to a record fetched by ID', async () => {
      stubOsvApi({ vuln: loadOsvRecord('UBUNTU-CVE-2022-1271') });
      const lookup = await service.getVulnerability('UBUNTU-CVE-2022-1271', createMockContext());
      expect(lookup.found).toBe(true);
      if (!lookup.found) return;
      expect(lookup.vulnerability).not.toHaveProperty('fixedVersions');
      expect(lookup.vulnerability.affected).toHaveLength(10);
    });
  });

  describe('severity passthrough and database_specific labels', () => {
    it('passes record-level severity entries through verbatim, Ubuntu priorities included', async () => {
      const record = loadOsvRecord('UBUNTU-CVE-2024-3094');
      stubOsvApi({ vuln: record });
      const lookup = await service.getVulnerability('UBUNTU-CVE-2024-3094', createMockContext());
      expect(lookup.found).toBe(true);
      if (!lookup.found) return;
      expect(lookup.vulnerability.severity).toEqual(record.severity);
      expect(lookup.vulnerability.severity.map((s) => s.type)).toEqual([
        'CVSS_V3',
        'CVSS_V3',
        'Ubuntu',
      ]);
    });

    it.each([
      ['moderate', 'MODERATE'],
      ['High', 'HIGH'],
      ['CRITICAL', 'CRITICAL'],
      ['low', 'LOW'],
    ])('labels database_specific.severity %s as %s in any case', async (published, label) => {
      stubOsvApi({ vuln: { id: 'X-1', database_specific: { severity: published } } });
      const lookup = await service.getVulnerability('X-1', createMockContext());
      expect(lookup.found && lookup.vulnerability.severityLabel).toBe(label);
    });
  });

  describe('severity derivation (#17)', () => {
    /** Fetch one record by ID through the real service. */
    async function getRecord(record: RawOsvVulnerability) {
      stubOsvApi({ vuln: record });
      const lookup = await service.getVulnerability(record.id ?? '', createMockContext());
      if (!lookup.found) throw new Error('expected a record');
      return lookup.vulnerability;
    }

    /** Query one record as `name` in `ecosystem` through the real service. */
    async function queryRecord(record: RawOsvVulnerability, name: string, ecosystem: string) {
      stubOsvApi({ query: () => [record] });
      const result = await service.queryPackage(name, ecosystem, '0', createMockContext());
      if (result.invalid) throw new Error(result.message);
      return result.vulns[0]!;
    }

    /** A synthetic record carrying only record-level severity entries. */
    const withSeverity = (severity: Array<{ type: string; score: string }>) =>
      ({ id: 'X-1', severity }) as RawOsvVulnerability;

    const VECTORS = {
      v3Low: 'CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L', // 3.9
      v3Moderate: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:N/A:L', // 4.0
      v3ModerateTop: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:N/I:L/A:H', // 6.9
      v3High: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:H', // 7.0
      v3HighTop: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:H/A:H', // 8.9
      v3Critical: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H', // 9.0
      v3Ten: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', // 10.0
      v3Zero: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', // 0.0
    };

    it.each([
      ['UBUNTU-CVE-2024-3094', 'CRITICAL', { type: 'Ubuntu', score: 'critical' }],
      [
        'DEBIAN-CVE-2024-3094',
        'CRITICAL',
        { type: 'CVSS_V3', score: VECTORS.v3Ten, computedScore: 10 },
      ],
      [
        'CVE-2025-31115',
        'HIGH',
        {
          type: 'CVSS_V4',
          score: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N',
          computedScore: 8.7,
        },
      ],
      [
        'CVE-2026-34743',
        'LOW',
        {
          type: 'CVSS_V4',
          score: 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:U',
          computedScore: 1.7,
        },
      ],
      [
        'HSEC-2023-0001',
        'MODERATE',
        {
          type: 'CVSS_V3',
          score: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H',
          computedScore: 6.5,
        },
      ],
      ['OESA-2023-1092', 'MODERATE', { type: 'database_specific', score: 'Medium' }],
      ['GHSA-29mw-wpgm-hmr9', 'MODERATE', { type: 'database_specific', score: 'MODERATE' }],
      ['UBUNTU-CVE-2025-31115', 'MODERATE', { type: 'Ubuntu', score: 'medium' }],
    ])('labels live record %s %s with its source', async (id, label, source) => {
      const vuln = await getRecord(loadOsvRecord(id));
      expect(vuln.severityLabel).toBe(label);
      expect(vuln.severitySource).toEqual(source);
    });

    it('returns a null label and source for a record with no severity data (PYSEC-2022-190)', async () => {
      const vuln = await getRecord(loadOsvRecord('PYSEC-2022-190'));
      expect(vuln.severityLabel).toBeNull();
      expect(vuln.severitySource).toBeNull();
    });

    it('exposes affected-level severity entries on the affected package (HSEC-2023-0001)', async () => {
      const vuln = await getRecord(loadOsvRecord('HSEC-2023-0001'));
      expect(vuln.severity).toEqual([]);
      expect(vuln.affected[0]!.severity).toEqual([
        { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H' },
      ]);
    });

    it('omits severity on affected entries that carry none', async () => {
      const vuln = await getRecord(loadOsvRecord('UBUNTU-CVE-2024-3094'));
      for (const entry of vuln.affected) expect(entry).not.toHaveProperty('severity');
    });

    it.each([
      [VECTORS.v3Low, 'LOW', 3.9],
      [VECTORS.v3Moderate, 'MODERATE', 4],
      [VECTORS.v3ModerateTop, 'MODERATE', 6.9],
      [VECTORS.v3High, 'HIGH', 7],
      [VECTORS.v3HighTop, 'HIGH', 8.9],
      [VECTORS.v3Critical, 'CRITICAL', 9],
      [VECTORS.v3Ten, 'CRITICAL', 10],
    ])('bands %s as %s (%s)', async (vector, label, score) => {
      const vuln = await getRecord(withSeverity([{ type: 'CVSS_V3', score: vector }]));
      expect(vuln.severityLabel).toBe(label);
      expect(vuln.severitySource).toEqual({ type: 'CVSS_V3', score: vector, computedScore: score });
    });

    it('scores a CVSS_V3 vector with its temporal metrics, as published', async () => {
      const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H/E:U/RL:O/RC:C'; // base 9.0
      const vuln = await getRecord(withSeverity([{ type: 'CVSS_V3', score: vector }]));
      expect(vuln.severityLabel).toBe('HIGH');
      expect(vuln.severitySource).toEqual({ type: 'CVSS_V3', score: vector, computedScore: 7.8 });
    });

    it('picks the highest-scoring vector when it is not the first entry', async () => {
      const vuln = await getRecord(
        withSeverity([
          { type: 'CVSS_V3', score: VECTORS.v3Low },
          {
            type: 'CVSS_V4',
            score: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N',
          },
          { type: 'CVSS_V3', score: VECTORS.v3Critical },
        ]),
      );
      expect(vuln.severityLabel).toBe('CRITICAL');
      expect(vuln.severitySource).toEqual({
        type: 'CVSS_V3',
        score: VECTORS.v3Critical,
        computedScore: 9,
      });
    });

    it('skips a malformed vector and scores the rest', async () => {
      const vuln = await getRecord(
        withSeverity([
          { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N' },
          { type: 'CVSS_V3', score: VECTORS.v3High },
        ]),
      );
      expect(vuln.severityLabel).toBe('HIGH');
    });

    it.each([
      [
        'a malformed vector',
        [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:Z' }],
      ],
      ['a CVSS_V2-only record', [{ type: 'CVSS_V2', score: 'AV:N/AC:L/Au:N/C:P/I:P/A:P' }]],
      ['an unknown severity type', [{ type: 'CVSS_V5', score: VECTORS.v3Ten }]],
      ['an all-zero vector', [{ type: 'CVSS_V3', score: VECTORS.v3Zero }]],
      ['an unrecognized Ubuntu priority', [{ type: 'Ubuntu', score: 'untriaged' }]],
      ['an empty severity array', []],
    ])('returns null without an error for %s', async (_case, severity) => {
      const vuln = await getRecord(withSeverity(severity));
      expect(vuln.severityLabel).toBeNull();
      expect(vuln.severitySource).toBeNull();
      expect(vuln.severity).toEqual(severity);
    });

    it.each([
      ['negligible', 'LOW'],
      ['low', 'LOW'],
      ['medium', 'MODERATE'],
      ['high', 'HIGH'],
      ['critical', 'CRITICAL'],
    ])('maps Ubuntu priority %s to %s', async (priority, label) => {
      const vuln = await getRecord(withSeverity([{ type: 'Ubuntu', score: priority }]));
      expect(vuln.severityLabel).toBe(label);
      expect(vuln.severitySource).toEqual({ type: 'Ubuntu', score: priority });
    });

    it('skips an unrecognized Ubuntu priority and falls through to the CVSS score', async () => {
      const vuln = await getRecord(
        withSeverity([
          { type: 'Ubuntu', score: 'untriaged' },
          { type: 'CVSS_V3', score: VECTORS.v3Moderate },
        ]),
      );
      expect(vuln.severityLabel).toBe('MODERATE');
      expect(vuln.severitySource).toMatchObject({ type: 'CVSS_V3' });
    });

    it('ranks an Ubuntu priority above a CVSS score listed before it', async () => {
      const vuln = await getRecord(
        withSeverity([
          { type: 'CVSS_V3', score: VECTORS.v3Ten },
          { type: 'Ubuntu', score: 'low' },
        ]),
      );
      expect(vuln.severityLabel).toBe('LOW');
      expect(vuln.severitySource).toEqual({ type: 'Ubuntu', score: 'low' });
    });

    it('falls through an unrecognized database_specific.severity to the next source', async () => {
      const vuln = await getRecord({
        id: 'X-1',
        database_specific: { severity: 'important' },
        severity: [{ type: 'Ubuntu', score: 'high' }],
      });
      expect(vuln.severityLabel).toBe('HIGH');
      expect(vuln.severitySource).toEqual({ type: 'Ubuntu', score: 'high' });
    });

    it('ignores affected-level severity when record-level severity is present', async () => {
      const vuln = await getRecord({
        id: 'X-1',
        severity: [{ type: 'CVSS_V3', score: VECTORS.v3Low }],
        affected: [
          {
            package: { name: 'a', ecosystem: 'npm' },
            severity: [{ type: 'CVSS_V3', score: VECTORS.v3Ten }],
          },
        ],
      });
      expect(vuln.severityLabel).toBe('LOW');
    });

    describe('affected-level severity scope', () => {
      /** Two packages with different affected-level severity; the queried one is second. */
      const TWO_PACKAGES: RawOsvVulnerability = {
        id: 'X-2',
        affected: [
          {
            package: { name: 'other', ecosystem: 'PyPI' },
            severity: [{ type: 'CVSS_V3', score: VECTORS.v3Ten }],
          },
          {
            package: { name: 'python_multipart', ecosystem: 'PyPI' },
            severity: [
              { type: 'CVSS_V3', score: VECTORS.v3Low },
              { type: 'CVSS_V3', score: VECTORS.v3HighTop },
            ],
          },
          { package: { name: 'unscored', ecosystem: 'PyPI' } },
        ],
      };

      it('derives a query label from the matching entry only, even when it is not the first', async () => {
        const vuln = await queryRecord(TWO_PACKAGES, 'python-multipart', 'PyPI');
        expect(vuln.severityLabel).toBe('HIGH');
        expect(vuln.severitySource).toEqual({
          type: 'CVSS_V3',
          score: VECTORS.v3HighTop,
          computedScore: 8.9,
        });
      });

      it('returns null for a query whose matching entry carries no severity, with no fallback', async () => {
        const vuln = await queryRecord(TWO_PACKAGES, 'unscored', 'PyPI');
        expect(vuln.severityLabel).toBeNull();
        expect(vuln.severitySource).toBeNull();
      });

      it('derives a by-ID label from every affected entry', async () => {
        const vuln = await getRecord(TWO_PACKAGES);
        expect(vuln.severityLabel).toBe('CRITICAL');
        expect(vuln.severitySource).toMatchObject({ score: VECTORS.v3Ten, computedScore: 10 });
        expect(vuln.affected.map((a) => a.severity?.length ?? 0)).toEqual([1, 2, 0]);
      });

      it('labels HSEC-2023-0001 from its affected entry for an aeson query', async () => {
        const vuln = await queryRecord(loadOsvRecord('HSEC-2023-0001'), 'aeson', 'Hackage');
        expect(vuln.severityLabel).toBe('MODERATE');
        expect(vuln.severitySource).toMatchObject({ type: 'CVSS_V3', computedScore: 6.5 });
      });

      it('keeps record-level labels for a package query (openEuler Medium)', async () => {
        const vuln = await queryRecord(
          loadOsvRecord('OESA-2023-1092'),
          'openssl',
          'openEuler:22.03-LTS',
        );
        expect(vuln.severityLabel).toBe('MODERATE');
        expect(vuln.severitySource).toEqual({ type: 'database_specific', score: 'Medium' });
      });

      it('carries the query-scoped label into a batch row', async () => {
        stubOsvApi({ query: () => [TWO_PACKAGES] });
        const [row] = await service.queryBatch(
          [{ name: 'python-multipart', ecosystem: 'PyPI', version: '0' }],
          createMockContext(),
        );
        expect(row!.vulns[0]!.severityLabel).toBe('HIGH');
      });
    });
  });

  describe('pagination (#15)', () => {
    it('follows next_page_token and accumulates vulns until the token disappears', async () => {
      const page1 = { vulns: [{ id: 'V1', schema_version: '1' }], next_page_token: 'tok-1' };
      const page2 = { vulns: [{ id: 'V2', schema_version: '1' }] }; // no token — complete
      vi.stubGlobal(
        'fetch',
        mockFetch([
          { status: 200, body: page1 },
          { status: 200, body: page2 },
        ]),
      );
      const ctx = createMockContext();
      const result = await service.queryPackage('pkg', 'npm', '1.0.0', ctx);
      if (result.invalid) return;
      expect(result.vulns.map((v) => v.id)).toEqual(['V1', 'V2']);
      expect(result.truncated).toBe(false);
    });

    it('sends the page_token in the follow-up request body, omits it on page one', async () => {
      const bodies: string[] = [];
      vi.stubGlobal(
        'fetch',
        vi.fn().mockImplementation((_url: string, init: RequestInit) => {
          bodies.push(String(init.body));
          const call = bodies.length;
          return Promise.resolve(
            jsonResponse(200, call === 1 ? { next_page_token: 'tok-abc' } : {}),
          );
        }),
      );
      const ctx = createMockContext();
      await service.queryPackage('pkg', 'npm', '1.0.0', ctx);
      expect(bodies).toHaveLength(2);
      expect(JSON.parse(bodies[0]!).page_token).toBeUndefined();
      expect(JSON.parse(bodies[1]!).page_token).toBe('tok-abc');
    });

    it('never reports an empty paginated first page as clean — marks it truncated', async () => {
      // OSV returns a bare next_page_token with zero vulns; with the cap reached and a
      // token still pending, the result is truncated (incomplete), NOT a false clean.
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockImplementation(() =>
            Promise.resolve(jsonResponse(200, { next_page_token: 'always-more' })),
          ),
      );
      const svc = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
      const ctx = createMockContext();
      const result = await svc.queryPackage('Kernel', 'Linux', '5.10.0', ctx);
      if (result.invalid) return;
      expect(result.vulns).toHaveLength(0);
      expect(result.truncated).toBe(true);
    });

    it('bounds total work at the page cap when OSV keeps returning a token', async () => {
      let calls = 0;
      vi.stubGlobal(
        'fetch',
        vi.fn().mockImplementation(() => {
          calls++;
          return Promise.resolve(jsonResponse(200, { next_page_token: 'more' }));
        }),
      );
      const svc = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 3 });
      const ctx = createMockContext();
      const result = await svc.queryPackage('Kernel', 'Linux', '5.10.0', ctx);
      if (result.invalid) return;
      expect(calls).toBe(3); // cap enforced
      expect(result.truncated).toBe(true);
    });

    it('batch rows preserve truncation on independent native pages', async () => {
      vi.stubGlobal(
        'fetch',
        vi.fn().mockImplementation((_url: string, init: RequestInit) => {
          const queries = JSON.parse(String(init.body)).queries as Array<{
            package: { name: string };
          }>;
          // "Kernel" always paginates (never resolves); "express" is clean in one page.
          return Promise.resolve(
            jsonResponse(200, {
              results: queries.map(({ package: pkg }) =>
                pkg.name === 'Kernel' ? { next_page_token: 'more' } : {},
              ),
            }),
          );
        }),
      );
      const svc = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 2, batchConcurrency: 2 });
      const ctx = createMockContext();
      const results = await svc.queryBatch(
        [
          { name: 'Kernel', ecosystem: 'Linux', version: '5.10.0' },
          { name: 'express', ecosystem: 'npm', version: '4.18.0' },
        ],
        ctx,
      );
      expect(results[0]!.truncated).toBe(true);
      expect(results[1]!.truncated).toBe(false);
    });
  });

  describe('advisory records validated at the OSV edge', () => {
    const MALFORMED = 'OSV returned a malformed record for advisory GHSA-x.';
    const pkgA = { name: 'a', ecosystem: 'npm', version: '1.0.0' };
    const FIXTURE_IDS = readdirSync(new URL('../fixtures/osv/', import.meta.url))
      .filter((file) => file.endsWith('.json'))
      .map((file) => file.slice(0, -'.json'.length));

    /** Preflight answers each package with `ids(name)`; each advisory GET answers `detail(id)`. */
    function stubHydration(ids: (name: string) => string[], detail: (id: string) => unknown) {
      const fetch = vi.fn((url: string, init?: RequestInit) => {
        const path = new URL(url).pathname;
        if (path === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as {
            queries: Array<{ package: { name: string } }>;
          };
          return Promise.resolve(
            Response.json({
              results: queries.map((query) => ({
                vulns: ids(query.package.name).map((id) => ({ id })),
              })),
            }),
          );
        }
        return Promise.resolve(
          Response.json(detail(decodeURIComponent(path.slice('/v1/vulns/'.length)))),
        );
      });
      vi.stubGlobal('fetch', fetch);
      return fetch;
    }

    const packageA = (fields: object) => [{ package: { name: 'a', ecosystem: 'npm' }, ...fields }];

    it.each([
      ['affected as an object', { affected: {} }],
      ['an aliases string', { aliases: 'CVE-1' }],
      ['an upstream string', { upstream: 'CVE-1' }],
      ['a null affected entry', { affected: [null] }],
      ['a numeric package name', { affected: [{ package: { name: 7, ecosystem: 'npm' } }] }],
      ['ranges as an object', { affected: packageA({ ranges: {} }) }],
      [
        'a numeric fixed event',
        {
          affected: packageA({
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: 5 }] }],
          }),
        },
      ],
      ['a numeric explicit version', { affected: packageA({ versions: ['1.0.0', 2] }) }],
      ['a numeric reference URL', { references: [{ type: 'WEB', url: 1 }] }],
    ])('fails a batch row as a typed lookup failure for %s', async (_case, fields) => {
      stubHydration(
        () => ['GHSA-x'],
        (id) => ({ id, ...fields }),
      );
      const [row] = await service.queryBatch([pkgA], createMockContext());
      expect(row).toMatchObject({
        error: MALFORMED,
        vulns: [],
        lookupFailure: {
          code: JsonRpcErrorCode.ServiceUnavailable,
          message: MALFORMED,
          data: { id: 'GHSA-x' },
        },
      });
    });

    it('fails every row sharing a malformed advisory, fetches it once, and keeps a clean row', async () => {
      const fetch = stubHydration(
        (name) => (name === 'clean' ? [] : ['GHSA-x']),
        (id) => ({ id, affected: {} }),
      );
      const rows = await service.queryBatch(
        [pkgA, { ...pkgA, name: 'b' }, { ...pkgA, name: 'clean' }],
        createMockContext(),
      );
      expect(rows.map((row) => row.lookupFailure?.message ?? null)).toEqual([
        MALFORMED,
        MALFORMED,
        null,
      ]);
      expect(rows[2]).toMatchObject({ error: null, vulns: [] });
      expect(fetch).toHaveBeenCalledTimes(2);
    });

    it('fails a fallback row whose /v1/query page carries a malformed record', async () => {
      vi.stubGlobal(
        'fetch',
        vi.fn((url: string, init?: RequestInit) => {
          if (new URL(url).pathname === '/v1/querybatch')
            return Promise.resolve(
              Response.json({ code: 3, message: 'invalid query' }, { status: 400 }),
            );
          const { package: queried } = JSON.parse(String(init?.body)) as {
            package: { name: string };
          };
          return Promise.resolve(
            Response.json(queried.name === 'a' ? { vulns: [{ id: 'GHSA-x', affected: {} }] } : {}),
          );
        }),
      );
      const rows = await new OsvApiService({ batchConcurrency: 1 }).queryBatch(
        [pkgA, { ...pkgA, name: 'clean' }],
        createMockContext(),
      );
      expect(rows[0]).toMatchObject({
        error: MALFORMED,
        lookupFailure: { code: JsonRpcErrorCode.ServiceUnavailable, data: { id: 'GHSA-x' } },
      });
      expect(rows[1]).toMatchObject({ error: null, vulns: [] });
    });

    it.each([
      ['only an ID', {}],
      [
        'nulls where record text and lists are absent',
        {
          summary: null,
          details: null,
          aliases: null,
          severity: null,
          references: null,
          published: null,
          modified: null,
          schema_version: null,
          withdrawn: null,
          database_specific: null,
        },
      ],
      [
        'nulls inside an affected entry',
        {
          affected: [
            {
              package: { name: 'a', ecosystem: 'npm', purl: null },
              severity: null,
              versions: null,
              ranges: [{ type: null, events: null }],
              ecosystem_specific: null,
              database_specific: { informational: null },
            },
          ],
        },
      ],
      [
        'fields normalization does not read',
        {
          credits: [{ name: 'x' }],
          database_specific: { CWE: { id: 'CWE-1' }, 'malicious-packages-origins': [] },
        },
      ],
      [
        'free-form database_specific keys of another type',
        { database_specific: { severity: 3, cwe_ids: 'CWE-79' } },
      ],
      // OSV serves Ubuntu records whose severity entry has a score and no type (UBUNTU-CVE-2025-46336).
      ['record severity without a type', { severity: [{ score: 'medium' }] }],
      ['record severity without a score', { severity: [{ type: 'CVSS_V3' }] }],
      [
        'package severity without a type',
        { affected: packageA({ severity: [{ score: 'medium' }] }) },
      ],
      [
        'package severity without a score',
        { affected: packageA({ severity: [{ type: 'Ubuntu' }] }) },
      ],
    ])('admits a batch record with %s', async (_case, fields) => {
      stubHydration(
        () => ['GHSA-x'],
        (id) => ({ id, ...fields }),
      );
      const [row] = await service.queryBatch([pkgA], createMockContext());
      expect(row).toMatchObject({
        error: null,
        vulns: [{ id: 'GHSA-x', summary: '', aliases: [], severityLabel: null, fixedVersions: [] }],
      });
      expect(row).not.toHaveProperty('lookupFailure');
    });

    it.each(FIXTURE_IDS)('hydrates the saved live record %s into a batch row', async (id) => {
      const record = loadOsvRecord(id);
      stubHydration(
        () => [id],
        () => record,
      );
      const [row] = await service.queryBatch([pkgA], createMockContext());
      expect(row).toMatchObject({
        error: null,
        vulns: [{ id, summary: record.summary ?? '', aliases: record.aliases ?? [] }],
      });
    });

    it.each(FIXTURE_IDS)('keeps every field of %s that normalization reads', async (id) => {
      const record = loadOsvRecord(id);
      stubOsvApi({ vuln: record });
      const lookup = await service.getVulnerability(id, createMockContext());
      if (!lookup.found) throw new Error(`expected ${id}`);
      const vuln = lookup.vulnerability;
      expect(vuln).toMatchObject({
        id,
        summary: record.summary ?? '',
        details: record.details ?? '',
        aliases: record.aliases ?? [],
        published: record.published ?? '',
        modified: record.modified ?? '',
        schemaVersion: record.schema_version ?? '',
        severity: (record.severity ?? []).map(({ type, score }) => ({ type, score })),
        cweIds: (record.database_specific as { cwe_ids?: string[] } | undefined)?.cwe_ids ?? [],
        references: record.references ?? [],
      });
      expect(vuln.database_specific).toEqual(record.database_specific);
      expect([vuln.upstream, vuln.related, vuln.withdrawn]).toEqual([
        record.upstream,
        record.related,
        record.withdrawn,
      ]);
      expect(
        vuln.affected.map((entry) => [
          entry.ecosystem_specific,
          entry.database_specific,
          entry.versions,
          entry.ranges.map((range) => [
            range.rangeType,
            range.repo,
            range.database_specific,
            range.events?.length,
          ]),
        ]),
      ).toEqual(
        (record.affected ?? []).map((entry) => [
          entry.ecosystem_specific,
          entry.database_specific,
          entry.versions ?? [],
          (entry.ranges ?? []).map((range) => [
            range.type,
            range.repo,
            range.database_specific,
            range.events?.length ?? 0,
          ]),
        ]),
      );
    });

    it('reads free-form database_specific keys of another type as absent on a fetched record', async () => {
      const record = {
        id: 'GHSA-x',
        severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L' }],
        database_specific: { severity: { level: 'HIGH' }, cwe_ids: 'CWE-79' },
      };
      vi.stubGlobal(
        'fetch',
        vi.fn(() => Promise.resolve(Response.json(record))),
      );
      const lookup = await service.getVulnerability('GHSA-x', createMockContext());
      if (!lookup.found) throw new Error('expected GHSA-x');
      const vuln = lookup.vulnerability;
      expect(vuln).toMatchObject({ cweIds: [], severityLabel: 'MODERATE' });
      expect(vuln.severitySource).toMatchObject({ type: 'CVSS_V3' });
    });

    describe('a severity entry without a type or score', () => {
      const CVSS = { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N' };
      const pkg = { name: 'a', ecosystem: 'npm' };
      const cases = [
        ['record severity without a type', { severity: [CVSS, { score: 'medium' }] }],
        ['record severity without a score', { severity: [CVSS, { type: 'Ubuntu' }] }],
        [
          'package severity without a type',
          { affected: [{ package: pkg, severity: [CVSS, { score: 'medium' }] }] },
        ],
        [
          'package severity without a score',
          { affected: [{ package: pkg, severity: [CVSS, { type: 'Ubuntu' }] }] },
        ],
      ] as const;
      const record = (fields: object) => ({ id: 'GHSA-x', ...fields }) as RawOsvVulnerability;
      const readable = (fields: object) =>
        'severity' in fields ? { severity: [CVSS] } : { affected: [{ severity: [CVSS] }] };

      it.each(cases)(
        'drops the unreadable entry of %s from a fetched record',
        async (_case, fields) => {
          vi.stubGlobal(
            'fetch',
            vi.fn(() => Promise.resolve(Response.json(record(fields)))),
          );
          const lookup = await service.getVulnerability('GHSA-x', createMockContext());
          if (!lookup.found) throw new Error('expected GHSA-x');
          const vuln = lookup.vulnerability;
          expect(vuln).toMatchObject({
            id: 'GHSA-x',
            severityLabel: 'MODERATE',
            ...readable(fields),
          });
        },
      );

      it.each(cases)('keeps the advisory of %s on a package query page', async (_case, fields) => {
        stubOsvApi({ query: () => [record(fields)] });
        const result = await service.queryPackage('a', 'npm', '1.0.0', createMockContext());
        if (result.invalid) throw new Error('unexpected invalid query');
        expect(result.vulns).toHaveLength(1);
        expect(result.vulns[0]).toMatchObject({ id: 'GHSA-x', severityLabel: 'MODERATE' });
      });

      it.each(cases)('keeps the advisory of %s in a batch row', async (_case, fields) => {
        stubOsvApi({ query: () => [record(fields)] });
        const [row] = await service.queryBatch(
          [{ name: 'a', ecosystem: 'npm', version: '1.0.0' }],
          createMockContext(),
        );
        expect(row).toMatchObject({
          error: null,
          vulns: [{ id: 'GHSA-x', severityLabel: 'MODERATE' }],
        });
        expect(row).not.toHaveProperty('lookupFailure');
      });
    });

    it('passes affected metadata through untouched, own __proto__ keys included', async () => {
      const body =
        '{"id":"GHSA-x","affected":[{"ecosystem_specific":{"__proto__":{"polluted":true},"k":1},"ranges":[{"type":"GIT","events":[],"database_specific":{"__proto__":1}}]}]}';
      vi.stubGlobal(
        'fetch',
        vi.fn(() => Promise.resolve(new Response(body, { status: 200 }))),
      );
      const lookup = await service.getVulnerability('GHSA-x', createMockContext());
      if (!lookup.found) throw new Error('expected GHSA-x');
      const [entry] = lookup.vulnerability.affected;
      expect(Object.hasOwn(entry!.ecosystem_specific as object, '__proto__')).toBe(true);
      expect(JSON.stringify(entry!.ecosystem_specific)).toBe(
        '{"__proto__":{"polluted":true},"k":1}',
      );
      expect(JSON.stringify(entry!.ranges[0]!.database_specific)).toBe('{"__proto__":1}');
    });

    describe.each(['getVulnerability', 'getPackageVulnerability'] as const)('%s', (method) => {
      const ID = VULN_DETAIL_RESPONSE.id;

      /** Fetch `id` through `method`; the advisory, or null on a 404. */
      async function fetchAdvisory(id: string) {
        const ctx = createMockContext();
        if (method === 'getVulnerability') {
          const result = await service.getVulnerability(id, ctx);
          return result.found ? result.vulnerability : null;
        }
        const query = { name: 'lodash', ecosystem: 'npm', version: '4.17.1' };
        return (await service.getPackageVulnerability(id, query, ctx)).advisory;
      }

      it.each([
        ['no ID', {}],
        ['another advisory ID', { ...VULN_DETAIL_RESPONSE, id: 'GHSA-other' }],
      ])(
        'rejects a 200 body with %s as ServiceUnavailable naming the requested ID',
        async (_case, body) => {
          vi.stubGlobal('fetch', mockFetch([{ status: 200, body }]));
          await expect(fetchAdvisory(ID)).rejects.toMatchObject({
            code: JsonRpcErrorCode.ServiceUnavailable,
            message: `OSV could not retrieve advisory ${ID}.`,
            data: { id: ID, status: 200 },
          });
        },
      );

      it('rejects a malformed record served for the requested ID', async () => {
        vi.stubGlobal(
          'fetch',
          mockFetch([{ status: 200, body: { ...VULN_DETAIL_RESPONSE, affected: {} } }]),
        );
        await expect(fetchAdvisory(ID)).rejects.toMatchObject({
          code: JsonRpcErrorCode.ServiceUnavailable,
          message: `OSV returned a malformed record for advisory ${ID}.`,
          data: { id: ID },
        });
      });

      it.each(['SUSE-SU-403 Forbidden-1', 'ALSA-2022:1065', 'openSUSE-SU-2016:1623-1'])(
        'accepts the byte-exact echo of %s',
        async (id) => {
          const fetch = mockFetch([{ status: 200, body: { ...VULN_DETAIL_RESPONSE, id } }]);
          vi.stubGlobal('fetch', fetch);
          await expect(fetchAdvisory(id)).resolves.toMatchObject({ id });
          expect(new URL(fetch.mock.calls[0]![0]).pathname).toBe(
            `/v1/vulns/${encodeURIComponent(id)}`,
          );
        },
      );

      it('returns no advisory for a 404', async () => {
        vi.stubGlobal('fetch', mockFetch([{ status: 404, body: VULN_NOT_FOUND_RESPONSE }]));
        await expect(fetchAdvisory(ID)).resolves.toBeNull();
      });
    });

    it.each([
      ['a malformed record', { vulns: [{ id: 'GHSA-x', affected: {} }] }, MALFORMED],
      [
        'a record without an ID',
        { vulns: [{ summary: 'no id' }] },
        'OSV API returned an advisory without an ID.',
      ],
      ['a vulns object', { vulns: {} }, 'OSV API returned a malformed query page.'],
      [
        'a numeric page token',
        { vulns: [], next_page_token: 5 },
        'OSV API returned a malformed query page.',
      ],
    ])('fails a package query page with %s as ServiceUnavailable', async (_case, body, message) => {
      vi.stubGlobal(
        'fetch',
        vi.fn(() => Promise.resolve(Response.json(body))),
      );
      await expect(
        service.queryPackage('a', 'npm', '1.0.0', createMockContext()),
      ).rejects.toMatchObject({ code: JsonRpcErrorCode.ServiceUnavailable, message });
    });

    it('fails a commit query page carrying a malformed record', async () => {
      vi.stubGlobal(
        'fetch',
        vi.fn(() => Promise.resolve(Response.json({ vulns: [{ id: 'GHSA-x', affected: {} }] }))),
      );
      await expect(
        service.queryCommit('6879efc2c1596d11a6a6ad296f80063b558d5e0f', createMockContext()),
      ).rejects.toMatchObject({ code: JsonRpcErrorCode.ServiceUnavailable, message: MALFORMED });
    });

    it('fails a mapped Ubuntu query page carrying a record without an ID', async () => {
      vi.stubGlobal(
        'fetch',
        vi.fn((url: string) =>
          Promise.resolve(
            Response.json(
              new URL(url).pathname === '/v1experimental/ubuntu/binary-to-source'
                ? { results: [{ source_names: ['openssl'] }] }
                : { vulns: [{ summary: 'no id' }] },
            ),
          ),
        ),
      );
      await expect(
        service.queryPackage('libssl3', 'Ubuntu:22.04:LTS', '3.0.2-0ubuntu1', createMockContext()),
      ).rejects.toMatchObject({
        code: JsonRpcErrorCode.ServiceUnavailable,
        message: 'OSV API returned an advisory without an ID.',
      });
    });
  });
});

describe('OsvApiService record-level database_specific and credits (#72)', () => {
  const CVSS = { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L' };
  const FROM_CVSS = { severityLabel: 'MODERATE', severitySource: { ...CVSS, computedScore: 5.3 } };
  const fromDatabase = (score: string, severityLabel: string) => ({
    severityLabel,
    severitySource: { type: 'database_specific', score },
  });

  /** Fetch advisory GHSA-x as OSV serves `fields` beside one CVSS vector. */
  async function fetched(fields: object) {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.resolve(Response.json({ id: 'GHSA-x', severity: [CVSS], ...fields }))),
    );
    const lookup = await new OsvApiService().getVulnerability('GHSA-x', createMockContext());
    if (!lookup.found) throw new Error('GHSA-x was not served.');
    return lookup.vulnerability;
  }

  it.each([
    [
      'the GHSA shape with a null nvd_published_at',
      {
        cwe_ids: ['CWE-79'],
        github_reviewed: true,
        github_reviewed_at: '2026-06-15T20:01:45Z',
        nvd_published_at: null,
        severity: 'MODERATE',
      },
      ['CWE-79'],
      fromDatabase('MODERATE', 'MODERATE'),
    ],
    ['a cwe_ids string and a numeric severity', { cwe_ids: 'CWE-79', severity: 5 }, [], FROM_CVSS],
    [
      'a cwe_ids list holding a number',
      { cwe_ids: ['CWE-79', 7], severity: 'HIGH' },
      [],
      fromDatabase('HIGH', 'HIGH'),
    ],
    [
      'objects in place of both fields',
      { cwe_ids: { id: 'CWE-79' }, severity: { level: 'HIGH' } },
      [],
      FROM_CVSS,
    ],
    ['null fields', { cwe_ids: null, severity: null }, [], FROM_CVSS],
    ['a null object', null, [], FROM_CVSS],
    ['an unknown severity spelling', { severity: 'important', cwe_ids: [] }, [], FROM_CVSS],
    [
      'an own __proto__ key',
      { ['__proto__']: { severity: 'critical', cwe_ids: ['CWE-1'] }, severity: 'low' },
      [],
      fromDatabase('low', 'LOW'),
    ],
  ])(
    'derives cweIds and severity from %s as 0.6.1 did',
    async (_case, database_specific, cweIds, severity) => {
      const {
        cweIds: derived,
        severityLabel,
        severitySource,
      } = await fetched({ database_specific });
      expect({ cweIds: derived, severityLabel, severitySource }).toEqual({ cweIds, ...severity });
    },
  );

  it.each([
    [
      'nested values and an own __proto__ key',
      { ['__proto__']: { polluted: true }, n: 1.5, t: true, z: null, list: [{ a: 2, b: 1 }, 'x'] },
    ],
    ['null', null],
    ['a string', 'free text'],
    ['a list', ['a']],
  ])('keeps a record database_specific of %s whole', async (_case, database_specific) => {
    const vuln = await fetched({ database_specific });
    expect(vuln.database_specific).toEqual(database_specific);
    expect({ cweIds: vuln.cweIds, severityLabel: vuln.severityLabel }).toEqual({
      cweIds: [],
      severityLabel: 'MODERATE',
    });
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
  });

  it.each([
    [
      'entries rebuilt as name, contact, type',
      [{ type: 'FINDER', contact: ['https://example.com/a'], name: 'A' }, { name: 'B' }],
      '[{"name":"A","contact":["https://example.com/a"],"type":"FINDER"},{"name":"B"}]',
    ],
    [
      'unreadable entries and fields read as absent',
      [
        { name: 5 },
        { name: 'C', contact: 'x', type: 3 },
        'str',
        { contact: ['y'] },
        null,
        { name: 'D', contact: ['m', 7], extra: true },
      ],
      '[{"name":"C"},{"name":"D"}]',
    ],
    ['an empty name and contact list', [{ name: '', contact: [] }], '[{"name":"","contact":[]}]'],
  ])('keeps credits of %s', async (_case, credits, json) => {
    expect(JSON.stringify((await fetched({ credits })).credits)).toBe(json);
  });

  it.each([
    ['a string', 'someone'],
    ['null', null],
    ['an object', { name: 'x' }],
    ['an empty list', []],
    ['only unreadable entries', [{ name: 1 }, {}]],
  ])('answers a record whose credits are %s, with credits absent', async (_case, credits) => {
    expect(await fetched({ credits })).not.toHaveProperty('credits');
  });

  it('leaves both fields absent when OSV omits them', async () => {
    const vuln = await fetched({});
    expect(vuln).not.toHaveProperty('credits');
    expect(vuln).not.toHaveProperty('database_specific');
  });
});

describe('OsvApiService free-form metadata key order (#73)', () => {
  /** Rebuild every object with its keys reversed; arrays keep their order. */
  const reverseKeys = (value: unknown): unknown =>
    Array.isArray(value)
      ? value.map(reverseKeys)
      : value !== null && typeof value === 'object'
        ? Object.fromEntries(
            Object.entries(value)
              .reverse()
              .map(([key, child]) => [key, reverseKeys(child)]),
          )
        : value;

  const RECORD = {
    id: 'GHSA-x',
    affected: [
      {
        package: { name: 'a', ecosystem: 'npm' },
        ecosystem_specific: { z: [{ y: 1, x: 2 }, 'b', 'a'], m: { q: null, p: false } },
        database_specific: { source: 's', last: 'l' },
        ranges: [
          {
            type: 'GIT',
            events: [{ introduced: '0' }],
            database_specific: { versions: [{ fixed: '2', introduced: '1' }], cpe: 'c' },
          },
        ],
      },
    ],
    database_specific: { url: 'u', review_status: 'UNREVIEWED', nested: { b: 1, a: [3, 1, 2] } },
  };

  it('normalizes a record byte-identically however OSV orders metadata keys', async () => {
    const served = [RECORD, reverseKeys(RECORD)];
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.resolve(Response.json(served.shift()))),
    );
    const service = new OsvApiService();
    const firstLookup = await service.getVulnerability('GHSA-x', createMockContext());
    const secondLookup = await service.getVulnerability('GHSA-x', createMockContext());
    if (!firstLookup.found || !secondLookup.found) throw new Error('expected GHSA-x');
    const first = firstLookup.vulnerability;
    const second = secondLookup.vulnerability;
    expect(JSON.stringify(second)).toBe(JSON.stringify(first));
    const [entry] = first.affected;
    expect(JSON.stringify(entry!.ecosystem_specific)).toBe(
      '{"m":{"p":false,"q":null},"z":[{"x":2,"y":1},"b","a"]}',
    );
    expect(JSON.stringify(entry!.database_specific)).toBe('{"last":"l","source":"s"}');
    expect(JSON.stringify(entry!.ranges[0]!.database_specific)).toBe(
      '{"cpe":"c","versions":[{"fixed":"2","introduced":"1"}]}',
    );
    expect(JSON.stringify(first.database_specific)).toBe(
      '{"nested":{"a":[3,1,2],"b":1},"review_status":"UNREVIEWED","url":"u"}',
    );
  });

  it('sorts own __proto__ keys with the rest and keeps them own', async () => {
    const body =
      '{"id":"GHSA-x","database_specific":{"z":1,"__proto__":{"polluted":true}},"affected":[{"ecosystem_specific":{"k":1,"__proto__":{"b":2,"a":1}},"ranges":[{"type":"GIT","events":[],"database_specific":{"y":[{"b":1,"__proto__":0}],"__proto__":1}}]}]}';
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.resolve(new Response(body, { status: 200 }))),
    );
    const lookup = await new OsvApiService().getVulnerability('GHSA-x', createMockContext());
    if (!lookup.found) throw new Error('expected GHSA-x');
    const vuln = lookup.vulnerability;
    const [entry] = vuln.affected;
    const range = entry!.ranges[0]!;
    expect(JSON.stringify(entry!.ecosystem_specific)).toBe('{"__proto__":{"a":1,"b":2},"k":1}');
    expect(JSON.stringify(range.database_specific)).toBe(
      '{"__proto__":1,"y":[{"__proto__":0,"b":1}]}',
    );
    expect(JSON.stringify(vuln.database_specific)).toBe('{"__proto__":{"polluted":true},"z":1}');
    for (const metadata of [
      entry!.ecosystem_specific,
      range.database_specific,
      vuln.database_specific,
    ])
      expect(Object.hasOwn(metadata as object, '__proto__')).toBe(true);
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
  });
});

describe('versioned OSV query bodies outside GitHub Actions (#69)', () => {
  /** Record each request body by path; `pages` answers successive `/v1/query` calls. */
  function captureBodies(pages: unknown[] = [{}], batchStatus = 200) {
    const requests: Array<{ path: string; body: string }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string, init?: RequestInit) => {
        const path = new URL(url).pathname;
        const body = String(init?.body);
        requests.push({ path, body });
        if (path === '/v1/querybatch') {
          if (batchStatus !== 200)
            return Promise.resolve(
              Response.json({ code: 3, message: 'invalid query' }, { status: batchStatus }),
            );
          const { queries } = JSON.parse(body) as { queries: unknown[] };
          return Promise.resolve(Response.json({ results: queries.map(() => ({})) }));
        }
        const queryCalls = requests.filter((request) => request.path === '/v1/query').length;
        return Promise.resolve(Response.json(pages[queryCalls - 1] ?? {}));
      }),
    );
    return requests;
  }
  const service = new OsvApiService({ timeoutMs: 5000 });

  it('sends the version on every page of a tuple query', async () => {
    const requests = captureBodies([{ next_page_token: 'tok-1' }, {}]);
    await service.queryPackage('lodash', 'npm', '4.17.1', createMockContext());
    expect(requests.map(({ body }) => body)).toEqual([
      '{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.1"}',
      '{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.1","page_token":"tok-1"}',
    ]);
  });

  it('sends a PURL body unchanged', async () => {
    const requests = captureBodies();
    const pkg = resolvePackage({ purl: 'pkg:npm/lodash@4.17.1' });
    await service.queryPackage(pkg.name, pkg.ecosystem, pkg.version, createMockContext(), pkg);
    expect(requests.map(({ body }) => body)).toEqual([
      '{"package":{"purl":"pkg:npm/lodash@4.17.1"}}',
    ]);
  });

  it('binds a cursor to the versioned query', async () => {
    captureBodies([{ next_page_token: 'tok-1' }]);
    const first = await new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 }).queryPackage(
      'lodash',
      'npm',
      '4.17.1',
      createMockContext(),
    );
    if (first.invalid) throw new Error('unexpected invalid result');
    const resume = (version: string) =>
      service.queryPackage(
        'lodash',
        'npm',
        version,
        createMockContext(),
        { name: 'lodash', ecosystem: 'npm', version },
        first.nextCursor,
      );
    const requests = captureBodies();
    await resume('4.17.1');
    expect(requests.map(({ body }) => body)).toEqual([
      '{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.1","page_token":"tok-1"}',
    ]);
    await expect(resume('4.17.2')).rejects.toMatchObject({ data: { reason: 'invalid_cursor' } });
  });

  it.each([
    ['native preflight', 200, '/v1/querybatch'],
    ['fallback', 400, '/v1/query'],
  ])('sends versioned batch bodies on the %s path', async (_path, status, endpoint) => {
    const requests = captureBodies([{}, {}], status);
    await service.queryBatch(
      [
        { name: 'a', ecosystem: 'npm', version: '1.0.0' },
        { name: 'b', ecosystem: 'PyPI', version: '2.0' },
      ],
      createMockContext(),
    );
    const bodies = [
      '{"package":{"name":"a","ecosystem":"npm"},"version":"1.0.0"}',
      '{"package":{"name":"b","ecosystem":"PyPI"},"version":"2.0"}',
    ];
    expect(requests.filter(({ path }) => path === endpoint).map(({ body }) => body)).toEqual(
      endpoint === '/v1/querybatch' ? [`{"queries":[${bodies.join(',')}]}`] : bodies,
    );
  });
});

describe('GitHub Actions versions matched locally (#69)', () => {
  const GHA = 'GitHub Actions';
  const TJ = 'tj-actions/changed-files';
  const MRRH = 'GHSA-mrrh-fwg8-r2c3';
  const tjRecords = ['GHSA-mcph-m25j-8j63', MRRH].map(loadOsvRecord);
  const tjBody = `{"package":{"name":"${TJ}","ecosystem":"GitHub Actions"}}`;
  const service = new OsvApiService({ timeoutMs: 5000 });
  type PackageResult = Awaited<ReturnType<OsvApiService['queryPackage']>>;
  const valid = (result: PackageResult) => {
    if (result.invalid) throw new Error(`unexpected invalid result: ${result.message}`);
    return result;
  };

  /**
   * Answer as OSV does for an ecosystem it cannot order: a version-less query returns every
   * advisory for the package, a versioned one only those whose explicit versions list it.
   * `pages` splits the version-less answer across page tokens. Returns each query body sent.
   */
  function stubGitHubActions(records: RawOsvVulnerability[], pages?: string[][]) {
    const bodies: string[] = [];
    const strip = (value: string) => (value.startsWith('v') ? value.slice(1) : value);
    const answer = (query: {
      package: { name: string; ecosystem: string };
      version?: string;
      page_token?: string;
    }) => {
      const matched = records.filter((record) =>
        record.affected?.some(
          (entry) =>
            entry.package?.name === query.package.name &&
            entry.package?.ecosystem === query.package.ecosystem &&
            (query.version === undefined ||
              (entry.versions ?? []).some((listed) => strip(listed) === strip(query.version!))),
        ),
      );
      if (pages === undefined || query.version !== undefined) return { vulns: matched };
      const index = Number(query.page_token ?? 0);
      return {
        vulns: matched.filter(({ id }) => pages[index]!.includes(id)),
        ...(index + 1 < pages.length ? { next_page_token: String(index + 1) } : {}),
      };
    };
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string, init?: RequestInit) => {
        const parsed = new URL(url);
        if (parsed.hostname === 'www.cisa.gov') return Promise.resolve(defaultCisaKevResponse());
        const path = parsed.pathname;
        if (path.startsWith('/v1/vulns/'))
          return Promise.resolve(
            Response.json(records.find(({ id }) => path === `/v1/vulns/${id}`)),
          );
        bodies.push(String(init?.body));
        return Promise.resolve(Response.json(answer(JSON.parse(String(init?.body)))));
      }),
    );
    return bodies;
  }

  it('returns an advisory whose range covers a version OSV only string-matches', async () => {
    const bodies = stubGitHubActions(tjRecords);
    const result = valid(await service.queryPackage(TJ, GHA, '45.0.7', createMockContext()));
    expect(result).toMatchObject({
      truncated: false,
      vulns: [{ id: MRRH, fixedVersions: ['46.0.1'], severityLabel: 'HIGH' }],
    });
    expect(result.vulns).toHaveLength(1);
    expect(result).not.toHaveProperty('versionOrderingUnavailable');
    expect(bodies).toEqual([tjBody]);
  });

  it('flags a version it cannot order and keeps explicitly listed matches', async () => {
    stubGitHubActions(['GHSA-5xjx-3w67-w9x9', 'GHSA-vxmw-7h4f-hqxh'].map(loadOsvRecord));
    const result = valid(
      await service.queryPackage(
        'pypa/gh-action-pypi-publish',
        GHA,
        'v1.0.0a0',
        createMockContext(),
      ),
    );
    expect(result).toMatchObject({
      vulns: [{ id: 'GHSA-5xjx-3w67-w9x9' }],
      versionOrderingUnavailable: true,
    });
    expect(result.vulns).toHaveLength(1);
  });

  it('does not flag an unordered version whose advisories only list versions', async () => {
    stubGitHubActions([loadOsvRecord('GHSA-qmg3-hpqr-gqvc')]);
    const result = valid(
      await service.queryPackage('reviewdog/action-setup', GHA, 'v1', createMockContext()),
    );
    expect(result).toMatchObject({ vulns: [{ id: 'GHSA-qmg3-hpqr-gqvc' }] });
    expect(result).not.toHaveProperty('versionOrderingUnavailable');
  });

  it('keeps a package without advisories clean for a version it cannot order', async () => {
    stubGitHubActions(tjRecords);
    const result = valid(
      await service.queryPackage('actions/checkout', GHA, 'v4', createMockContext()),
    );
    expect(result).toMatchObject({ vulns: [], truncated: false });
    expect(result).not.toHaveProperty('versionOrderingUnavailable');
  });

  it('scopes fixed versions and severity to the queried action', async () => {
    const entry = (name: string, priority: string, fixed: string) => ({
      package: { name, ecosystem: GHA },
      severity: [{ type: 'Ubuntu', score: priority }],
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }],
    });
    stubGitHubActions([
      {
        id: 'GHSA-shared',
        affected: [
          entry('other/action', 'critical', '9.0.0'),
          entry('owner/action', 'low', '2.0.0'),
        ],
      },
    ]);
    const query = async (name: string, version: string) =>
      valid(await service.queryPackage(name, GHA, version, createMockContext())).vulns;
    expect(await query('owner/action', '1.5.0')).toMatchObject([
      { id: 'GHSA-shared', fixedVersions: ['2.0.0'], severityLabel: 'LOW' },
    ]);
    expect(await query('owner/action', '5.0.0')).toEqual([]);
    expect(await query('other/action', '5.0.0')).toMatchObject([
      { id: 'GHSA-shared', fixedVersions: ['9.0.0'], severityLabel: 'CRITICAL' },
    ]);
  });

  it('resumes version-less matching through a cursor bound to the versioned query', async () => {
    const paged = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
    const bodies = stubGitHubActions(tjRecords, [['GHSA-mcph-m25j-8j63'], [MRRH]]);
    const pkg = { name: TJ, ecosystem: GHA, version: '45.0.7' };
    const first = valid(await paged.queryPackage(TJ, GHA, '45.0.7', createMockContext()));
    expect(first).toMatchObject({ vulns: [], truncated: true, nextCursor: expect.any(String) });
    const resumed = valid(
      await paged.queryPackage(TJ, GHA, '45.0.7', createMockContext(), pkg, first.nextCursor),
    );
    expect(resumed).toMatchObject({ vulns: [{ id: MRRH }], truncated: false });
    expect(bodies).toEqual([tjBody, tjBody.replace(/}$/, ',"page_token":"1"}')]);
    await expect(
      paged.queryPackage(
        TJ,
        GHA,
        '40.2.3',
        createMockContext(),
        { ...pkg, version: '40.2.3' },
        first.nextCursor,
      ),
    ).rejects.toMatchObject({ data: { reason: 'invalid_cursor' } });
  });

  it('stops at the page cap and leaves an empty unordered result unconfirmed', async () => {
    const bodies: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((_url: string, init?: RequestInit) => {
        bodies.push(String(init?.body));
        return Promise.resolve(Response.json({ next_page_token: 'more' }));
      }),
    );
    const capped = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 3 });
    const result = valid(
      await capped.queryPackage('actions/download-artifact', GHA, 'v4', createMockContext()),
    );
    expect(result).toMatchObject({ vulns: [], truncated: true, versionOrderingUnavailable: true });
    expect(bodies).toHaveLength(3);
    for (const body of bodies) expect(JSON.parse(body)).not.toHaveProperty('version');
  });

  it.each([false, true])(
    'settles at the operation deadline with a completed checkpoint = %s',
    async (checkpoint) => {
      vi.useFakeTimers();
      try {
        const stalled = (signal: AbortSignal) =>
          new Response(
            new ReadableStream({
              start(controller) {
                signal.addEventListener('abort', () => controller.error(signal.reason), {
                  once: true,
                });
              },
            }),
          );
        const fetch = vi.fn((_url: string, init: RequestInit) =>
          Promise.resolve(stalled(init.signal!)),
        );
        if (checkpoint)
          fetch.mockResolvedValueOnce(
            Response.json({ vulns: tjRecords, next_page_token: 'page-1' }),
          );
        vi.stubGlobal('fetch', fetch);
        const pending = new OsvApiService({ timeoutMs: 60_000 }).queryPackage(
          TJ,
          GHA,
          '45.0.7',
          createMockContext(),
        );
        const assertion = checkpoint
          ? expect(pending).resolves.toMatchObject({
              truncated: true,
              nextCursor: expect.any(String),
              vulns: [{ id: MRRH }],
            })
          : expect(pending).rejects.toMatchObject({ code: JsonRpcErrorCode.Timeout });
        await vi.advanceTimersByTimeAsync(50_000);
        await assertion;
        expect(fetch).toHaveBeenCalledTimes(checkpoint ? 2 : 1);
      } finally {
        vi.useRealTimers();
      }
    },
  );
});

describe('OsvApiService RUSTSEC informational kind (#70)', () => {
  /** A crates.io affected entry for `name`, carrying `databaseSpecific` when it is not undefined. */
  const crate = (name: string, databaseSpecific?: unknown) => ({
    package: { name, ecosystem: 'crates.io' },
    ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0-0' }] }],
    ...(databaseSpecific === undefined ? {} : { database_specific: databaseSpecific }),
  });

  /** Query `ansi_term` 0.12.1 against one advisory with `affected`; returns its package vuln. */
  async function queried(affected: object[]) {
    stubOsvApi({ query: () => [{ id: 'RUSTSEC-2026-0001', affected } as RawOsvVulnerability] });
    const result = await new OsvApiService().queryPackage(
      'ansi_term',
      'crates.io',
      '0.12.1',
      createMockContext(),
    );
    if (result.invalid) throw new Error(result.message);
    return result.vulns[0]!;
  }

  it.each([
    [
      'the single matching entry',
      [crate('ansi_term', { informational: 'unmaintained' })],
      'unmaintained',
    ],
    [
      'the matching entry beside the other RUSTSEC metadata',
      [crate('ansi_term', { categories: [], cvss: null, informational: 'unsound', source: 'x' })],
      'unsound',
    ],
    [
      'every matching entry agreeing, names compared as crates.io normalizes them',
      [
        crate('ansi_term', { informational: 'notice' }),
        crate('Ansi-Term', { informational: 'notice' }),
      ],
      'notice',
    ],
    [
      'the matching entry, whatever another package publishes',
      [
        crate('ansi_term', { informational: 'unsound' }),
        crate('yansi', { informational: 'unmaintained' }),
      ],
      'unsound',
    ],
  ])('carries the value of %s', async (_case, affected, kind) => {
    expect((await queried(affected)).informational).toBe(kind);
  });

  it.each([
    ['a null value', [crate('ansi_term', { informational: null })]],
    ['a number', [crate('ansi_term', { informational: 1 })]],
    ['a boolean', [crate('ansi_term', { informational: true })]],
    ['a list', [crate('ansi_term', { informational: ['unmaintained'] })]],
    ['an object', [crate('ansi_term', { informational: { kind: 'unmaintained' } })]],
    ['no informational key', [crate('ansi_term', { categories: [], cvss: null })]],
    ['a null database_specific', [crate('ansi_term', null)]],
    ['a string database_specific', [crate('ansi_term', 'unmaintained')]],
    ['no database_specific', [crate('ansi_term')]],
    [
      'matching entries that disagree',
      [
        crate('ansi_term', { informational: 'unsound' }),
        crate('ansi-term', { informational: 'notice' }),
      ],
    ],
    [
      'a matching entry with a null beside one with a value',
      [
        crate('ansi_term', { informational: 'unsound' }),
        crate('ansi-term', { informational: null }),
      ],
    ],
    [
      'a matching entry without the key beside one with a value',
      [crate('ansi_term', {}), crate('ansi-term', { informational: 'unsound' })],
    ],
    [
      'a value on another package’s entry only',
      [crate('ansi_term', {}), crate('yansi', { informational: 'unmaintained' })],
    ],
    ['no matching entry', [crate('yansi', { informational: 'unmaintained' })]],
  ])('leaves the field absent for %s', async (_case, affected) => {
    expect(await queried(affected)).not.toHaveProperty('informational');
  });

  it('carries the live RUSTSEC values and never copies one onto an alias twin', async () => {
    stubOsvApi({
      query: (pkg) =>
        pkg.name === 'typemap'
          ? [loadOsvRecord('GHSA-vfv3-9w6v-23jp'), loadOsvRecord('RUSTSEC-2019-0039')]
          : [loadOsvRecord('RUSTSEC-2020-0071')],
    });
    const service = new OsvApiService();
    const typemap = await service.queryPackage(
      'typemap',
      'crates.io',
      '0.3.3',
      createMockContext(),
    );
    const time = await service.queryPackage('time', 'crates.io', '0.1.45', createMockContext());
    if (typemap.invalid || time.invalid) throw new Error('crates.io was rejected.');
    expect(typemap.vulns.map((v) => [v.id, v.informational])).toEqual([
      ['GHSA-vfv3-9w6v-23jp', undefined],
      ['RUSTSEC-2019-0039', 'unmaintained'],
    ]);
    expect(typemap.vulns[0]).not.toHaveProperty('informational');
    expect(time.vulns[0]).not.toHaveProperty('informational');
    expect(time.vulns[0]!.affected[0]!.database_specific).toMatchObject({ informational: null });
  });

  it('carries the value into batch briefs and advisory retrieval, never onto a full record', async () => {
    stubOsvApi({ query: () => [loadOsvRecord('RUSTSEC-2021-0139')] });
    const service = new OsvApiService();
    const ansiTerm = { name: 'ansi_term', ecosystem: 'crates.io', version: '0.12.1' };
    const [row] = await service.queryBatch([ansiTerm], createMockContext());
    expect(row!.vulns).toEqual([
      expect.objectContaining({ id: 'RUSTSEC-2021-0139', informational: 'unmaintained' }),
    ]);
    const { advisory } = await service.getPackageVulnerability(
      'RUSTSEC-2021-0139',
      resolvePackage(ansiTerm),
      createMockContext(),
    );
    expect(advisory!.informational).toBe('unmaintained');
    const lookup = await service.getVulnerability('RUSTSEC-2021-0139', createMockContext());
    expect(lookup.found).toBe(true);
    if (!lookup.found) return;
    const record = lookup.vulnerability;
    expect(record).not.toHaveProperty('informational');
    expect(record.affected[0]!.database_specific).toMatchObject({ informational: 'unmaintained' });
  });
});

describe('GIT repository URL case handling (#106)', () => {
  it.each([
    [
      'https://github.com/curl/curl',
      'https://github.com/curl/curl',
      ['https://github.com/curl/curl'],
    ],
    [
      'HTTPS://GitHub.com/curl/curl',
      'https://github.com/curl/curl',
      ['https://github.com/curl/curl'],
    ],
    [
      'https://github.com/curl/curl.GIT',
      'https://github.com/curl/curl.git',
      ['https://github.com/curl/curl.git'],
    ],
    [
      'https://github.com/curl/curl.Git/',
      'https://github.com/curl/curl.git/',
      ['https://github.com/curl/curl.git/'],
    ],
    [
      'https://github.com/curl/curl.GIT///',
      'https://github.com/curl/curl.git///',
      ['https://github.com/curl/curl.git///'],
    ],
    [
      'ssh://git@GitHub.com/curl/curl',
      'ssh://git@github.com/curl/curl',
      ['ssh://git@github.com/curl/curl'],
    ],
    [
      'GIT+HTTPS://GitHub.com:443/curl/curl.GIT',
      'git+https://github.com:443/curl/curl.git',
      ['git+https://github.com:443/curl/curl.git'],
    ],
    [
      'https://[2001:DB8::1]:8443/curl/curl.GIT',
      'https://[2001:db8::1]:8443/curl/curl.git',
      ['https://[2001:db8::1]:8443/curl/curl.git'],
    ],
    ['GitHub.com/curl/curl', 'github.com/curl/curl', ['github.com/curl/curl']],
    [
      'GitHub.com:443/curl/curl.GIT',
      'github.com:443/curl/curl.git',
      ['github.com:443/curl/curl.git'],
    ],
    [
      'git@GitHub.com:curl/curl.GIT',
      'git@github.com:curl/curl.git',
      ['git@github.com:curl/curl.git'],
    ],
    [
      'git@GitHub.com:Org/Repo',
      'git@github.com:Org/Repo',
      ['git@github.com:Org/Repo', 'git@github.com:org/repo'],
    ],
    [
      'git@[2001:DB8::1]:Org/Repo.GIT',
      'git@[2001:db8::1]:Org/Repo.git',
      ['git@[2001:db8::1]:Org/Repo.git', 'git@[2001:db8::1]:org/repo.git'],
    ],
    [
      'HTTPS://GitHub.com/HDFGroup/hdf5',
      'https://github.com/HDFGroup/hdf5',
      ['https://github.com/HDFGroup/hdf5', 'https://github.com/hdfgroup/hdf5'],
    ],
    [
      'HTTPS://GitHub.com/HDFGroup/hdf5.GIT/',
      'https://github.com/HDFGroup/hdf5.git/',
      ['https://github.com/HDFGroup/hdf5.git/', 'https://github.com/hdfgroup/hdf5.git/'],
    ],
    [
      'https://github.com/ImageMagick/ImageMagick',
      'https://github.com/ImageMagick/ImageMagick',
      ['https://github.com/ImageMagick/ImageMagick', 'https://github.com/imagemagick/imagemagick'],
    ],
    [
      'GitLab.GNOME.org/GNOME/libxml2.GIT?ref=main#Top',
      'gitlab.gnome.org/GNOME/libxml2.git?ref=main#Top',
      [
        'gitlab.gnome.org/GNOME/libxml2.git?ref=main#Top',
        'gitlab.gnome.org/gnome/libxml2.git?ref=main#top',
      ],
    ],
    ['HDFGroup/hdf5', 'HDFGroup/hdf5', ['HDFGroup/hdf5', 'hdfgroup/hdf5']],
    ['FOO:Bar', 'FOO:Bar', ['FOO:Bar', 'foo:bar']],
    ['https://example.GIT/', 'https://example.git/', ['https://example.git/']],
  ])('normalizes GIT wire URL %s -> %s with targets %j', (input, expectedWire, expectedTargets) => {
    expect(normalizeGitWireUrl(input)).toBe(expectedWire);
    expect(gitTargetNames(input)).toEqual(expectedTargets);
  });

  const makeGitRecord = (id: string, repo: string, pkg?: { name: string; ecosystem: string }) => ({
    id,
    summary: `Advisory ${id}`,
    severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' }],
    affected: [
      {
        ...(pkg ? { package: pkg } : {}),
        ranges: [{ type: 'GIT' as const, repo, events: [{ introduced: '0' }] }],
      },
    ],
  });

  it('characterizes lowercase GIT queries: byte-identical wire body, single query, v1 cursor, v2 rejected', async () => {
    const sent: unknown[] = [];
    const curlRecord = makeGitRecord('CURL-CVE-2024-0853', 'https://github.com/curl/curl.git');
    let call = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        if (new URL(String(url)).hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        sent.push(JSON.parse(String(init?.body)));
        call++;
        if (call === 1) return Response.json({ vulns: [curlRecord], next_page_token: 'p2' });
        return Response.json({});
      }),
    );
    const service = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
    const pkg = resolvePackage({
      name: 'https://github.com/curl/curl',
      ecosystem: 'GIT',
      version: '8.5.0',
    });
    const first = await service.queryPackage(
      pkg.name,
      pkg.ecosystem,
      pkg.version,
      createMockContext(),
      pkg,
    );
    expect(first.invalid).toBe(false);
    if (first.invalid) return;
    expect(first.vulns.map((v) => v.id)).toEqual(['CURL-CVE-2024-0853']);
    expect(first.truncated).toBe(true);
    expect(first.nextCursor).toBeTypeOf('string');
    expect(first).not.toHaveProperty('sourceNames');
    expect(first).not.toHaveProperty('sourceResolutionUnavailable');
    expect(sent).toEqual([
      { package: { name: 'https://github.com/curl/curl', ecosystem: 'GIT' }, version: '8.5.0' },
    ]);

    const second = await service.queryPackage(
      pkg.name,
      pkg.ecosystem,
      pkg.version,
      createMockContext(),
      pkg,
      first.nextCursor,
    );
    expect(second.invalid).toBe(false);
    if (second.invalid) return;
    expect(second.truncated).toBe(false);
    expect(sent[1]).toEqual({
      package: { name: 'https://github.com/curl/curl', ecosystem: 'GIT' },
      version: '8.5.0',
      page_token: 'p2',
    });

    const forgedV2 = encodeSourceCursor(packageBody(pkg), [
      { name: 'https://github.com/curl/curl' },
    ]);
    await expect(
      service.queryPackage(
        pkg.name,
        pkg.ecosystem,
        pkg.version,
        createMockContext(),
        pkg,
        forgedV2,
      ),
    ).rejects.toMatchObject({ data: { reason: 'invalid_cursor' } });
    await expect(
      service.getPackageVulnerability('CURL-CVE-2024-0853', pkg, createMockContext(), forgedV2),
    ).rejects.toMatchObject({ data: { reason: 'invalid_cursor' } });
    expect(sent).toHaveLength(2);
  });

  it('lowercases scheme, host, and trailing .GIT into a single query when path is lowercase and resumes v1 cursors', async () => {
    const cases = [
      ['HTTPS://GitHub.com/curl/curl', 'https://github.com/curl/curl'],
      ['https://github.com/curl/curl.GIT', 'https://github.com/curl/curl.git'],
      ['https://github.com/curl/curl.Git/', 'https://github.com/curl/curl.git/'],
      ['ssh://git@GitHub.com/curl/curl', 'ssh://git@github.com/curl/curl'],
      ['GitHub.com/curl/curl', 'github.com/curl/curl'],
      ['git@GitHub.com:curl/curl.GIT', 'git@github.com:curl/curl.git'],
    ] as const;

    for (const [inputName, expectedWireName] of cases) {
      const sent: unknown[] = [];
      let call = 0;
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string | URL, init?: RequestInit) => {
          if (new URL(String(url)).hostname === 'www.cisa.gov') return defaultCisaKevResponse();
          sent.push(JSON.parse(String(init?.body)));
          call++;
          return call === 1
            ? Response.json({
                vulns: [makeGitRecord('CURL-1', expectedWireName)],
                next_page_token: 'next-1',
              })
            : Response.json({ vulns: [makeGitRecord('CURL-2', expectedWireName)] });
        }),
      );
      const service = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
      const pkg = resolvePackage({ name: inputName, ecosystem: 'GIT', version: '8.5.0' });
      const first = await service.queryPackage(
        pkg.name,
        pkg.ecosystem,
        pkg.version,
        createMockContext(),
        pkg,
      );
      expect(first.invalid).toBe(false);
      if (first.invalid) return;
      expect(first.vulns.map((v) => v.id)).toEqual(['CURL-1']);
      expect(first.truncated).toBe(true);
      expect(first).not.toHaveProperty('sourceNames');
      expect(sent).toEqual([
        { package: { name: expectedWireName, ecosystem: 'GIT' }, version: '8.5.0' },
      ]);

      const resumed = await service.queryPackage(
        pkg.name,
        pkg.ecosystem,
        pkg.version,
        createMockContext(),
        pkg,
        first.nextCursor,
      );
      expect(resumed.invalid).toBe(false);
      if (resumed.invalid) return;
      expect(resumed.truncated).toBe(false);
      expect(resumed.vulns.map((v) => v.id)).toEqual(['CURL-2']);
      expect(sent[1]).toEqual({
        package: { name: expectedWireName, ecosystem: 'GIT' },
        version: '8.5.0',
        page_token: 'next-1',
      });

      const forgedV2 = encodeSourceCursor(packageBody(pkg), [{ name: expectedWireName }]);
      await expect(
        service.getPackageVulnerability('CURL-1', pkg, createMockContext(), forgedV2),
      ).rejects.toMatchObject({ data: { reason: 'invalid_cursor' } });
    }
  });

  it('queries both host-normalized and lowercased spellings for mixed-case GIT paths, merging and deduplicating in order', async () => {
    const sent: Array<{ package: { name: string; ecosystem: string }; version?: string }> = [];
    const mixedOnly = makeGitRecord('OSV-2023-104', 'https://github.com/HDFGroup/hdf5');
    const shared = makeGitRecord('CVE-SHARED-1', 'https://github.com/HDFGroup/hdf5');
    const lowerOnly = makeGitRecord('CVE-2024-29157', 'https://github.com/hdfgroup/hdf5');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        if (new URL(String(url)).hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        const body = JSON.parse(String(init?.body)) as {
          package: { name: string; ecosystem: string };
          version?: string;
        };
        sent.push(body);
        if (body.package.name === 'https://github.com/HDFGroup/hdf5') {
          return Response.json({ vulns: [mixedOnly, shared] });
        }
        if (body.package.name === 'https://github.com/hdfgroup/hdf5') {
          return Response.json({ vulns: [shared, lowerOnly] });
        }
        return Response.json({});
      }),
    );

    const service = new OsvApiService({ timeoutMs: 5000 });
    const exactPkg = resolvePackage({
      name: 'HTTPS://GitHub.com/HDFGroup/hdf5',
      ecosystem: 'GIT',
      version: '1.14.3',
    });
    const exact = await service.queryPackage(
      exactPkg.name,
      exactPkg.ecosystem,
      exactPkg.version,
      createMockContext(),
      exactPkg,
    );
    expect(exact.invalid).toBe(false);
    if (exact.invalid) return;
    expect(exact.vulns.map((v) => v.id)).toEqual([
      'OSV-2023-104',
      'CVE-SHARED-1',
      'CVE-2024-29157',
    ]);
    expect(exact.truncated).toBe(false);
    expect(exact).not.toHaveProperty('sourceNames');
    expect(exact).not.toHaveProperty('sourceResolutionUnavailable');
    expect(sent).toEqual([
      {
        package: { name: 'https://github.com/HDFGroup/hdf5', ecosystem: 'GIT' },
        version: '1.14.3',
      },
      {
        package: { name: 'https://github.com/hdfgroup/hdf5', ecosystem: 'GIT' },
        version: '1.14.3',
      },
    ]);

    sent.length = 0;
    const widePkg = resolvePackage({
      name: 'https://github.com/HDFGroup/hdf5',
      ecosystem: 'GIT',
      version: null,
    });
    const wide = await service.queryPackage(
      widePkg.name,
      widePkg.ecosystem,
      null,
      createMockContext(),
      widePkg,
    );
    expect(wide.invalid).toBe(false);
    if (wide.invalid) return;
    expect(wide.vulns.map((v) => v.id)).toEqual(['OSV-2023-104', 'CVE-SHARED-1', 'CVE-2024-29157']);
    expect(sent).toEqual([
      { package: { name: 'https://github.com/HDFGroup/hdf5', ecosystem: 'GIT' } },
      { package: { name: 'https://github.com/hdfgroup/hdf5', ecosystem: 'GIT' } },
    ]);
  });

  it('fails the query when either mixed-case GIT target fails', async () => {
    const sent: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        if (new URL(String(url)).hostname === 'www.cisa.gov') return defaultCisaKevResponse();
        const body = JSON.parse(String(init?.body)) as { package: { name: string } };
        sent.push(body.package.name);
        if (body.package.name === 'https://github.com/HDFGroup/hdf5') {
          return Response.json({
            vulns: [makeGitRecord('OSV-2023-104', 'https://github.com/HDFGroup/hdf5')],
          });
        }
        return Response.json({ code: 13, message: 'internal' }, { status: 500 });
      }),
    );
    vi.useFakeTimers();
    try {
      const service = new OsvApiService({ timeoutMs: 5000 });
      const pending = service.queryPackage(
        'https://github.com/HDFGroup/hdf5',
        'GIT',
        '1.14.3',
        createMockContext(),
      );
      const handled = pending.catch((error) => error);
      await vi.runAllTimersAsync();
      const error = await handled;
      expect(error).toMatchObject({ code: JsonRpcErrorCode.ServiceUnavailable });
      expect(sent[0]).toBe('https://github.com/HDFGroup/hdf5');
      expect(sent[1]).toBe('https://github.com/hdfgroup/hdf5');
    } finally {
      vi.useRealTimers();
    }
  });

  it('paginates mixed-case GIT targets with a validated v2 cursor, preserves legacy v1 cursors, and validates getPackageVulnerability cursors without extra I/O', async () => {
    const sent: Array<{ package: { name: string }; page_token?: string }> = [];
    const r1 = makeGitRecord('OSV-P1', 'https://github.com/HDFGroup/hdf5');
    const r2 = makeGitRecord('OSV-P2', 'https://github.com/HDFGroup/hdf5');
    const r3 = makeGitRecord('CVE-L1', 'https://github.com/hdfgroup/hdf5');
    const fetch = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      if (parsed.hostname === 'www.cisa.gov') return defaultCisaKevResponse();
      if (parsed.pathname === '/v1/vulns/OSV-P1') return Response.json(r1);
      const body = JSON.parse(String(init?.body)) as {
        package: { name: string };
        page_token?: string;
      };
      sent.push(body);
      if (body.package.name === 'https://github.com/HDFGroup/hdf5') {
        return body.page_token === undefined
          ? Response.json({ vulns: [r1], next_page_token: 'mixed-2' })
          : Response.json({ vulns: [r2] });
      }
      return Response.json({ vulns: [r3] });
    });
    vi.stubGlobal('fetch', fetch);

    const service = new OsvApiService({ timeoutMs: 5000, maxQueryPages: 1 });
    const pkg = resolvePackage({
      name: 'HTTPS://GitHub.com/HDFGroup/hdf5',
      ecosystem: 'GIT',
      version: '1.14.3',
    });

    const p1 = await service.queryPackage(
      pkg.name,
      pkg.ecosystem,
      pkg.version,
      createMockContext(),
      pkg,
    );
    expect(p1.invalid).toBe(false);
    if (p1.invalid) return;
    expect(p1.truncated).toBe(true);
    expect(p1.vulns.map((v) => v.id)).toEqual(['OSV-P1']);
    expect(p1).not.toHaveProperty('sourceNames');
    expect(p1.nextCursor).toBeTypeOf('string');

    const p2 = await service.queryPackage(
      pkg.name,
      pkg.ecosystem,
      pkg.version,
      createMockContext(),
      pkg,
      p1.nextCursor,
    );
    expect(p2.invalid).toBe(false);
    if (p2.invalid) return;
    expect(p2.truncated).toBe(true);
    expect(p2.vulns.map((v) => v.id)).toEqual(['OSV-P2']);

    const p3 = await service.queryPackage(
      pkg.name,
      pkg.ecosystem,
      pkg.version,
      createMockContext(),
      pkg,
      p2.nextCursor,
    );
    expect(p3.invalid).toBe(false);
    if (p3.invalid) return;
    expect(p3.truncated).toBe(false);
    expect(p3.vulns.map((v) => v.id)).toEqual(['CVE-L1']);
    expect(sent).toEqual([
      {
        package: { name: 'https://github.com/HDFGroup/hdf5', ecosystem: 'GIT' },
        version: '1.14.3',
      },
      {
        package: { name: 'https://github.com/HDFGroup/hdf5', ecosystem: 'GIT' },
        version: '1.14.3',
        page_token: 'mixed-2',
      },
      {
        package: { name: 'https://github.com/hdfgroup/hdf5', ecosystem: 'GIT' },
        version: '1.14.3',
      },
    ]);

    // Valid v2 cursor on getPackageVulnerability succeeds with 1 GET and no sourceNames.
    const callsBefore = fetch.mock.calls.length;
    const detail = await service.getPackageVulnerability(
      'OSV-P1',
      pkg,
      createMockContext(),
      p1.nextCursor,
    );
    expect(detail.advisory?.id).toBe('OSV-P1');
    expect(detail).not.toHaveProperty('sourceNames');
    expect(detail).not.toHaveProperty('sourceResolutionUnavailable');
    expect(fetch.mock.calls.length).toBe(callsBefore + 1);

    // Tampered v2 cursors reject with zero I/O on both queryPackage and getPackageVulnerability.
    const tamperedCursors = [
      encodeSourceCursor(packageBody(pkg), [
        { name: 'https://github.com/HDFGroup/hdf5', token: null },
        { name: 'https://github.com/evil/repo' },
      ]),
      encodeSourceCursor(packageBody(pkg), [
        { name: 'https://github.com/hdfgroup/hdf5' },
        { name: 'https://github.com/HDFGroup/hdf5' },
      ]),
      encodeSourceCursor(packageBody(pkg), [{ name: 'https://github.com/HDFGroup/hdf5' }]),
      encodeSourceCursor(
        packageBody(pkg),
        [
          { name: 'https://github.com/HDFGroup/hdf5', token: null },
          { name: 'https://github.com/hdfgroup/hdf5' },
        ],
        true,
      ),
    ];
    const callsBeforeTampered = fetch.mock.calls.length;
    for (const badCursor of tamperedCursors) {
      await expect(
        service.queryPackage(
          pkg.name,
          pkg.ecosystem,
          pkg.version,
          createMockContext(),
          pkg,
          badCursor,
        ),
      ).rejects.toMatchObject({ data: { reason: 'invalid_cursor' } });
      await expect(
        service.getPackageVulnerability('OSV-P1', pkg, createMockContext(), badCursor),
      ).rejects.toMatchObject({ data: { reason: 'invalid_cursor' } });
    }
    expect(fetch.mock.calls.length).toBe(callsBeforeTampered);

    // Legacy v1 cursor issued before #106 still resumes on the single-target path.
    const legacyPkg = resolvePackage({
      name: 'https://github.com/HDFGroup/hdf5',
      ecosystem: 'GIT',
      version: '1.14.3',
    });
    const legacyV1 = encodeQueryCursor(packageBody(legacyPkg), 'mixed-2');
    const legacyResumed = await service.queryPackage(
      legacyPkg.name,
      legacyPkg.ecosystem,
      legacyPkg.version,
      createMockContext(),
      legacyPkg,
      legacyV1,
    );
    expect(legacyResumed.invalid).toBe(false);
    if (legacyResumed.invalid) return;
    expect(legacyResumed.truncated).toBe(false);
    expect(legacyResumed.vulns.map((v) => v.id)).toEqual(['OSV-P2']);
  });

  it('returns truncated v2 cursor when 50s deadline expires after the first mixed-case GIT target completes', async () => {
    vi.useFakeTimers();
    try {
      const r1 = makeGitRecord('OSV-2023-104', 'https://github.com/HDFGroup/hdf5');
      let call = 0;
      vi.stubGlobal(
        'fetch',
        vi.fn((url: string | URL, init?: RequestInit) => {
          if (new URL(String(url)).hostname === 'www.cisa.gov') {
            return Promise.resolve(defaultCisaKevResponse());
          }
          call++;
          if (call === 1) return Promise.resolve(Response.json({ vulns: [r1] }));
          return new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), {
              once: true,
            });
          });
        }),
      );
      const service = new OsvApiService({ timeoutMs: 60_000 });
      const pending = service.queryPackage(
        'https://github.com/HDFGroup/hdf5',
        'GIT',
        '1.14.3',
        createMockContext(),
      );
      await vi.advanceTimersByTimeAsync(50_000);
      const result = await pending;
      expect(result.invalid).toBe(false);
      if (result.invalid) return;
      expect(result.truncated).toBe(true);
      expect(result.vulns.map((v) => v.id)).toEqual(['OSV-2023-104']);
      expect(result.nextCursor).toBeTypeOf('string');
      expect(result).not.toHaveProperty('sourceNames');
    } finally {
      vi.useRealTimers();
    }
  });
});
