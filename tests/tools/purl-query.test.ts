/**
 * @fileoverview PURL queries through real normalization, native batches and both output surfaces.
 * @module tests/tools/purl-query.test
 */
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { osvQueryBatch, osvQueryPackage } from '@/mcp-server/tools/definitions/index.js';
import { initDepsDevService } from '@/services/deps-dev/deps-dev-service.js';
import { initOsvApiService } from '@/services/osv-api/osv-api-service.js';
import { resolvePackage } from '@/services/osv-api/package-identifier.js';
import { contentText } from '../helpers/markdown.js';
import {
  captureOsvQueries,
  defaultDepsDevResponse,
  loadOsvRecord,
} from '../helpers/osv-fixtures.js';

afterEach(() => vi.unstubAllGlobals());
describe('PURL package queries', () => {
  it('uses release aliases for both tools and rejects only the ambiguous batch row', async () => {
    const bodies = captureOsvQueries([]);
    initOsvApiService();
    const ubuntu = { name: 'openssl', ecosystem: 'Ubuntu:jammy', version: '3.0.2-0ubuntu1' };
    const ambiguous = { name: 'pillow', ecosystem: 'Echo:pypi', version: '10.0.0' };
    const single = await runToolContract(osvQueryPackage, ubuntu);
    expect(single.structuredContent).toMatchObject({
      queryMeta: { ecosystem: 'Ubuntu:22.04:LTS', vulnCount: 0 },
    });
    expect(contentText(single)).toContain('Ubuntu:22.04:LTS');
    const error = await runToolContract(osvQueryPackage, ambiguous);
    expect(error.structuredContent).toMatchObject({
      error: {
        data: { reason: 'invalid_ecosystem_suffix', recovery: { hint: expect.any(String) } },
      },
    });
    expect(contentText(error)).toContain('Echo:PyPi');
    const batch = await runToolContract(osvQueryBatch, { packages: [ubuntu, ambiguous] });
    expect(batch.structuredContent).toMatchObject({
      summary: { cleanCount: 1, errorRows: [1] },
      results: [
        { ecosystem: 'Ubuntu:22.04:LTS', error: null },
        { error: expect.stringContaining('Echo:PyPi') },
      ],
    });
    expect(contentText(batch)).toContain('Echo:PyPi');
    expect(bodies).toEqual([
      { package: { name: 'openssl', ecosystem: 'Ubuntu:22.04:LTS' }, version: ubuntu.version },
      { package: { name: 'openssl', ecosystem: 'Ubuntu:22.04:LTS' }, version: ubuntu.version },
    ]);
  });

  it('echoes the case-sensitive npm name and scopes fixes on both result surfaces', async () => {
    const raw = loadOsvRecord('GHSA-29mw-wpgm-hmr9');
    const record = {
      ...raw,
      affected: [
        {
          package: { name: 'Lodash', ecosystem: 'npm' },
          ranges: [{ type: 'SEMVER' as const, events: [{ fixed: '4.17.21' }] }],
        },
        {
          package: { name: 'lodash', ecosystem: 'npm' },
          ranges: [{ type: 'SEMVER' as const, events: [{ fixed: '9.0.0' }] }],
        },
      ],
    };
    const bodies = captureOsvQueries([record]);
    initOsvApiService();
    const purl = 'pkg:npm/Lodash@4.17.20';
    const result = await runToolContract(osvQueryPackage, { purl });
    expect(result.structuredContent).toMatchObject({
      queryMeta: { package: 'Lodash', purl, vulnCount: 1 },
      vulns: [{ fixedVersions: ['4.17.21'] }],
    });
    expect(contentText(result)).toContain('Package:** `Lodash`');
    expect(contentText(result)).toContain('Fixed in 4.17.21');
    const batch = await runToolContract(osvQueryBatch, { packages: [{ purl }] });
    expect(batch.structuredContent).toMatchObject({
      results: [{ name: 'Lodash', purl, vulnCount: 1 }],
    });
    expect(contentText(batch)).toContain('`Lodash`');
    const page = { advisoryId: record.id!, path: '/fixedVersions' };
    const field = await runToolContract(osvQueryPackage, { purl, page });
    expect(field.structuredContent).toMatchObject({ page: { entries: [{ value: '4.17.21' }] } });
    expect(contentText(field)).toContain('4.17.21');
    const pastEnd = await runToolContract(osvQueryPackage, { purl, page: { ...page, offset: 2 } });
    expect(pastEnd.structuredContent).toMatchObject({ page: { entries: [], nextOffset: null } });
    expect(contentText(pastEnd)).not.toContain('4.17.21');
    expect(bodies).toEqual([{ package: { purl } }, { package: { purl } }]);
  });

  it('queries bare package-manager aliases as their corresponding ecosystems', async () => {
    const bodies = captureOsvQueries([]);
    initOsvApiService();
    const packages = [
      { name: 'django', ecosystem: 'Pip', version: '3.2.0' },
      { name: 'rack', ecosystem: 'GEM', version: '2.2.3' },
    ];
    const single = await runToolContract(osvQueryPackage, packages[0]!);
    expect(single.structuredContent).toMatchObject({
      queryMeta: { ecosystem: 'PyPI', vulnCount: 0 },
    });
    expect(contentText(single)).toContain('PyPI');
    const batch = await runToolContract(osvQueryBatch, { packages });
    expect(batch.structuredContent).toMatchObject({
      results: [
        { ecosystem: 'PyPI', error: null },
        { ecosystem: 'RubyGems', error: null },
      ],
    });
    expect(contentText(batch)).toContain('RubyGems');
    expect(bodies).toEqual([
      { package: { name: 'django', ecosystem: 'PyPI' }, version: '3.2.0' },
      { package: { name: 'django', ecosystem: 'PyPI' }, version: '3.2.0' },
      { package: { name: 'rack', ecosystem: 'RubyGems' }, version: '2.2.3' },
    ]);
  });

  it.each([
    [
      { name: 'openssl', ecosystem: 'Alpine', version: '3.0.8-r0' },
      'alpine_release_required',
      'Alpine:v3.17',
    ],
    [
      { name: 'log4j-core', ecosystem: 'Maven', version: '2.14.1' },
      'invalid_maven_name',
      'groupId:artifactId',
    ],
    [
      { purl: 'pkg:deb/debian/openssl@3.0.8-1?distro=debian-unknown' },
      'invalid_debian_distro',
      'Debian:12',
    ],
  ] as const)('surfaces actionable coordinate errors for %j', async (input, reason, hint) => {
    const bodies = captureOsvQueries([]);
    initOsvApiService();
    const reply = await runToolContract(osvQueryPackage, input);
    expect(reply.structuredContent).toMatchObject({
      error: { data: { reason, recovery: { hint: expect.stringContaining(hint) } } },
    });
    expect(JSON.stringify(reply.content)).toContain(hint);
    expect(bodies).toEqual([]);
  });

  it('rejects an ambiguous Debian major before any request, naming its releases on both surfaces', async () => {
    const bodies = captureOsvQueries([]);
    initOsvApiService();
    const reply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:deb/debian/openssl@3.0.8-1?distro=3',
    });
    const message =
      'Debian 3 names several releases (3.0, 3.1). Provide one of them, a point release of it, or its codename, or use a release-qualified tuple such as Debian:3.0.';
    expect(reply.structuredContent).toMatchObject({
      error: { message, data: { reason: 'invalid_debian_distro' } },
    });
    expect(JSON.stringify(reply.content)).toContain('Debian 3 names several releases (3.0, 3.1).');
    expect(bodies).toEqual([]);
  });

  it.each(['4.1', '6.10', '12.4.1', 'debian-unknown'])(
    'rejects Debian distro %s before any request, naming a point release on both surfaces',
    async (distro) => {
      const bodies = captureOsvQueries([]);
      initOsvApiService();
      const reply = await runToolContract(osvQueryPackage, {
        purl: `pkg:deb/debian/openssl@3.0.8-1?distro=${distro}`,
      });
      expect(reply.structuredContent).toMatchObject({
        error: {
          message: expect.stringContaining('debian-12.4'),
          data: {
            reason: 'invalid_debian_distro',
            recovery: { hint: expect.stringContaining('12.4') },
          },
        },
      });
      const text = JSON.stringify(reply.content);
      expect(text).toContain('debian-12.4');
      expect(text).toContain('point release');
      expect(bodies).toEqual([]);
    },
  );

  it('fails a rejected Debian distro on its own batch row and scopes the point-release row', async () => {
    const bodies = captureOsvQueries([]);
    initOsvApiService();
    const packages = [
      { purl: 'pkg:deb/debian/openssl@3.0.8-1?distro=2' },
      { purl: 'pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=debian-12.4' },
    ];
    const reply = await runToolContract(osvQueryBatch, { packages });
    expect(osvQueryBatch.output.parse(reply.structuredContent)).toMatchObject({
      summary: { errorRows: [0], cleanCount: 1 },
      results: [
        {
          purl: packages[0]!.purl,
          error: expect.stringContaining('Debian 2 names several releases (2.0, 2.1, 2.2).'),
        },
        { purl: packages[1]!.purl, ecosystem: 'Debian:12', error: null },
      ],
    });
    expect(JSON.stringify(reply.content)).toContain('Debian 2 names several releases');
    expect(bodies).toEqual([
      { package: { purl: 'pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=12' } },
    ]);
  });

  it('explains indexed and fallback ecosystem rejections at their original batch rows', async () => {
    const native = vi.fn().mockImplementation(() =>
      Promise.resolve(
        Response.json(
          {
            code: 3,
            message:
              'error in query at index 0: rpc error: code = InvalidArgument desc = invalid ecosystem',
          },
          { status: 400 },
        ),
      ),
    );
    const single = vi.fn((query: { package: { ecosystem: string } }) =>
      Promise.resolve(
        query.package.ecosystem === 'PyPI'
          ? Response.json({})
          : Response.json({ code: 3, message: 'invalid ecosystem' }, { status: 400 }),
      ),
    );
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string, init?: RequestInit) => {
        const parsed = new URL(url);
        if (parsed.hostname === 'api.deps.dev') {
          return Promise.resolve(defaultDepsDevResponse(parsed, init));
        }
        const body = JSON.parse(String(init?.body));
        return parsed.pathname === '/v1/querybatch' ? native(body) : single(body);
      }),
    );
    initOsvApiService();
    initDepsDevService();
    const packages = [
      { purl: 'broken' },
      { name: 'a', ecosystem: 'Unlisted-One', version: '1' },
      { name: 'b', ecosystem: 'Unlisted-Two', version: '1' },
      { name: 'c', ecosystem: 'pypi', version: '1' },
    ];
    const batch = await runToolContract(osvQueryBatch, { packages });
    expect(batch.structuredContent).toMatchObject({
      summary: { errorRows: [0, 1, 2], cleanCount: 1 },
      results: [
        { error: expect.stringContaining('Malformed PURL') },
        {
          error:
            'Ecosystem "Unlisted-One" is not recognized by OSV. Call osv_list_ecosystems to see valid ecosystem strings, then retry with the correct value.',
        },
        {
          error:
            'Ecosystem "Unlisted-Two" is not recognized by OSV. Call osv_list_ecosystems to see valid ecosystem strings, then retry with the correct value.',
        },
        { ecosystem: 'PyPI', error: null },
      ],
    });
    expect(JSON.stringify(batch.content)).toContain('Call osv_list_ecosystems');
    expect(native).toHaveBeenCalledTimes(2);
    expect(
      native.mock.calls.map(([body]) =>
        body.queries.map((row: { package: { ecosystem: string } }) => row.package.ecosystem),
      ),
    ).toEqual([
      ['Unlisted-One', 'Unlisted-Two', 'PyPI'],
      ['Unlisted-Two', 'PyPI'],
    ]);
    expect(single).toHaveBeenCalledTimes(2);
  });

  it.each([
    {
      purl: 'pkg:apk/alpine/openssl?distro=alpine-3.17.3',
      otherPurl: 'pkg:apk/alpine/openssl?distro=alpine-3.18.3',
      version: '3.0.8-r0',
      ecosystem: 'Alpine:v3.17',
      other: 'Alpine:v3.18',
      query: { package: { name: 'openssl', ecosystem: 'Alpine:v3.17' }, version: '3.0.8-r0' },
      invalid: 'pkg:apk/alpine/openssl@3.0.8-r0',
      guidance: 'Alpine:v<major>.<minor>',
    },
    {
      purl: 'pkg:deb/debian/openssl?arch=source&distro=debian-bookworm',
      otherPurl: 'pkg:deb/debian/openssl?arch=source&distro=debian-trixie',
      version: '3.0.8-1',
      ecosystem: 'Debian:12',
      other: 'Debian:13',
      query: {
        package: { purl: 'pkg:deb/debian/openssl?arch=source&distro=12' },
        version: '3.0.8-1',
      },
      invalid: 'pkg:deb/debian/openssl@3.0.8-1?distro=debian-unknown',
      guidance: 'Debian:12',
    },
    {
      purl: 'pkg:deb/debian/openssl?arch=amd64&distro=debian-12.4',
      otherPurl: 'pkg:deb/debian/openssl?arch=amd64&distro=debian-13.8',
      version: '3.0.8-1',
      ecosystem: 'Debian:12',
      other: 'Debian:13',
      query: {
        package: { purl: 'pkg:deb/debian/openssl?arch=amd64&distro=12' },
        version: '3.0.8-1',
      },
      invalid: 'pkg:deb/debian/openssl@3.0.8-1?distro=12.4.1',
      guidance: 'debian-12.4',
    },
    {
      purl: 'pkg:deb/debian/openssl?distro=etch',
      otherPurl: 'pkg:deb/debian/openssl?distro=lenny',
      version: '0.9.8c-4',
      ecosystem: 'Debian:4.0',
      other: 'Debian:4',
      query: { package: { purl: 'pkg:deb/debian/openssl?distro=4.0' }, version: '0.9.8c-4' },
      invalid: 'pkg:deb/debian/openssl@0.9.8c-4?distro=4.1',
      guidance: 'debian-12.4',
    },
    {
      purl: 'pkg:deb/ubuntu/openssl?distro=ubuntu-22.04.1',
      otherPurl: 'pkg:deb/ubuntu/openssl?distro=ubuntu-18.04.1',
      version: '3.0.2-0ubuntu1',
      ecosystem: 'Ubuntu:22.04',
      other: 'Ubuntu:18.04:LTS',
      query: { package: { name: 'openssl', ecosystem: 'Ubuntu:22.04' }, version: '3.0.2-0ubuntu1' },
      invalid: 'pkg:deb/ubuntu/openssl',
      guidance: 'exactly one version',
    },
    {
      purl: 'pkg:deb/ubuntu/openssl?distro=jammy',
      otherPurl: 'pkg:deb/ubuntu/openssl?distro=bionic',
      version: '3.0.2-0ubuntu1',
      ecosystem: 'Ubuntu:22.04:LTS',
      other: 'Ubuntu:18.04:LTS',
      query: {
        package: { name: 'openssl', ecosystem: 'Ubuntu:22.04:LTS' },
        version: '3.0.2-0ubuntu1',
      },
      invalid: 'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=nonexistent',
      guidance: 'Ubuntu:22.04:LTS',
    },
  ])(
    'uses the $ecosystem coordinate across continuation and advisory field retrieval',
    async ({ purl, otherPurl, version, ecosystem, other, query, invalid, guidance }) => {
      const input = { purl, version };
      const record = {
        id: 'OSV-scoped-release',
        affected: [other, ecosystem === 'Ubuntu:22.04' ? 'Ubuntu:22.04:LTS' : ecosystem].map(
          (entry, index) => ({
            package: { name: 'openssl', ecosystem: entry },
            severity: [{ type: 'Ubuntu', score: index ? 'low' : 'critical' }],
            ranges: [
              {
                type: 'ECOSYSTEM',
                events: [{ introduced: '0' }, { fixed: index ? '3.0.8-r1' : '3.1.0-r1' }],
              },
            ],
          }),
        ),
      };
      const fetchMock = vi.fn((url: string | URL, init?: RequestInit) => {
        const path = new URL(String(url)).pathname;
        if (path === '/v1experimental/ubuntu/binary-to-source') {
          expect(JSON.parse(String(init?.body))).toEqual({
            ecosystem: 'Ubuntu:22.04',
            binary_names: ['openssl'],
          });
          return Promise.resolve(Response.json({ results: [{}] }));
        }
        if (path === '/v1/querybatch') {
          expect(JSON.parse(String(init?.body))).toEqual({ queries: [query] });
          return Promise.resolve(Response.json({ results: [{ next_page_token: 'next' }] }));
        }
        if (path === '/v1/query') {
          expect(JSON.parse(String(init?.body))).toEqual({ ...query, page_token: 'next' });
          return Promise.resolve(Response.json({ vulns: [record] }));
        }
        expect(path).toBe(`/v1/vulns/${record.id}`);
        return Promise.resolve(Response.json(record));
      });
      vi.stubGlobal('fetch', fetchMock);
      initOsvApiService({ maxQueryPages: 1 });
      const batch = await runToolContract(osvQueryBatch, { packages: [{ purl: invalid }, input] });
      const batchValue = osvQueryBatch.output.parse(batch.structuredContent);
      expect(batchValue.summary).toMatchObject({ errorRows: [0], truncatedRows: [1] });
      expect(batchValue.results).toMatchObject([
        { purl: invalid, error: expect.stringContaining(guidance) },
        { purl, ecosystem, truncated: true },
      ]);
      expect(JSON.stringify(batch.content)).toContain(ecosystem);
      expect(JSON.stringify(batch.content)).toContain(guidance.replaceAll('<', '&lt;'));
      const cursor = batchValue.results![1]!.nextCursor!;
      const resumed = await runToolContract(osvQueryPackage, { ...input, cursor });
      expect(resumed.structuredContent).toMatchObject({
        queryMeta: { purl, ecosystem },
        vulns: [{ fixedVersions: ['3.0.8-r1'], severityLabel: 'LOW' }],
      });
      expect(JSON.stringify(resumed.content)).toContain('Fixed in 3.0.8-r1');
      const field = await runToolContract(osvQueryPackage, {
        ...input,
        cursor,
        page: { advisoryId: record.id, path: '/fixedVersions' },
      });
      expect(field.structuredContent).toMatchObject({ page: { entries: [{ value: '3.0.8-r1' }] } });
      expect(JSON.stringify(field.content)).toContain('3.0.8-r1');
      const pastEnd = await runToolContract(osvQueryPackage, {
        ...input,
        cursor,
        page: { advisoryId: record.id, path: '/fixedVersions', offset: 2 },
      });
      expect(pastEnd.structuredContent).toMatchObject({ page: { offset: 2, nextOffset: null } });
      expect(JSON.stringify(pastEnd.content)).not.toContain('3.0.8-r1');
      const stale = await runToolContract(osvQueryPackage, {
        purl: otherPurl,
        version,
        cursor,
      });
      expect(stale.structuredContent).toMatchObject({
        error: { data: { reason: 'invalid_cursor' } },
      });
      expect(fetchMock).toHaveBeenCalledTimes(ecosystem.startsWith('Ubuntu:22.04') ? 8 : 4);

      const clean = captureOsvQueries([]);
      const cleanReply = await runToolContract(osvQueryPackage, input);
      expect(cleanReply.structuredContent).toMatchObject({
        vulns: [],
        queryMeta: { purl, ecosystem },
        notice: expect.stringContaining('No known vulnerabilities'),
      });
      expect(JSON.stringify(cleanReply.content)).toContain('No known vulnerabilities');
      expect(clean).toEqual([query]);
    },
  );

  it('scopes Composer fixes to the PURL repository while forwarding its wire identity', async () => {
    const purl = 'pkg:composer/guzzlehttp/guzzle?repository_url=https%3A%2F%2Fexample.org%2FRepo';
    const ecosystem = 'Packagist:https://example.org/Repo';
    const input = { purl, version: '7.4.0' };
    const record = {
      id: 'OSV-composer',
      affected: ['Packagist', ecosystem].map((scope, index) => ({
        package: { name: 'guzzlehttp/guzzle', ecosystem: scope },
        ranges: [
          {
            type: 'ECOSYSTEM' as const,
            events: [{ introduced: '0' }, { fixed: index ? '7.4.1' : '8.0.0' }],
          },
        ],
        severity: [{ type: 'Ubuntu', score: index ? 'low' : 'critical' }],
      })),
    };
    const bodies = captureOsvQueries([record]);
    initOsvApiService();
    const single = await runToolContract(osvQueryPackage, input);
    expect(single.structuredContent).toMatchObject({
      queryMeta: { purl, ecosystem, package: 'guzzlehttp/guzzle' },
      vulns: [{ fixedVersions: ['7.4.1'], severityLabel: 'LOW' }],
    });
    expect(JSON.stringify(single.content)).toContain('Fixed in 7.4.1');
    const batch = await runToolContract(osvQueryBatch, { packages: [input] });
    expect(batch.structuredContent).toMatchObject({
      results: [{ purl, ecosystem, vulns: [{ fixedVersions: ['7.4.1'], severityLabel: 'LOW' }] }],
    });
    expect(JSON.stringify(batch.content)).toContain('7.4.1');
    const field = await runToolContract(osvQueryPackage, {
      ...input,
      page: { advisoryId: record.id, path: '/fixedVersions' },
    });
    expect(field.structuredContent).toMatchObject({ page: { entries: [{ value: '7.4.1' }] } });
    expect(bodies).toEqual([
      { package: { purl }, version: '7.4.0' },
      { package: { purl }, version: '7.4.0' },
    ]);
  });
  it.each([
    ['npm', 'npm'],
    ['crates.io', 'cargo'],
  ])(
    'normalizes embedded and separate %s PURL pins through both query tools',
    async (ecosystem, type) => {
      const bodies = captureOsvQueries([]);
      initOsvApiService();
      const embedded = `pkg:${type}/example@%3D1.2.3`;
      const versionless = `pkg:${type}/example`;
      const inputs = [{ purl: embedded }, { purl: versionless, version: '==1.2.3' }];
      for (const input of inputs) {
        const reply = await runToolContract(osvQueryPackage, input);
        expect(reply.structuredContent).toMatchObject({
          queryMeta: { purl: input.purl, ecosystem, version: '1.2.3' },
          vulns: [],
        });
        expect(JSON.stringify(reply.content)).toContain('1.2.3');
      }
      const batch = await runToolContract(osvQueryBatch, { packages: inputs });
      expect(osvQueryBatch.output.parse(batch.structuredContent).results).toMatchObject([
        { purl: embedded, version: '1.2.3', error: null },
        { purl: versionless, version: '1.2.3', error: null },
      ]);
      expect(JSON.stringify(batch.content)).toContain('1.2.3');
      expect(bodies).toEqual([
        { package: { purl: `pkg:${type}/example@1.2.3` } },
        { package: { purl: versionless }, version: '1.2.3' },
        { package: { purl: `pkg:${type}/example@1.2.3` } },
        { package: { purl: versionless }, version: '1.2.3' },
      ]);
    },
  );
  it.each([
    ['NuGet', 'Newtonsoft.Json', 'newtonsoft.json', 'nuget'],
    ['crates.io', 'crossbeam-utils', 'CROSSBEAM_UTILS', 'cargo'],
  ])(
    'preserves registry aliases through tuple, PURL, batch and advisory retrieval for %s',
    async (ecosystem, name, alias, type) => {
      const raw = {
        id: 'OSV-alias',
        affected: [
          {
            package: { name, ecosystem },
            severity: [{ type: 'Ubuntu', score: 'high' }],
            ranges: [
              { type: 'ECOSYSTEM' as const, events: [{ introduced: '0' }, { fixed: '2.0.0' }] },
            ],
          },
        ],
      };
      captureOsvQueries([raw]);
      initOsvApiService();
      const inputs = [
        { name: alias, ecosystem, version: '1.0.0' },
        { purl: `pkg:${type}/${alias}@1.0.0` },
      ];
      for (const input of inputs) {
        const reply = await runToolContract(osvQueryPackage, input);
        expect(reply.structuredContent).toMatchObject({
          queryMeta: { package: alias },
          vulns: [{ fixedVersions: ['2.0.0'], severityLabel: 'HIGH' }],
        });
        expect(JSON.stringify(reply.content)).toContain('Fixed in 2.0.0');
        const page = await runToolContract(osvQueryPackage, {
          ...input,
          page: { advisoryId: raw.id, path: '/fixedVersions' },
        });
        expect(
          osvQueryPackage.output
            .parse(page.structuredContent)
            .page!.entries!.map((entry) => entry.value),
        ).toEqual(['2.0.0']);
        expect(JSON.stringify(page.content)).toContain('2.0.0');
      }
      const batch = await runToolContract(osvQueryBatch, { packages: inputs });
      expect(osvQueryBatch.output.parse(batch.structuredContent).results).toMatchObject([
        { name: alias, vulns: [{ fixedVersions: ['2.0.0'], severityLabel: 'HIGH' }] },
        { vulns: [{ fixedVersions: ['2.0.0'], severityLabel: 'HIGH' }] },
      ]);
      expect(JSON.stringify(batch.content)).toContain('2.0.0');
    },
  );

  it('rejects invalid tuple and encoded PURL versions before fetch with recovery on both surfaces', async () => {
    initOsvApiService();
    const fetchMock = vi.fn(() => Promise.resolve(Response.json({})));
    vi.stubGlobal('fetch', fetchMock);
    for (const input of [
      { name: 'lodash', ecosystem: 'npm', version: '^4.17.20' },
      { purl: 'pkg:npm/lodash@%5E4.17.20' },
    ]) {
      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.isError).toBe(true);
      expect(reply.structuredContent).toMatchObject({
        error: {
          data: {
            reason: 'invalid_version',
            recovery: { hint: expect.stringContaining('lockfile') },
          },
        },
      });
      expect(JSON.stringify(reply.content)).toContain('lockfile');
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('normalizes exact pins on metadata, tuple and PURL wire requests and isolates rejected batch rows', async () => {
    const bodies = captureOsvQueries([]);
    initOsvApiService();
    const purl = 'pkg:npm/lodash@%3D%3D4.17.20';
    const pinned = await runToolContract(osvQueryPackage, { purl });
    expect(pinned.structuredContent).toMatchObject({
      queryMeta: { purl, version: '4.17.20' },
      vulns: [],
    });
    expect(JSON.stringify(pinned.content)).toContain(purl);
    expect(bodies[0]).toEqual({ package: { purl: 'pkg:npm/lodash@4.17.20' } });
    const tuple = { name: 'lodash', ecosystem: 'npm', version: '^4.17.20' };
    const reply = await runToolContract(osvQueryBatch, {
      packages: [tuple, { ...tuple, version: '=4.17.20' }, { purl }],
    });
    expect(osvQueryBatch.output.parse(reply.structuredContent)).toMatchObject({
      summary: { errorCount: 1, cleanCount: 2 },
      results: [
        { ...tuple, error: expect.stringContaining('lockfile') },
        { name: 'lodash', version: '4.17.20', error: null },
        { purl, version: '4.17.20', error: null },
      ],
    });
    expect(JSON.stringify(reply.content)).toContain('lockfile');
    expect(bodies.slice(1)).toEqual([
      { package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.20' },
      { package: { purl: 'pkg:npm/lodash@4.17.20' } },
    ]);
  });
  it.each([
    ['pkg:npm/%40angular/core@1.0.0', '@angular/core', 'npm'],
    ['pkg:maven/org.example/lib@1', 'org.example:lib', 'Maven'],
    ['pkg:gradle/org.example/lib@1', 'org.example:lib', 'Maven'],
    ['pkg:golang/github.com/owner/repo@1#sub/child', 'github.com/owner/repo/sub/child', 'Go'],
    ['pkg:deb/debian/curl@7.88.1?distro=bookworm', 'curl', 'Debian:12'],
    ['pkg:deb/debian/curl@7.88.1?distro=12', 'curl', 'Debian:12'],
  ])('maps %s to the OSV coordinate', (purl, name, ecosystem) => {
    expect(resolvePackage({ purl })).toMatchObject({ name, ecosystem, purl });
  });

  it('matches embedded and separate versions to the tuple, forwarding PURL intact', async () => {
    const raw = loadOsvRecord('PYSEC-2022-190');
    const bodies = captureOsvQueries([raw]);
    initOsvApiService();
    const inputs = [
      { name: 'Django', ecosystem: 'PyPI', version: '3.2.12' },
      { purl: 'pkg:pypi/django@3.2.12' },
      { purl: 'pkg:pypi/django', version: '3.2.12' },
    ];
    const replies = [];
    for (const input of inputs) {
      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.isError).not.toBe(true);
      const result = osvQueryPackage.output.parse(reply.structuredContent);
      expect(result.vulns).toHaveLength(1);
      expect(JSON.stringify(reply.content)).toContain(raw.id);
      replies.push(result);
    }
    expect(replies[1]!.vulns).toEqual(replies[0]!.vulns);
    expect(replies[2]!.vulns).toEqual(replies[0]!.vulns);
    expect(replies[0]!.vulns![0]!.fixedVersions).toEqual(['4.0.4', '3.2.13', '2.2.28']);
    expect(bodies[1]).toEqual({ package: { purl: inputs[1]!.purl } });
    expect(bodies[2]).toEqual({ package: { purl: inputs[2]!.purl }, version: '3.2.12' });
    const page = await runToolContract(osvQueryPackage, {
      ...inputs[1],
      page: { advisoryId: raw.id, path: '/fixedVersions' },
    });
    expect(page.isError).not.toBe(true);
    expect(
      osvQueryPackage.output
        .parse(page.structuredContent)
        .page!.entries!.map((entry) => entry.value),
    ).toEqual(replies[0]!.vulns![0]!.fixedVersions);
    const expected = structuredClone(replies[1]);
    replies[1]!.vulns![0]!.fixedVersions.push('mutated');
    replies[1]!.vulns![0]!.affectedRanges[0]!.events!.push({ type: 'fixed', value: 'mutated' });
    await runToolContract(osvQueryBatch, { packages: [inputs[0]!, { purl: 'broken' }] });
    const repeated = await runToolContract(osvQueryPackage, inputs[1]!);
    expect(repeated.structuredContent).toEqual(expected);
  });

  it('retains advisoryId through fresh multi-page PURL retrieval and scopes child revisions', async () => {
    const raw = { ...loadOsvRecord('PYSEC-2022-190'), summary: '🧬'.repeat(25_000) };
    captureOsvQueries([raw]);
    initOsvApiService();
    const original = { purl: 'pkg:pypi/django@3.2.12' };
    const call = async (page: {
      advisoryId: string;
      path: string;
      offset?: number;
      revision?: string;
    }) => {
      const reply = await runToolContract(osvQueryPackage, { ...original, page });
      expect(reply.isError).not.toBe(true);
      return osvQueryPackage.output.parse(reply.structuredContent).page!;
    };
    const advisory = await call({ advisoryId: raw.id!, path: '' });
    const summary = advisory.entries!.find((entry) => entry.key === 'summary')!.deferred!;
    expect(summary).toMatchObject({ path: '/summary', type: 'string', total: 25_000 });
    const wrongScope = await runToolContract(osvQueryPackage, {
      ...original,
      page: { advisoryId: raw.id, path: summary.path, revision: advisory.revision },
    });
    expect(wrongScope.structuredContent).toMatchObject({
      error: { data: { reason: 'stale_page_revision' } },
    });
    let offset: number | null = 0;
    let revision: string | undefined;
    let text = '';
    let count = 0;
    do {
      const page = await call({
        advisoryId: raw.id!,
        path: summary.path,
        offset,
        ...(revision ? { revision } : {}),
      });
      text += page.text;
      revision = page.revision;
      offset = page.nextOffset;
      count++;
    } while (offset !== null);
    expect(count).toBeGreaterThan(2);
    expect(text).toBe(raw.summary);
    expect(
      await call({ advisoryId: raw.id!, path: summary.path, offset: 25_000, revision: revision! }),
    ).toMatchObject({ text: '', nextOffset: null });
  });

  it.each([
    ['pkg:npm/%40scope/example@1.0.0', '@scope/example', 'npm'],
    ['pkg:deb/debian/example@1?arch=source&distro=bookworm', 'example', 'Debian:12'],
  ])('scopes fixes and severity correctly for %s', async (purl, name, ecosystem) => {
    captureOsvQueries([
      {
        id: 'OSV-scoped-example',
        affected: [
          {
            package: { name, ecosystem: 'Other' },
            severity: [{ type: 'Ubuntu', score: 'critical' }],
            ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '999' }] }],
          },
          {
            package: { name, ecosystem },
            severity: [{ type: 'Ubuntu', score: 'low' }],
            ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2' }] }],
          },
        ],
      },
    ]);
    initOsvApiService();
    const purlReply = await runToolContract(osvQueryPackage, { purl });
    const tupleReply = await runToolContract(osvQueryPackage, {
      name,
      ecosystem,
      version: ecosystem === 'npm' ? '1.0.0' : '1',
    });
    const result = osvQueryPackage.output.parse(purlReply.structuredContent);
    expect(result.vulns).toEqual(osvQueryPackage.output.parse(tupleReply.structuredContent).vulns);
    expect(result.vulns![0]).toMatchObject({
      fixedVersions: ['2'],
      severityLabel: 'LOW',
      severitySource: { score: 'low' },
    });
    expect(JSON.stringify(purlReply.content)).toContain('Fixed in 2');
    expect(JSON.stringify(purlReply.content)).not.toContain('Fixed in 999');
  });

  it.each([
    [{ purl: 'not-a-purl' }, 'invalid_purl'],
    [{ purl: 'pkg:docker/library/nginx@1.25' }, 'unsupported_purl'],
    [{ purl: 'pkg:gitlab/GNOME/libxml2@2.12.0' }, 'unsupported_purl'],
    [{ purl: 'pkg:bitbucket/foo/bar@1.0.0' }, 'unsupported_purl'],
    [{ purl: 'pkg:pypi/jinja2' }, 'invalid_purl_version'],
    [{ purl: 'pkg:pypi/jinja2@1', version: '1' }, 'invalid_purl_version'],
  ])('returns actionable typed validation for %j', async (input, reason) => {
    initOsvApiService();
    const reply = await runToolContract(osvQueryPackage, input);
    expect(reply.isError).toBe(true);
    expect(reply.structuredContent).toMatchObject({
      error: { data: { reason, recovery: { hint: expect.any(String) } } },
    });
    expect(JSON.stringify(reply.content)).toContain('Recovery:');
  });

  it('rejects mixed identifiers before querying', () => {
    expect(
      osvQueryPackage.input.safeParse({
        purl: 'pkg:npm/a@1',
        name: 'a',
        ecosystem: 'npm',
        version: '1',
      }).success,
    ).toBe(false);
  });

  it('preserves stripping unrelated tuple row properties (including all_versions: false) and rejects mixed or unknown-key PURL identifiers', async () => {
    const tuple = { name: 'a', ecosystem: 'npm', version: '1' };
    expect(
      osvQueryBatch.input.parse({ packages: [{ ...tuple, extra: 'legacy ignored property' }] })
        .packages,
    ).toEqual([tuple]);
    expect(
      osvQueryBatch.input.parse({ packages: [{ ...tuple, all_versions: false }] }).packages,
    ).toEqual([tuple]);
    expect(
      osvQueryBatch.input.safeParse({ packages: [{ ...tuple, purl: 'pkg:npm/a@1' }] }).success,
    ).toBe(false);
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    const unknownKeyReply = await runToolContract(osvQueryBatch, {
      packages: [{ purl: 'pkg:npm/lodash@4.17.20', extra: 'foo' }],
    } as unknown as Parameters<typeof runToolContract<typeof osvQueryBatch>>[1]);
    expect(unknownKeyReply).toMatchObject({
      isError: true,
      structuredContent: {
        error: {
          code: JsonRpcErrorCode.InvalidParams,
          message: expect.stringContaining('"extra"'),
          data: {
            reason: 'invalid_arguments',
            recovery: { hint: expect.stringContaining('packages.0.extra') },
          },
        },
      },
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('reports an upstream PURL rejection distinctly from invalid ecosystem', async () => {
    initOsvApiService();
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(Response.json({ message: 'Rejected PURL query' }, { status: 400 })),
      ),
    );
    const reply = await runToolContract(osvQueryPackage, { purl: 'pkg:pypi/jinja2@1' });
    expect(reply.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_purl_query', recovery: { hint: expect.any(String) } } },
    });
    expect(JSON.stringify(reply.content)).toContain('Recovery:');
  });

  it('retains PURL bodies across token-only pages and never treats cap exhaustion as clean', async () => {
    initOsvApiService({ maxQueryPages: 2 });
    const requests: unknown[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((_url: unknown, init: RequestInit) => {
        requests.push(JSON.parse(String(init.body)));
        return Promise.resolve(Response.json({ next_page_token: 'next' }));
      }),
    );
    const reply = await runToolContract(osvQueryPackage, { purl: 'pkg:pypi/jinja2@1' });
    expect(reply.structuredContent).toMatchObject({
      truncated: true,
      vulns: [],
      queryMeta: { purl: 'pkg:pypi/jinja2@1', version: '1' },
    });
    expect(JSON.stringify(reply.content)).toContain('INCOMPLETE');
    expect(requests).toEqual([
      { package: { purl: 'pkg:pypi/jinja2@1' } },
      { package: { purl: 'pkg:pypi/jinja2@1' }, page_token: 'next' },
    ]);
  });

  it('keeps clean PURL echoes and empty past-end pages on both surfaces', async () => {
    initOsvApiService();
    captureOsvQueries([]);
    const original = { purl: 'pkg:npm/example@99.0.0' };
    const reply = await runToolContract(osvQueryPackage, original);
    expect(reply.structuredContent).toMatchObject({
      truncated: false,
      vulns: [],
      queryMeta: { purl: original.purl },
    });
    expect(JSON.stringify(reply.content)).toContain(original.purl);
    const page = await runToolContract(osvQueryPackage, {
      ...original,
      page: { path: '/vulns', offset: 10 },
    });
    expect(osvQueryPackage.output.parse(page.structuredContent).page).toMatchObject({
      entries: [],
      nextOffset: null,
    });
    expect(JSON.stringify(page.content)).toContain('nextOffset');
  });

  it('isolates malformed PURLs while keeping native batch order and canonical fixes', async () => {
    const raw = loadOsvRecord('PYSEC-2022-190');
    const bodies = captureOsvQueries([raw]);
    initOsvApiService();
    const reply = await runToolContract(osvQueryBatch, {
      packages: [
        { purl: 'broken' },
        { name: 'Django', ecosystem: 'PyPI', version: '3.2.12' },
        { purl: 'pkg:pypi/django@3.2.12' },
      ],
    });
    expect(reply.isError).not.toBe(true);
    const output = osvQueryBatch.output.parse(reply.structuredContent);
    expect(output.summary).toMatchObject({
      totalPackages: 3,
      errorCount: 1,
      vulnerableCount: 2,
      cleanCount: 0,
    });
    expect(output.results![0]).toMatchObject({
      purl: 'broken',
      error: expect.stringContaining('Malformed'),
    });
    expect(output.results![2]).toMatchObject({
      purl: 'pkg:pypi/django@3.2.12',
      name: 'django',
      ecosystem: 'PyPI',
    });
    expect(output.results![2]!.vulns).toEqual(output.results![1]!.vulns);
    expect(output.results![2]!.vulns[0]!.fixedVersions).toEqual(['4.0.4', '3.2.13', '2.2.28']);
    expect(bodies).toHaveLength(2);
    expect(JSON.stringify(reply.content)).toContain('pkg:pypi/django@3.2.12');
    const page = await runToolContract(osvQueryBatch, {
      packages: [
        { purl: 'broken' },
        { name: 'Django', ecosystem: 'PyPI', version: '3.2.12' },
        { purl: 'pkg:pypi/django@3.2.12' },
      ],
      page: { path: '/results/2/vulns/0/fixedVersions' },
    });
    expect(page.isError).not.toBe(true);
    expect(osvQueryBatch.output.parse(page.structuredContent).page!.path).toBe(
      '/results/2/vulns/0/fixedVersions',
    );
    expect(
      osvQueryBatch.output.parse(page.structuredContent).page!.entries!.map((entry) => entry.value),
    ).toEqual(output.results![2]!.vulns[0]!.fixedVersions);
  });
});

describe('padded PURL components (#67)', () => {
  const padded = 'pkg:npm/%20lodash@4.17.20';
  const trimmed = 'pkg:npm/lodash@4.17.20';

  it('sends the trimmed PURL and echoes the original in single results, batch rows and field pages', async () => {
    const raw = loadOsvRecord('GHSA-29mw-wpgm-hmr9');
    const bodies = captureOsvQueries([raw]);
    initOsvApiService();
    const single = await runToolContract(osvQueryPackage, { purl: padded });
    expect(single.structuredContent).toMatchObject({
      vulns: [{ id: raw.id, fixedVersions: ['4.17.21'] }],
      queryMeta: { purl: padded, package: 'lodash', ecosystem: 'npm', vulnCount: 1 },
    });
    expect(contentText(single)).toContain('%20lodash');

    const packages = [{ purl: padded }, { purl: trimmed }];
    const batch = osvQueryBatch.output.parse(
      (await runToolContract(osvQueryBatch, { packages })).structuredContent,
    );
    expect(batch.results![0]).toMatchObject({ purl: padded, name: 'lodash', error: null });
    expect(batch.results![0]!.vulns).toEqual(batch.results![1]!.vulns);

    const advisoryPage = await runToolContract(osvQueryPackage, {
      purl: padded,
      page: { advisoryId: raw.id, path: '/fixedVersions' },
    });
    const rowPage = await runToolContract(osvQueryBatch, {
      packages,
      page: { path: '/results/0/vulns/0/fixedVersions' },
    });
    for (const page of [
      osvQueryPackage.output.parse(advisoryPage.structuredContent).page,
      osvQueryBatch.output.parse(rowPage.structuredContent).page,
    ])
      expect(page!.entries!.map((entry) => entry.value)).toEqual(['4.17.21']);

    expect(bodies.length).toBeGreaterThanOrEqual(3);
    expect(bodies).toEqual(bodies.map(() => ({ package: { purl: trimmed } })));
  });

  it.each(['lodash', 'Lodash'])(
    'resumes a padded %s PURL through the cursor of its trimmed request',
    async (name) => {
      initOsvApiService({ maxQueryPages: 1 });
      const raw = loadOsvRecord('GHSA-29mw-wpgm-hmr9');
      const padded = `pkg:npm/%20${name}@4.17.20`;
      const trimmed = `pkg:npm/${name}@4.17.20`;
      const requests: unknown[] = [];
      vi.stubGlobal(
        'fetch',
        vi.fn((_url: unknown, init: RequestInit) => {
          const body = JSON.parse(String(init.body)) as { page_token?: string };
          requests.push(body);
          return Promise.resolve(
            Response.json(body.page_token ? { vulns: [raw] } : { next_page_token: 'next' }),
          );
        }),
      );
      const cursorOf = async (purl: string) =>
        osvQueryPackage.output.parse(
          (await runToolContract(osvQueryPackage, { purl })).structuredContent,
        ).nextCursor;
      const cursor = await cursorOf(padded);
      expect(cursor).toEqual(expect.any(String));
      expect(await cursorOf(trimmed)).toBe(cursor);
      const resumed = await runToolContract(osvQueryPackage, { purl: padded, cursor });
      expect(resumed.structuredContent).toMatchObject({
        vulns: [{ id: raw.id }],
        queryMeta: { purl: padded, package: name },
      });
      expect(requests).toEqual([
        { package: { purl: trimmed } },
        { package: { purl: trimmed } },
        { package: { purl: trimmed }, page_token: 'next' },
      ]);
    },
  );

  it('maps exact pre-10 numeric Ubuntu PURL across batch, continuation, and advisoryId retrieval (#89)', async () => {
    const purl = 'pkg:deb/ubuntu/libssl0.9.8?distro=ubuntu-8.04';
    const version = '0.9.8g-4ubuntu3';
    const input = { purl, version };
    const record = {
      id: 'UBUNTU-CVE-2009-PRE10',
      affected: [
        {
          package: { name: 'openssl', ecosystem: 'Ubuntu:16.04:LTS' },
          severity: [{ type: 'Ubuntu', score: 'critical' }],
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.0.2g-9' }] }],
        },
        {
          package: { name: 'openssl', ecosystem: 'Ubuntu:8.04:LTS' },
          severity: [{ type: 'Ubuntu', score: 'medium' }],
          ranges: [
            { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '0.9.8g-4ubuntu3.5' }] },
          ],
        },
      ],
    };
    const fetchMock = vi.fn((url: string | URL, init?: RequestInit) => {
      const path = new URL(String(url)).pathname;
      if (path === '/v1experimental/ubuntu/binary-to-source') {
        expect(JSON.parse(String(init?.body))).toEqual({
          ecosystem: 'Ubuntu:8.04',
          binary_names: ['libssl0.9.8'],
        });
        return Promise.resolve(Response.json({ results: [{ source_names: ['openssl'] }] }));
      }
      if (path === '/v1/querybatch') {
        expect(JSON.parse(String(init?.body))).toEqual({
          queries: [{ package: { name: 'openssl', ecosystem: 'Ubuntu:8.04' }, version }],
        });
        return Promise.resolve(Response.json({ results: [{ next_page_token: 'next' }] }));
      }
      if (path === '/v1/query') {
        expect(JSON.parse(String(init?.body))).toEqual({
          package: { name: 'openssl', ecosystem: 'Ubuntu:8.04' },
          version,
          page_token: 'next',
        });
        return Promise.resolve(Response.json({ vulns: [record] }));
      }
      expect(path).toBe(`/v1/vulns/${record.id}`);
      return Promise.resolve(Response.json(record));
    });
    vi.stubGlobal('fetch', fetchMock);
    initOsvApiService({ maxQueryPages: 1 });

    const batch = await runToolContract(osvQueryBatch, {
      packages: [{ name: 'openssl', ecosystem: 'Ubuntu:LTS:22.04', version: '3.0.2' }, input],
    });
    const parsedBatch = osvQueryBatch.output.parse(batch.structuredContent);
    expect(parsedBatch.summary).toMatchObject({ errorRows: [0], truncatedRows: [1] });
    expect(parsedBatch.results?.[0]?.error).toContain('Ubuntu:22.04:LTS');
    expect(parsedBatch.results?.[1]).toMatchObject({
      purl,
      ecosystem: 'Ubuntu:8.04',
      sourceNames: ['openssl'],
      truncated: true,
    });
    const cursor = parsedBatch.results![1]!.nextCursor!;
    const resumed = await runToolContract(osvQueryPackage, { ...input, cursor });
    expect(resumed.structuredContent).toMatchObject({
      queryMeta: { purl, ecosystem: 'Ubuntu:8.04', sourceNames: ['openssl'] },
      vulns: [{ fixedVersions: ['0.9.8g-4ubuntu3.5'], severityLabel: 'MODERATE' }],
    });
    const field = await runToolContract(osvQueryPackage, {
      ...input,
      cursor,
      page: { advisoryId: record.id, path: '/fixedVersions' },
    });
    expect(field.structuredContent).toMatchObject({
      page: { entries: [{ value: '0.9.8g-4ubuntu3.5' }] },
    });
  });

  it('strips RubyGems platform suffixes across tuples, aliases, PURLs, batch, scoping, and cursors (#95)', async () => {
    const record = {
      id: 'GHSA-496j-2rq6-j6cc',
      summary: 'Excessive Iteration in gRPC',
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }],
      affected: [
        {
          package: { name: 'grpcio', ecosystem: 'PyPI' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.54.0' }, { fixed: '9.9.9' }] }],
        },
        {
          package: { name: 'grpc', ecosystem: 'RubyGems' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.54.0' }, { fixed: '1.54.3' }] }],
        },
      ],
    };
    const bodies = captureOsvQueries([record]);
    initOsvApiService();

    const tupleInput = { name: 'grpc', ecosystem: 'RubyGems', version: '1.54.0-x86_64-linux' };
    const aliasInput = { name: 'grpc', ecosystem: 'gem', version: '1.54.0-x86_64-linux-gnu' };
    const embeddedPurl = { purl: 'pkg:gem/grpc@1.54.0-x86_64-linux' };
    const paddedPurl = { purl: 'pkg:gem/%20grpc@1.54.0-x86_64-linux' };
    const separatePurl = { purl: 'pkg:gem/grpc', version: '1.54.0-x86_64-linux' };
    const platformQualPurl = { purl: 'pkg:gem/grpc@1.54.0?platform=x86_64-linux' };

    for (const input of [
      tupleInput,
      aliasInput,
      embeddedPurl,
      paddedPurl,
      separatePurl,
      platformQualPurl,
    ]) {
      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.isError).not.toBe(true);
      expect(reply.structuredContent).toMatchObject({
        queryMeta: {
          package: 'grpc',
          ecosystem: 'RubyGems',
          version: '1.54.0',
          vulnCount: 1,
          ...('purl' in input ? { purl: input.purl } : {}),
        },
        vulns: [{ id: record.id, fixedVersions: ['1.54.3'], severityLabel: 'HIGH' }],
      });
      const text = contentText(reply);
      expect(text).toContain('Fixed in 1.54.3');
      expect(text).not.toContain('Fixed in 9.9.9');
      if ('purl' in input) expect(text).toContain(input.purl);
    }

    const field = await runToolContract(osvQueryPackage, {
      ...embeddedPurl,
      page: { advisoryId: record.id, path: '/fixedVersions' },
    });
    expect(field.structuredContent).toMatchObject({
      page: { entries: [{ value: '1.54.3' }] },
    });
    expect(contentText(field)).toContain('1.54.3');

    const batch = await runToolContract(osvQueryBatch, {
      packages: [
        tupleInput,
        embeddedPurl,
        separatePurl,
        platformQualPurl,
        { name: 'openc3', ecosystem: 'RubyGems', version: '7.0.0-rc3' },
        { name: 'grpc', ecosystem: 'RubyGems', version: '~> 1.54.0-x86_64-linux' },
      ],
    });
    expect(osvQueryBatch.output.parse(batch.structuredContent)).toMatchObject({
      summary: { vulnerableCount: 5, errorRows: [5], cleanCount: 0 },
      results: [
        { name: 'grpc', ecosystem: 'RubyGems', version: '1.54.0', error: null, vulnCount: 1 },
        {
          purl: embeddedPurl.purl,
          ecosystem: 'RubyGems',
          version: '1.54.0',
          error: null,
          vulnCount: 1,
        },
        {
          purl: separatePurl.purl,
          ecosystem: 'RubyGems',
          version: '1.54.0',
          error: null,
          vulnCount: 1,
        },
        {
          purl: platformQualPurl.purl,
          ecosystem: 'RubyGems',
          version: '1.54.0',
          error: null,
          vulnCount: 1,
        },
        { name: 'openc3', ecosystem: 'RubyGems', version: '7.0.0-rc3', error: null, vulnCount: 1 },
        { name: 'grpc', error: expect.stringContaining('lockfile') },
      ],
    });

    expect(bodies).toEqual([
      { package: { name: 'grpc', ecosystem: 'RubyGems' }, version: '1.54.0' },
      { package: { name: 'grpc', ecosystem: 'RubyGems' }, version: '1.54.0' },
      { package: { purl: 'pkg:gem/grpc@1.54.0' } },
      { package: { purl: 'pkg:gem/grpc@1.54.0' } },
      { package: { purl: 'pkg:gem/grpc' }, version: '1.54.0' },
      { package: { purl: 'pkg:gem/grpc@1.54.0?platform=x86_64-linux' } },
      { package: { name: 'grpc', ecosystem: 'RubyGems' }, version: '1.54.0' },
      { package: { purl: 'pkg:gem/grpc@1.54.0' } },
      { package: { purl: 'pkg:gem/grpc' }, version: '1.54.0' },
      { package: { purl: 'pkg:gem/grpc@1.54.0?platform=x86_64-linux' } },
      { package: { name: 'openc3', ecosystem: 'RubyGems' }, version: '7.0.0-rc3' },
    ]);

    // Continuation cursor binds to the normalized wire query and rejects mismatched versions.
    initOsvApiService({ maxQueryPages: 1 });
    const cursorBodies: unknown[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((_url: unknown, init: RequestInit) => {
        const body = JSON.parse(String(init.body)) as { page_token?: string };
        cursorBodies.push(body);
        return Promise.resolve(
          Response.json(body.page_token ? { vulns: [record] } : { next_page_token: 'next' }),
        );
      }),
    );
    const first = await runToolContract(osvQueryPackage, embeddedPurl);
    const cursor = osvQueryPackage.output.parse(first.structuredContent).nextCursor!;
    expect(cursor).toEqual(expect.any(String));
    const resumed = await runToolContract(osvQueryPackage, { ...embeddedPurl, cursor });
    expect(resumed.structuredContent).toMatchObject({
      queryMeta: { purl: embeddedPurl.purl, version: '1.54.0', vulnCount: 1 },
      vulns: [{ id: record.id, fixedVersions: ['1.54.3'] }],
    });
    const stale = await runToolContract(osvQueryPackage, {
      purl: 'pkg:gem/grpc@1.55.0-x86_64-linux',
      cursor,
    });
    expect(stale.structuredContent).toMatchObject({
      error: { data: { reason: 'invalid_cursor' } },
    });
    expect(cursorBodies).toEqual([
      { package: { purl: 'pkg:gem/grpc@1.54.0' } },
      { package: { purl: 'pkg:gem/grpc@1.54.0' }, page_token: 'next' },
    ]);
  });

  it('rejects Ubuntu:Ubuntu:* tuples and phrases Ubuntu PURL distro errors for qualifiers across exact, all_versions, and batch (#93, #94)', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    initOsvApiService();

    // 1. Direct tuple Ubuntu:Ubuntu:22.04:LTS rejects with canonical tuple guidance
    const tupleReply = await runToolContract(osvQueryPackage, {
      name: 'libssl3',
      ecosystem: 'Ubuntu:Ubuntu:22.04:LTS',
      version: '3.0.2-0ubuntu1',
    });
    expect(tupleReply.isError).toBe(true);
    expect(tupleReply.structuredContent).toMatchObject({
      error: {
        message:
          'Ecosystem "Ubuntu:Ubuntu:22.04:LTS" does not name one release or variant. Use Ubuntu:22.04:LTS.',
        data: { reason: 'invalid_ecosystem_suffix' },
      },
    });
    expect(contentText(tupleReply)).toContain('Use Ubuntu:22.04:LTS.');

    // 2. Exact PURL with ?distro=nonexistent and ?distro=Ubuntu:22.04:LTS use qualifier phrasing
    for (const [purl, expectedSub] of [
      [
        'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=nonexistent',
        'ubuntu-22.04, jammy, or 22.04:LTS',
      ],
      ['pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=Ubuntu:22.04:LTS', 'distro=22.04:LTS'],
    ] as const) {
      const reply = await runToolContract(osvQueryPackage, { purl });
      expect(reply.isError).toBe(true);
      expect(reply.structuredContent).toMatchObject({
        error: {
          message: expect.stringContaining('Ubuntu PURL distro qualifier'),
          data: { reason: 'invalid_ecosystem_suffix' },
        },
      });
      const text = contentText(reply);
      expect(text).toContain(expectedSub);
      expect(text).not.toContain('Use Ubuntu:');
      expect(text).not.toContain('Ecosystem "Ubuntu:');
    }

    // 3. all_versions PURL also uses qualifier phrasing
    const wideReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:deb/ubuntu/libssl3?distro=Ubuntu:22.04:LTS',
      all_versions: true,
    });
    expect(wideReply.isError).toBe(true);
    expect(contentText(wideReply)).toContain('distro=22.04:LTS');
    expect(contentText(wideReply)).not.toContain('Use Ubuntu:');

    // 4. Batch rows use qualifier phrasing for PURLs and tuple phrasing for tuples
    const batch = await runToolContract(osvQueryBatch, {
      packages: [
        { purl: 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=Ubuntu:22.04:LTS' },
        { name: 'libssl3', ecosystem: 'Ubuntu:Ubuntu:22.04:LTS', version: '3.0.2-0ubuntu1' },
      ],
    });
    const batchOut = osvQueryBatch.output.parse(batch.structuredContent);
    expect(batchOut.summary).toMatchObject({ errorCount: 2, errorRows: [0, 1] });
    expect(batchOut.results?.[0]?.error).toContain('Ubuntu PURL distro qualifier');
    expect(batchOut.results?.[0]?.error).toContain('distro=22.04:LTS');
    expect(batchOut.results?.[0]?.error).not.toContain('Use Ubuntu:');
    expect(batchOut.results?.[1]?.error).toContain('Use Ubuntu:22.04:LTS.');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects non-LTS, unknown, and tuple-side Canonical slash-form Ubuntu qualifiers without I/O (#100, #104)', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    initOsvApiService();

    const nonLtsReply = await runToolContract(osvQueryPackage, {
      purl: 'pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?distro=esm-infra%2Foracular',
    });
    expect(nonLtsReply.isError).toBe(true);
    expect(nonLtsReply.structuredContent).toMatchObject({
      error: {
        message: expect.stringContaining('distro=24.10 for this non-LTS release'),
        data: { reason: 'invalid_ecosystem_suffix' },
      },
    });
    expect(contentText(nonLtsReply)).not.toContain('Use Ubuntu:');
    expect(contentText(nonLtsReply)).not.toContain('Pro:24.10');

    const unknownWide = await runToolContract(osvQueryPackage, {
      purl: 'pkg:deb/ubuntu/openssl?distro=cis/jammy',
      all_versions: true,
    });
    expect(unknownWide.isError).toBe(true);
    expect(unknownWide.structuredContent).toMatchObject({
      error: {
        message: expect.stringContaining('Ubuntu PURL distro qualifier "cis/jammy"'),
        data: { reason: 'invalid_ecosystem_suffix' },
      },
    });
    expect(contentText(unknownWide)).not.toContain('Use Ubuntu:');

    const tupleSlash = await runToolContract(osvQueryPackage, {
      name: 'openssl',
      ecosystem: 'Ubuntu:fips-updates/jammy',
      version: '3.0.2-0ubuntu1',
    });
    expect(tupleSlash.isError).toBe(true);
    expect(tupleSlash.structuredContent).toMatchObject({
      error: {
        message: expect.stringContaining('Ecosystem "Ubuntu:fips-updates/jammy"'),
        data: { reason: 'invalid_ecosystem_suffix' },
      },
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('resolves pkg:github PURLs to GIT tuples with dual-case lookup, subpath/padding handling, and advisoryId paging (#107)', async () => {
    const imRecord = {
      id: 'CVE-IM-2024-1',
      summary: 'ImageMagick GIT advisory',
      affected: [
        {
          package: { name: 'https://github.com/imagemagick/imagemagick', ecosystem: 'GIT' },
          ranges: [
            { type: 'ECOSYSTEM' as const, events: [{ introduced: '0' }, { fixed: '7.1.0-1' }] },
          ],
        },
      ],
    };
    const curlRecord = {
      id: 'CURL-CVE-2024-0853',
      summary: 'curl GIT advisory',
      affected: [],
    };
    const sent: Array<{
      package: { name?: string; ecosystem?: string; purl?: string };
      version?: string;
    }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const parsed = new URL(String(url));
        if (parsed.hostname === 'api.deps.dev') return defaultDepsDevResponse(parsed, init);
        if (parsed.pathname === '/v1/vulns/CVE-IM-2024-1') return Response.json(imRecord);
        if (parsed.pathname === '/v1/vulns/CURL-CVE-2024-0853') return Response.json(curlRecord);
        if (parsed.pathname === '/v1/querybatch') {
          const { queries } = JSON.parse(String(init?.body)) as { queries: typeof sent };
          sent.push(...queries);
          return Response.json({
            results: queries.map((q) => {
              if (q.package.name === 'https://github.com/imagemagick/imagemagick') {
                return { vulns: [{ id: 'CVE-IM-2024-1' }] };
              }
              if (q.package.name === 'https://github.com/curl/curl') {
                return { vulns: [{ id: 'CURL-CVE-2024-0853' }] };
              }
              return {};
            }),
          });
        }
        const body = JSON.parse(String(init?.body)) as (typeof sent)[number];
        sent.push(body);
        if (body.package.name === 'https://github.com/imagemagick/imagemagick') {
          return Response.json({ vulns: [imRecord] });
        }
        if (body.package.name === 'https://github.com/curl/curl') {
          return Response.json({ vulns: [curlRecord] });
        }
        return Response.json({});
      }),
    );
    initOsvApiService();
    initDepsDevService();

    // 1. Lowercase pkg:github with #subpath -> 1 OSV call, unverifiedGitTag omitted when vulns found
    const curlPurl = 'pkg:github/curl/curl@8.5.0#src/lib';
    const curlReply = await runToolContract(osvQueryPackage, { purl: curlPurl });
    const curlOut = osvQueryPackage.output.parse(curlReply.structuredContent);
    expect(curlOut).toMatchObject({
      vulns: [{ id: 'CURL-CVE-2024-0853' }],
      queryMeta: {
        package: 'https://github.com/curl/curl',
        ecosystem: 'GIT',
        version: '8.5.0',
        purl: curlPurl,
        vulnCount: 1,
      },
    });
    expect(curlOut.queryMeta).not.toHaveProperty('unverifiedGitTag');
    expect(contentText(curlReply)).toContain(curlPurl);
    expect(sent).toEqual([
      { package: { name: 'https://github.com/curl/curl', ecosystem: 'GIT' }, version: '8.5.0' },
    ]);

    // 2. Mixed-case padded pkg:github -> inherits #106 dual-case lookup (2 OSV calls), echoes original purl
    sent.length = 0;
    const imPurl = 'pkg:github/%20ImageMagick/%20ImageMagick@%207.1.0-0';
    const imReply = await runToolContract(osvQueryPackage, { purl: imPurl });
    const imOut = osvQueryPackage.output.parse(imReply.structuredContent);
    expect(imOut).toMatchObject({
      vulns: [{ id: 'CVE-IM-2024-1', fixedVersions: ['7.1.0-1'] }],
      queryMeta: {
        package: 'https://github.com/ImageMagick/ImageMagick',
        ecosystem: 'GIT',
        version: '7.1.0-0',
        purl: imPurl,
        vulnCount: 1,
      },
    });
    expect(imOut.queryMeta).not.toHaveProperty('unverifiedGitTag');
    expect(contentText(imReply)).toContain(imPurl);
    expect(contentText(imReply)).toContain('Fixed in 7.1.0-1');
    expect(sent).toEqual([
      {
        package: { name: 'https://github.com/ImageMagick/ImageMagick', ecosystem: 'GIT' },
        version: '7.1.0-0',
      },
      {
        package: { name: 'https://github.com/imagemagick/imagemagick', ecosystem: 'GIT' },
        version: '7.1.0-0',
      },
    ]);

    // 3. page.advisoryId works on mixed-case pkg:github
    const field = await runToolContract(osvQueryPackage, {
      purl: imPurl,
      page: { advisoryId: 'CVE-IM-2024-1', path: '/fixedVersions' },
    });
    expect(field.structuredContent).toMatchObject({ page: { entries: [{ value: '7.1.0-1' }] } });
    expect(contentText(field)).toContain('7.1.0-1');

    // 4. Batch rides mixed-case pkg:github dual targets in one preflight
    sent.length = 0;
    const batch = await runToolContract(osvQueryBatch, {
      packages: [{ purl: 'pkg:github/ImageMagick/ImageMagick@7.1.0-0' }, { purl: curlPurl }],
    });
    expect(batch.structuredContent).toMatchObject({
      results: [
        {
          name: 'https://github.com/ImageMagick/ImageMagick',
          ecosystem: 'GIT',
          version: '7.1.0-0',
          purl: 'pkg:github/ImageMagick/ImageMagick@7.1.0-0',
          vulnCount: 1,
          vulns: [{ id: 'CVE-IM-2024-1' }],
        },
        {
          name: 'https://github.com/curl/curl',
          ecosystem: 'GIT',
          version: '8.5.0',
          purl: curlPurl,
          vulnCount: 1,
          vulns: [{ id: 'CURL-CVE-2024-0853' }],
        },
      ],
      summary: { vulnerableCount: 2, cleanCount: 0, errorCount: 0 },
    });
    expect(sent).toEqual([
      {
        package: { name: 'https://github.com/ImageMagick/ImageMagick', ecosystem: 'GIT' },
        version: '7.1.0-0',
      },
      {
        package: { name: 'https://github.com/imagemagick/imagemagick', ecosystem: 'GIT' },
        version: '7.1.0-0',
      },
      { package: { name: 'https://github.com/curl/curl', ecosystem: 'GIT' }, version: '8.5.0' },
    ]);
  });

  it('refuses full commit hashes on pkg:github and GIT tuples before I/O with osv_query_commit recovery (#107)', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    initOsvApiService();
    const sha1 = '395365ad2d9a6c3f1a35d5e268a6af2824129832';
    const sha256 = 'A'.repeat(64);
    for (const input of [
      { purl: `pkg:github/curl/curl@${sha1}` },
      { purl: 'pkg:github/curl/curl', version: sha256 },
      { name: 'https://github.com/curl/curl', ecosystem: 'GIT', version: sha1 },
      { name: 'https://github.com/curl/curl', ecosystem: 'GIT', version: sha256 },
    ]) {
      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.isError).toBe(true);
      expect(reply.structuredContent).toMatchObject({
        error: {
          message: expect.stringContaining('osv_query_commit'),
          data: {
            reason: 'invalid_version',
            recovery: {
              hint: 'Call osv_query_commit with this full commit hash, or pass a release tag instead.',
            },
          },
        },
      });
      const text = contentText(reply);
      expect(text).toContain('osv_query_commit');
      expect(text).not.toContain('resolved version from the lockfile');
    }

    for (const [input, reason] of [
      [{ purl: 'pkg:github/curl@8.5.0' }, 'invalid_purl'],
      [{ purl: 'pkg:github/a/b/c@1.0.0' }, 'invalid_purl'],
      [
        { purl: 'pkg:github/curl/curl@8.5.0?repository_url=https://ghe.example.com' },
        'unsupported_purl',
      ],
    ] as const) {
      const reply = await runToolContract(osvQueryPackage, input);
      expect(reply.isError).toBe(true);
      expect(reply.structuredContent).toMatchObject({ error: { data: { reason } } });
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
