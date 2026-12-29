/**
 * @fileoverview Package-wide OSV lookups through the MCP contract and HTTP boundary.
 * @module tests/tools/osv-all-versions.test
 */
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { osvQueryPackage } from '@/mcp-server/tools/definitions/osv-query-package.tool.js';
import { initOsvApiService } from '@/services/osv-api/osv-api-service.js';
import { encodeQueryCursor } from '@/services/osv-api/query-cursor.js';
import { contentText } from '../helpers/markdown.js';
import { defaultCisaKevResponse, loadOsvRecord } from '../helpers/osv-fixtures.js';

const lodash = { name: 'lodash', ecosystem: 'npm' };
const action = { name: 'tj-actions/changed-files', ecosystem: 'GitHub Actions' };

async function monitor(input: Record<string, unknown>) {
  const reply = await runToolContract(osvQueryPackage, { ...input, all_versions: true });
  const text = contentText(reply);
  expect(reply.structuredContent).toMatchObject({
    notice: expect.stringMatching(/across versions.*installed version/),
  });
  expect(text).toMatch(/across versions.*installed version/);
  expect(text).not.toMatch(/No known vulnerabilities|@null|✅/);
  // The atomic nextCursor travels outside the ordinary field budget on both surfaces.
  const output = osvQueryPackage.output
    .extend(osvQueryPackage.enrichment!)
    .parse(reply.structuredContent);
  const structuredContent = { ...output, nextCursor: undefined };
  const content = reply.content.filter(
    (part) => part.type !== 'text' || !part.text.startsWith('**nextCursor**'),
  );
  const bytes = Buffer.byteLength(JSON.stringify({ structuredContent, content }));
  return { ...output, text, bytes };
}

beforeEach(() => initOsvApiService({ maxQueryPages: 1 }));
afterEach(() => vi.unstubAllGlobals());

it('retains PURL and monitoring alternatives for a missing tuple version', async () => {
  const reply = await runToolContract(osvQueryPackage, lodash);
  const advice = 'Provide version for a tuple query, use purl, or set all_versions: true';
  expect(reply.structuredContent).toMatchObject({
    error: { message: expect.stringContaining(advice), data: { reason: 'invalid_arguments' } },
  });
  expect(contentText(reply)).toContain(advice);
});

it.each([true, false])('keeps rejected PURL recovery in scope (all_versions: %s)', async (wide) => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => Response.json({ message: 'bad purl' }, { status: 400 })),
  );
  const reply = await runToolContract(osvQueryPackage, {
    purl: wide ? 'pkg:npm/lodash' : 'pkg:npm/lodash@4.17.15',
    all_versions: wide,
  });
  const hint = wide
    ? 'Check the versionless PURL or use a name and ecosystem tuple. Keep all_versions: true.'
    : 'Check the PURL and its version against OSV supported identifiers, or use a tuple.';
  expect(reply.structuredContent).toMatchObject({
    error: { data: { reason: 'invalid_purl_query', recovery: { hint } } },
  });
  expect(contentText(reply)).toContain(hint);
});

it.each(['Debian', 'Ubuntu'])('keeps a bare %s exact query release-neutral', async (ecosystem) => {
  const fetch = vi.fn(async (_url: string, _init: RequestInit) => Response.json({}));
  vi.stubGlobal('fetch', fetch);
  const input = { name: 'openssl', ecosystem, version: '3.0.2' };
  const reply = await runToolContract(osvQueryPackage, input);
  expect(reply.structuredContent).toMatchObject({ queryMeta: { ecosystem, version: '3.0.2' } });
  expect(contentText(reply)).toContain('No known vulnerabilities');
  expect(fetch.mock.calls.map(([, init]) => JSON.parse(String(init.body)))).toEqual([
    { package: { name: 'openssl', ecosystem }, version: '3.0.2' },
  ]);
});

it('maps binaries for exact early Ubuntu series and still resumes v1 cursors directly (#89)', async () => {
  const mapping = { results: [{ source_names: ['openssl'] }] };
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json(mapping))
    .mockResolvedValueOnce(Response.json({ next_page_token: 'next' }))
    .mockResolvedValueOnce(Response.json(mapping))
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(Response.json({}));
  vi.stubGlobal('fetch', fetch);
  const input = { name: 'libssl0.9.8', ecosystem: 'Ubuntu:dapper', version: '0.9.8a-7ubuntu0.5' };
  const first = await runToolContract(osvQueryPackage, input);
  const cursor = osvQueryPackage.output.parse(first.structuredContent).nextCursor;
  expect(cursor).toEqual(expect.any(String));
  expect(first.structuredContent).toMatchObject({
    queryMeta: { ecosystem: 'Ubuntu:6.06:LTS', sourceNames: ['openssl'] },
  });
  const last = await runToolContract(osvQueryPackage, { ...input, cursor });
  expect(last.structuredContent).toMatchObject({ continuationExhausted: true });

  const v1Body = {
    package: { name: 'openssl', ecosystem: 'Ubuntu:6.06:LTS' },
    version: '0.9.8a-7ubuntu0.5',
  };
  const v1Resumed = await runToolContract(osvQueryPackage, {
    name: 'openssl',
    ecosystem: 'Ubuntu:dapper',
    version: '0.9.8a-7ubuntu0.5',
    cursor: encodeQueryCursor(v1Body, 'legacy-next'),
  });
  expect(v1Resumed.structuredContent).toMatchObject({ continuationExhausted: true });

  const map = { ecosystem: 'Ubuntu:6.06', binary_names: ['libssl0.9.8'] };
  const mappedQuery = {
    package: { name: 'openssl', ecosystem: 'Ubuntu:6.06:LTS' },
    version: '0.9.8a-7ubuntu0.5',
  };
  expect(fetch.mock.calls.map(([, init]) => JSON.parse(String(init.body)))).toEqual([
    map,
    mappedQuery,
    map,
    { ...mappedQuery, page_token: 'next' },
    { ...v1Body, page_token: 'legacy-next' },
  ]);
});

it.each([
  [{ name: 'libssl', ecosystem: 'Ubuntu:dapper' }, 'Ubuntu:6.06:LTS', 'Ubuntu:6.06'],
  [{ purl: 'pkg:deb/ubuntu/libssl?distro=ubuntu-6.06' }, 'Ubuntu:6.06', 'Ubuntu:6.06'],
  [
    { name: 'libssl', ecosystem: 'Ubuntu:Pro:FIPS-updates:22.04:LTS' },
    'Ubuntu:Pro:FIPS-updates:22.04:LTS',
    'Ubuntu:22.04',
  ],
  [
    { purl: 'pkg:deb/ubuntu/libssl?distro=Nvidia-BlueField%3A24.04%3ALTS' },
    'Ubuntu:Nvidia-BlueField:24.04:LTS',
    'Ubuntu:24.04',
  ],
  [
    { purl: 'pkg:deb/ubuntu/libssl?distro=esm-infra%2Fxenial' },
    'Ubuntu:Pro:16.04:LTS',
    'Ubuntu:16.04',
  ],
  [
    { purl: 'pkg:deb/ubuntu/libssl?distro=fips-updates/jammy' },
    'Ubuntu:Pro:FIPS-updates:22.04:LTS',
    'Ubuntu:22.04',
  ],
] as const)('resumes Ubuntu sources for %j', async (input, ecosystem, release) => {
  const mapping = { results: [{ source_names: ['openssl'] }] };
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json(mapping))
    .mockResolvedValueOnce(Response.json({ next_page_token: 'next' }))
    .mockResolvedValueOnce(Response.json(mapping))
    .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'OSV-last' }] }));
  vi.stubGlobal('fetch', fetch);
  const first = await monitor(input);
  expect(first.queryMeta).toMatchObject({ sourceNames: ['openssl'], ecosystem });
  expect(first.nextCursor).toEqual(expect.any(String));
  const last = await monitor({ ...input, cursor: first.nextCursor });
  expect(last.text).toContain('OSV-last');
  expect(last.truncated).toBe(false);
  const map = { ecosystem: release, binary_names: ['libssl'] };
  const query = { package: { name: 'openssl', ecosystem } };
  expect(fetch.mock.calls.map(([, init]) => JSON.parse(init.body))).toEqual([
    map,
    query,
    map,
    { ...query, page_token: 'next' },
  ]);
});

it.each([
  [lodash, lodash],
  [{ purl: 'pkg:npm/lodash' }, { purl: 'pkg:npm/lodash' }],
  [
    { name: 'x', ecosystem: 'debian:bookworm' },
    { name: 'x', ecosystem: 'Debian:12' },
  ],
  [{ purl: 'pkg:deb/debian/x?distro=debian-12.4' }, { purl: 'pkg:deb/debian/x?distro=12' }],
  [
    { name: 'x', ecosystem: 'Alpine:3.17' },
    { name: 'x', ecosystem: 'Alpine:v3.17' },
  ],
  [{ purl: 'pkg:apk/alpine/x?distro=3.17' }, { name: 'x', ecosystem: 'Alpine:v3.17' }],
])('sends only the package for %j and never clears a version', async (input, wire) => {
  const fetch = vi.fn(async (_url: string, _init: RequestInit) => Response.json({}));
  vi.stubGlobal('fetch', fetch);
  const output = await monitor(input);
  expect(fetch.mock.calls.map(([, init]) => JSON.parse(String(init.body)))).toEqual([
    { package: wire },
  ]);
  expect(output.queryMeta).toMatchObject({ version: null, vulnCount: 0, distinctVulnCount: 0 });
  expect(output.text).toContain('all versions');
});

it.each([
  [lodash, 'invalid_arguments'],
  [{ ...lodash, all_versions: false }, 'invalid_arguments'],
  [{ ...lodash, all_versions: true, purl: 'pkg:npm/lodash' }, 'invalid_arguments'],
  [{ ...lodash, all_versions: true, version: '1.0.0' }, 'invalid_arguments'],
  [{ purl: 'pkg:npm/lodash', all_versions: true, version: '1.0.0' }, 'invalid_arguments'],
  [{ purl: 'pkg:npm/lodash@1.0.0', all_versions: true }, 'invalid_purl_version'],
  [{ purl: 'pkg:npm/lodash@%20', all_versions: true }, 'invalid_purl_version'],
  [{ purl: 'not-a-purl', all_versions: true }, 'invalid_purl'],
  [{ purl: 'pkg:docker/library/nginx', all_versions: true }, 'unsupported_purl'],
  [{ purl: 'pkg:gitlab/GNOME/libxml2', all_versions: true }, 'unsupported_purl'],
  [{ purl: 'pkg:bitbucket/foo/bar', all_versions: true }, 'unsupported_purl'],
  [{ purl: 'pkg:github/curl', all_versions: true }, 'invalid_purl'],
  [{ purl: 'pkg:github/a/b/c', all_versions: true }, 'invalid_purl'],
  [{ purl: 'pkg:github/./curl', all_versions: true }, 'invalid_purl'],
  [
    { purl: 'pkg:github/curl/curl?repository_url=https://ghe.example.com', all_versions: true },
    'unsupported_purl',
  ],
  [{ name: 'x', ecosystem: 'Alpine', all_versions: true }, 'alpine_release_required'],
  [{ name: 'x', ecosystem: 'Debian', all_versions: true }, 'release_required'],
  [{ purl: 'pkg:deb/debian/x', all_versions: true }, 'release_required'],
  [{ name: 'x', ecosystem: 'Ubuntu', all_versions: true }, 'release_required'],
  [{ name: 'x', ecosystem: 'Ubuntu:Pro:FIPS', all_versions: true }, 'invalid_ecosystem_suffix'],
  [
    { name: 'x', ecosystem: 'Ubuntu:Pro:FIPS-updates', all_versions: true },
    'invalid_ecosystem_suffix',
  ],
  [
    { name: 'x', ecosystem: 'Ubuntu:Pro:FIPS:22.4', all_versions: true },
    'invalid_ecosystem_suffix',
  ],
  [{ name: 'x', ecosystem: 'Ubuntu:Pro::22.04', all_versions: true }, 'invalid_ecosystem_suffix'],
  [
    { name: 'x', ecosystem: 'Ubuntu:Pro:FIPS:22.04:', all_versions: true },
    'invalid_ecosystem_suffix',
  ],
  [{ name: 'x', ecosystem: 'Ubuntu:LTS:22.04', all_versions: true }, 'invalid_ecosystem_suffix'],
  [
    { name: 'x', ecosystem: 'Ubuntu:Pro:FIPS-updates:24.10:LTS', all_versions: true },
    'invalid_ecosystem_suffix',
  ],
  [{ purl: 'pkg:deb/ubuntu/x', all_versions: true }, 'release_required'],
  [{ purl: 'pkg:deb/ubuntu/x?distro=unknown', all_versions: true }, 'invalid_ecosystem_suffix'],
  [{ purl: 'pkg:deb/ubuntu/x?distro=ubuntu-6.6', all_versions: true }, 'invalid_ecosystem_suffix'],
  [{ purl: 'pkg:deb/ubuntu/x?distro=LTS%3A22.04', all_versions: true }, 'invalid_ecosystem_suffix'],
  [
    { purl: 'pkg:deb/ubuntu/x?distro=Pro%3A%3A22.04', all_versions: true },
    'invalid_ecosystem_suffix',
  ],
  [
    { purl: 'pkg:deb/ubuntu/x?distro=esm-infra%2Foracular', all_versions: true },
    'invalid_ecosystem_suffix',
  ],
  [
    { purl: 'pkg:deb/ubuntu/x?distro=ros-esm/jammy', all_versions: true },
    'invalid_ecosystem_suffix',
  ],
  [
    { name: 'x', ecosystem: 'Ubuntu:esm-infra/xenial', all_versions: true },
    'invalid_ecosystem_suffix',
  ],
] as const)('rejects %j before lookup', async (input, reason) => {
  const fetch = vi.fn(async () => Response.json({}));
  vi.stubGlobal('fetch', fetch);
  const reply = await runToolContract(osvQueryPackage, input);
  expect(fetch).not.toHaveBeenCalled();
  expect(reply.structuredContent).toMatchObject({
    error: { data: { reason, recovery: { hint: expect.any(String) } } },
  });
  expect(contentText(reply)).toContain(reason);
  if (reason === 'invalid_purl' || reason === 'unsupported_purl') {
    expect(contentText(reply)).not.toMatch(/@version|name\/ecosystem\/version/);
    expect(contentText(reply)).toContain('unless all_versions is true');
  }
});

it('returns all action advisories without version ordering and isolates both cursor directions', async () => {
  const ids = ['GHSA-mcph-m25j-8j63', 'GHSA-mrrh-fwg8-r2c3'];
  const vulns = ids.map(loadOsvRecord);
  const fetch = vi.fn(async (url: string | URL) => {
    if (new URL(String(url)).hostname === 'www.cisa.gov') return defaultCisaKevResponse();
    return Response.json({ vulns, next_page_token: 'same' });
  });
  vi.stubGlobal('fetch', fetch);
  const wide = await monitor(action);
  expect(wide.vulns?.map((v) => v.id)).toEqual(ids);
  for (const id of ids) expect(wide.text).toContain(id);
  expect(wide.queryMeta).not.toHaveProperty('versionOrderingUnavailable');
  expect(wide.queryMeta).toMatchObject({ version: null, vulnCount: 2 });
  const pin = { ...action, version: '46.0.1' };
  const exact = await runToolContract(osvQueryPackage, pin);
  const narrow = osvQueryPackage.output.parse(exact.structuredContent);
  expect(narrow.vulns).toEqual([]);
  expect(narrow.nextCursor).toEqual(expect.any(String));
  expect(wide.nextCursor).toEqual(expect.any(String));
  for (const input of [
    { ...pin, cursor: wide.nextCursor },
    { ...action, all_versions: true, cursor: narrow.nextCursor },
  ]) {
    for (const page of [undefined, { path: '/vulns' }, { path: '/id', advisoryId: ids[0] }]) {
      const reply = await runToolContract(osvQueryPackage, { ...input, page });
      expect(reply.structuredContent).toMatchObject({
        error: {
          data: { reason: 'invalid_cursor', recovery: { hint: expect.stringContaining('same') } },
        },
      });
      expect(contentText(reply)).toContain('invalid_cursor');
    }
  }
  expect(
    fetch.mock.calls.filter(([url]) => new URL(String(url)).hostname === 'api.osv.dev'),
  ).toHaveLength(2);
});

it('keeps scope on resumed overflow, nested fields, advisory slices and exhaustion', async () => {
  const summary = 'x'.repeat(24000);
  const record = { id: 'OSV-x', summary };
  const fetch = vi.fn(async (url: string, init: RequestInit) => {
    if (url.endsWith('/vulns/OSV-x')) return Response.json(record);
    const { page_token } = JSON.parse(String(init.body));
    if (!page_token) return Response.json({ next_page_token: 'first' });
    if (page_token === 'first') return Response.json({ vulns: [record], next_page_token: 'next' });
    return Response.json({});
  });
  vi.stubGlobal('fetch', fetch);
  const first = await monitor(lodash);
  expect(first.truncated).toBe(true);
  expect(first.text).toContain('truncated');
  const resumed = { ...lodash, cursor: first.nextCursor };
  const overflow = await monitor(resumed);
  expect(overflow.preview).toMatchObject({ queryMeta: { version: null, vulnCount: 1 } });
  expect(overflow.text).toContain('"version":null');
  expect(overflow.overflow?.omitted).toContainEqual({ path: '/vulns', type: 'array', total: 1 });
  const scalar = await monitor({ ...resumed, page: { path: '/queryMeta/version' } });
  expect(scalar.page?.entries).toEqual([{ key: '', value: null }]);
  expect(scalar.text).toContain('"value":null');
  expect(scalar.nextCursor).toBe(overflow.nextCursor);
  for (const page of [{ path: '/vulns/0/summary' }, { path: '/summary', advisoryId: 'OSV-x' }]) {
    let offset = 0;
    let revision: string | undefined;
    let recovered = '';
    for (let i = 0; i < 3; i++) {
      const next = await monitor({ ...resumed, page: { ...page, offset, revision } });
      expect(next.page?.text).toBeTruthy();
      expect(next.text).toContain(next.page!.text!);
      expect(next.bytes).toBeLessThanOrEqual(24000);
      recovered += next.page!.text;
      if (next.page!.nextOffset === null) break;
      offset = next.page!.nextOffset;
      revision = next.page!.revision;
    }
    expect(recovered).toBe(summary);
    const past = await monitor({ ...resumed, page: { ...page, offset: summary.length + 1 } });
    expect(past.page).toMatchObject({ text: '', nextOffset: null });
  }
  const terminal = await monitor({ ...lodash, cursor: overflow.nextCursor });
  expect(terminal.continuationExhausted).toBe(true);
  expect(terminal.text).toContain('exhausted');
});

it('resumes Ubuntu source tokens before pending sources and rejects an exact pin before mapping', async () => {
  const input = { purl: 'pkg:deb/ubuntu/libssl3?distro=jammy' };
  const mapping = { results: [{ source_names: ['other', 'openssl'] }] };
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json(mapping))
    .mockResolvedValueOnce(Response.json({ next_page_token: 'more' }))
    .mockResolvedValueOnce(Response.json(mapping))
    .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'OSV-first' }] }))
    .mockResolvedValueOnce(Response.json(mapping))
    .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'OSV-last' }] }));
  vi.stubGlobal('fetch', fetch);
  const first = await monitor(input);
  expect(first.queryMeta).toMatchObject({ sourceNames: ['openssl', 'other'], version: null });
  const mismatch = await runToolContract(osvQueryPackage, {
    name: 'libssl3',
    ecosystem: 'Ubuntu:jammy',
    version: '3.0.2',
    cursor: first.nextCursor,
  });
  expect(contentText(mismatch)).toContain('invalid_cursor');
  expect(
    fetch.mock.calls.filter(([url]) => new URL(String(url)).hostname === 'api.osv.dev'),
  ).toHaveLength(2);
  const second = await monitor({ ...input, cursor: first.nextCursor });
  expect(second.text).toContain('OSV-first');
  expect(second.truncated).toBe(true);
  const last = await monitor({ ...input, cursor: second.nextCursor });
  expect(last.text).toContain('OSV-last');
  expect(last.truncated).toBe(false);
  const map = { ecosystem: 'Ubuntu:22.04', binary_names: ['libssl3'] };
  const ecosystem = 'Ubuntu:22.04:LTS';
  expect(fetch.mock.calls.map(([, init]) => JSON.parse(init.body))).toEqual([
    map,
    { package: { name: 'openssl', ecosystem } },
    map,
    { package: { name: 'openssl', ecosystem }, page_token: 'more' },
    map,
    { package: { name: 'other', ecosystem } },
  ]);
});

it('preserves fallback warnings and checkpoints through fields and advisory retrieval', async () => {
  const input = { name: 'libssl3', ecosystem: 'Ubuntu:22.04' };
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(Response.json({ next_page_token: 'more' }))
    .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'OSV-x' }] }))
    .mockResolvedValueOnce(Response.json({ id: 'OSV-x' }));
  vi.stubGlobal('fetch', fetch);
  const first = await monitor(input);
  expect(first.queryMeta?.sourceResolutionUnavailable).toBe(true);
  for (const page of [{ path: '/vulns' }, { path: '/id', advisoryId: 'OSV-x' }]) {
    const next = await monitor({ ...input, cursor: first.nextCursor, page });
    expect(next.text).toContain('Ubuntu source resolution was unavailable');
    expect(next.text).toContain('OSV-x');
  }
  expect(fetch).toHaveBeenCalledTimes(4);
  expect(JSON.parse(fetch.mock.calls[2]![1].body)).toEqual({ package: input, page_token: 'more' });
});

it('propagates unverified Ubuntu variant warnings through all_versions tuple, PURL, fields, and advisoryId (#88)', async () => {
  const inputs = [
    { name: 'libssl1.0.0', ecosystem: 'Ubuntu:ESM:16.04' },
    { purl: 'pkg:deb/ubuntu/libssl1.0.0?distro=ESM%3A16.04' },
  ];
  for (const input of inputs) {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ results: [] }))
      .mockResolvedValueOnce(Response.json({ next_page_token: 'more' }))
      .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'OSV-unverified' }] }))
      .mockResolvedValueOnce(Response.json({ id: 'OSV-unverified' }));
    vi.stubGlobal('fetch', fetch);
    const first = await monitor(input);
    expect(first.queryMeta).toMatchObject({
      ecosystem: 'Ubuntu:ESM:16.04',
      sourceResolutionUnavailable: true,
      unverifiedEcosystemSuffix: true,
    });
    expect(first.text).toContain('Ubuntu source resolution was unavailable');
    expect(first.text).toContain('unverified variant or variant-release stream');
    for (const page of [{ path: '/vulns' }, { path: '/id', advisoryId: 'OSV-unverified' }]) {
      const next = await monitor({ ...input, cursor: first.nextCursor, page });
      expect(next.text).toContain('Ubuntu source resolution was unavailable');
      expect(next.text).toContain('unverified variant or variant-release stream');
      expect(next.text).toContain('OSV-unverified');
    }
    expect(fetch).toHaveBeenCalledTimes(4);
  }
});

it('propagates unverifiedEcosystemSuffix for unpopulated Ubuntu variant-release pairs and case-insensitive numeric PURLs (#93, #94)', async () => {
  for (const input of [
    { name: 'libssl3', ecosystem: 'Ubuntu:Pro:FIPS:22.04' },
    { purl: 'pkg:deb/ubuntu/libssl3?distro=Pro%3AFIPS%3A22.04' },
    { purl: 'pkg:deb/ubuntu/libssl3?distro=fips%2Fjammy' },
  ]) {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ results: [{ source_names: ['openssl'] }] }))
      .mockResolvedValueOnce(Response.json({ next_page_token: 'more' }))
      .mockResolvedValueOnce(Response.json({ results: [{ source_names: ['openssl'] }] }))
      .mockResolvedValueOnce(Response.json({ vulns: [{ id: 'OSV-fips-unpop' }] }))
      .mockResolvedValueOnce(Response.json({ results: [{ source_names: ['openssl'] }] }))
      .mockResolvedValueOnce(Response.json({ id: 'OSV-fips-unpop' }));
    vi.stubGlobal('fetch', fetch);
    const first = await monitor(input);
    expect(first.queryMeta).toMatchObject({
      ecosystem: 'Ubuntu:Pro:FIPS:22.04:LTS',
      sourceNames: ['openssl'],
      unverifiedEcosystemSuffix: true,
    });
    expect(first.text).toContain('unverified variant or variant-release stream');
    for (const page of [{ path: '/vulns' }, { path: '/id', advisoryId: 'OSV-fips-unpop' }]) {
      const next = await monitor({ ...input, cursor: first.nextCursor, page });
      expect(next.text).toContain('unverified variant or variant-release stream');
      expect(next.text).toContain('OSV-fips-unpop');
    }
  }

  const upperFetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ results: [{ source_names: ['openssl'] }] }))
    .mockResolvedValueOnce(Response.json({}));
  vi.stubGlobal('fetch', upperFetch);
  const upper = await monitor({ purl: 'pkg:deb/ubuntu/libssl3?distro=UBUNTU-22.04' });
  expect(upper.queryMeta).toMatchObject({
    ecosystem: 'Ubuntu:22.04',
    sourceNames: ['openssl'],
  });
  expect(upper.queryMeta).not.toHaveProperty('unverifiedEcosystemSuffix');
  expect(upperFetch.mock.calls.map(([, init]) => JSON.parse(String(init.body)))).toEqual([
    { ecosystem: 'Ubuntu:22.04', binary_names: ['libssl3'] },
    { package: { name: 'openssl', ecosystem: 'Ubuntu:22.04' } },
  ]);
});

it('dispatches versionless pkg:github with all_versions: true as GIT and omits unverifiedGitTag (#107)', async () => {
  initOsvApiService({ maxQueryPages: 10 });
  const fetch = vi.fn(async (_url: string | URL, _init?: RequestInit) => Response.json({}));
  vi.stubGlobal('fetch', fetch);

  const lower = await monitor({ purl: 'pkg:github/curl/curl' });
  expect(lower.queryMeta).toMatchObject({
    package: 'https://github.com/curl/curl',
    ecosystem: 'GIT',
    version: null,
    purl: 'pkg:github/curl/curl',
    vulnCount: 0,
  });
  expect(lower.queryMeta).not.toHaveProperty('unverifiedGitTag');
  expect(fetch.mock.calls.map(([, init]) => JSON.parse(String(init?.body)))).toEqual([
    { package: { name: 'https://github.com/curl/curl', ecosystem: 'GIT' } },
  ]);

  fetch.mockClear();
  const mixed = await monitor({ purl: 'pkg:github/ImageMagick/ImageMagick' });
  expect(mixed.queryMeta).toMatchObject({
    package: 'https://github.com/ImageMagick/ImageMagick',
    ecosystem: 'GIT',
    version: null,
    purl: 'pkg:github/ImageMagick/ImageMagick',
    vulnCount: 0,
  });
  expect(mixed.queryMeta).not.toHaveProperty('unverifiedGitTag');
  expect(fetch.mock.calls.map(([, init]) => JSON.parse(String(init?.body)))).toEqual([
    { package: { name: 'https://github.com/ImageMagick/ImageMagick', ecosystem: 'GIT' } },
    { package: { name: 'https://github.com/imagemagick/imagemagick', ecosystem: 'GIT' } },
  ]);
});
