/**
 * @fileoverview Tests for the osv_list_ecosystems drift check (scripts/check-ecosystems.ts),
 * driven by a fake fetch — no live network.
 * @module tests/scripts/check-ecosystems.test
 */

import { execFileSync } from 'node:child_process';
import { PassThrough } from 'node:stream';
import { describe, expect, it, vi } from 'vitest';
import {
  type CheckResult,
  checkEcosystems,
  classifyEcosystems,
  EXPORT_INDEX_URL,
  exitCodeFor,
  QUERY_URL,
  renderReport,
  SCHEMA_URL,
  watchArchiveProgress,
} from '../../scripts/check-ecosystems.js';

const INVALID_ECOSYSTEM = { code: 3, message: 'invalid ecosystem' };
const EXPORT_ORIGIN = 'https://osv-vulnerabilities.storage.googleapis.com';

/** Build a real ZIP in memory with the same stdlib used by the maintenance script. */
function exportZip(records: Record<string, string | object>): Buffer {
  return execFileSync(
    'python3',
    [
      '-c',
      'import io, json, sys, zipfile\nbuffer = io.BytesIO()\nwith zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:\n    for name, record in json.load(sys.stdin).items():\n        archive.writestr(name, record if isinstance(record, str) else json.dumps(record))\nsys.stdout.buffer.write(buffer.getvalue())',
    ],
    { input: JSON.stringify(records) },
  );
}

const affectedPackage = (ecosystem: string) => ({ package: { ecosystem, name: 'x' } });
const record = (id: string, ...affected: object[]) => ({
  id,
  modified: '2026-01-01T00:00:00Z',
  affected,
});

/** Probe outcome the fake OSV.dev returns for one ecosystem. */
type ProbeReply = 'accept' | 'reject' | Response | Error;

/**
 * Fake fetch serving the schema and `POST /v1/query`. Ecosystems absent from
 * `probes` are accepted.
 */
function fakeFetch(options: {
  schema?: string[] | Response;
  probes?: Record<string, ProbeReply>;
  index?: string | Response;
  exports?: Record<string, Buffer | Response>;
}): typeof fetch {
  return vi.fn((url: string | URL | Request, init?: RequestInit) => {
    const target = String(url);
    if (target === EXPORT_INDEX_URL) {
      return Promise.resolve(
        options.index instanceof Response
          ? options.index
          : new Response(options.index ?? 'Debian\n'),
      );
    }
    if (target.startsWith(`${EXPORT_ORIGIN}/`) && target.endsWith('/all.zip')) {
      const base = decodeURIComponent(target.slice(EXPORT_ORIGIN.length + 1, -'/all.zip'.length));
      const archive = options.exports?.[base];
      if (archive instanceof Response) return Promise.resolve(archive);
      return Promise.resolve(
        new Response(archive ? new Uint8Array(archive) : null, {
          status: archive ? 200 : 404,
        }),
      );
    }
    if (target === SCHEMA_URL) {
      const { schema = [] } = options;
      if (schema instanceof Response) return Promise.resolve(schema);
      return Promise.resolve(Response.json({ $defs: { ecosystemName: { enum: schema } } }));
    }
    if (target === QUERY_URL && init?.method === 'POST') {
      const body = JSON.parse(String(init.body)) as { package: { ecosystem: string } };
      const reply = options.probes?.[body.package.ecosystem] ?? 'accept';
      if (reply === 'accept') return Promise.resolve(Response.json({}));
      if (reply === 'reject') {
        return Promise.resolve(Response.json(INVALID_ECOSYSTEM, { status: 400 }));
      }
      if (reply instanceof Error) return Promise.reject(reply);
      return Promise.resolve(reply);
    }
    return Promise.reject(new Error(`Unexpected request: ${init?.method ?? 'GET'} ${target}`));
  }) as unknown as typeof fetch;
}

/** Narrow a result to the checked variant. */
function checked(result: CheckResult) {
  if (result.kind !== 'checked') throw new Error(`Expected a checked result, got ${result.kind}`);
  return result;
}

describe('classifyEcosystems', () => {
  const accepted = (names: string[]) => new Map(names.map((name) => [name, true]));

  it('reports nothing when the catalog is exactly the accepted schema set plus GIT', () => {
    const result = classifyEcosystems({
      schema: ['npm', 'PyPI'],
      catalog: ['npm', 'PyPI', 'GIT'],
      accepted: accepted(['npm', 'PyPI', 'GIT']),
    });
    expect(result).toEqual({ add: [], withhold: [], remove: [] });
  });

  it('lists an accepted schema member missing from the catalog under add', () => {
    const result = classifyEcosystems({
      schema: ['npm', 'Homebrew'],
      catalog: ['npm', 'GIT'],
      accepted: accepted(['npm', 'Homebrew', 'GIT']),
    });
    expect(result.add).toEqual(['Homebrew']);
  });

  it('lists a rejected schema member outside the catalog under withhold only', () => {
    const result = classifyEcosystems({
      schema: ['npm', 'Future Ecosystem'],
      catalog: ['npm', 'GIT'],
      accepted: new Map([
        ['npm', true],
        ['Future Ecosystem', false],
        ['GIT', true],
      ]),
    });
    expect(result).toEqual({ add: [], withhold: ['Future Ecosystem'], remove: [] });
  });

  it('lists a rejected catalog entry and one the schema dropped under remove, with the reason', () => {
    const result = classifyEcosystems({
      schema: ['npm', 'Legacy'],
      catalog: ['npm', 'Legacy', 'Gone', 'GIT'],
      accepted: new Map([
        ['npm', true],
        ['Legacy', false],
        ['Gone', true],
        ['GIT', true],
      ]),
    });
    expect(result.remove).toEqual([
      { name: 'Legacy', reason: 'rejected by OSV.dev' },
      { name: 'Gone', reason: 'not in the schema' },
    ]);
    expect(result.withhold).toEqual([]);
  });

  it('treats GIT as a candidate even though the schema enum omits it', () => {
    const result = classifyEcosystems({
      schema: ['npm'],
      catalog: ['npm'],
      accepted: accepted(['npm', 'GIT']),
    });
    expect(result.add).toEqual(['GIT']);
  });
});

describe('checkEcosystems', () => {
  it('passes an in-sync catalog with exit code 0', async () => {
    const result = await checkEcosystems({
      catalog: ['npm', 'PyPI', 'GIT'],
      fetch: fakeFetch({ schema: ['npm', 'PyPI'] }),
    });
    expect(checked(result)).toMatchObject({ add: [], withhold: [], remove: [] });
    expect(exitCodeFor(result)).toBe(0);
  });

  it('probes every schema member, GIT, and every catalog entry once', async () => {
    const fetchFn = fakeFetch({ schema: ['npm', 'PyPI'] });
    await checkEcosystems({ catalog: ['npm', 'Extra', 'GIT'], fetch: fetchFn });
    const probed = vi
      .mocked(fetchFn)
      .mock.calls.filter(([url]) => String(url) === QUERY_URL)
      .map(([, init]) => JSON.parse(String(init?.body)) as { package: { ecosystem: string } })
      .map((body) => body.package.ecosystem)
      .sort();
    expect(probed).toEqual(['Extra', 'GIT', 'PyPI', 'npm'].sort());
  });

  it('exits 1 when the schema adds an accepted ecosystem', async () => {
    const result = await checkEcosystems({
      catalog: ['npm', 'GIT'],
      fetch: fakeFetch({ schema: ['npm', 'WordPress'] }),
    });
    expect(checked(result).add).toEqual(['WordPress']);
    expect(exitCodeFor(result)).toBe(1);
  });

  it('exits 0 on a withhold-only result', async () => {
    const result = await checkEcosystems({
      catalog: ['npm', 'GIT'],
      fetch: fakeFetch({
        schema: ['npm', 'Future Ecosystem'],
        probes: { 'Future Ecosystem': 'reject' },
      }),
    });
    expect(checked(result)).toMatchObject({ add: [], withhold: ['Future Ecosystem'], remove: [] });
    expect(exitCodeFor(result)).toBe(0);
  });

  it('exits 1 when OSV.dev starts rejecting a catalog entry', async () => {
    const result = await checkEcosystems({
      catalog: ['npm', 'Bitnami', 'GIT'],
      fetch: fakeFetch({ schema: ['npm', 'Bitnami'], probes: { Bitnami: 'reject' } }),
    });
    expect(checked(result).remove).toEqual([{ name: 'Bitnami', reason: 'rejected by OSV.dev' }]);
    expect(exitCodeFor(result)).toBe(1);
  });

  it('fails with exit code 2, naming the request, when the schema fetch returns an HTTP error', async () => {
    const result = await checkEcosystems({
      catalog: ['npm', 'GIT'],
      fetch: fakeFetch({ schema: new Response('upstream down', { status: 503 }) }),
    });
    expect(result).toMatchObject({ kind: 'failed', request: `GET ${SCHEMA_URL}` });
    expect(exitCodeFor(result)).toBe(2);
    expect(renderReport(result)).toContain(SCHEMA_URL);
    expect(renderReport(result)).toContain('HTTP 503');
  });

  it('fails when the schema has no $defs.ecosystemName enum', async () => {
    const result = await checkEcosystems({
      catalog: ['npm', 'GIT'],
      fetch: fakeFetch({ schema: Response.json({ $defs: {} }) }),
    });
    expect(result).toMatchObject({ kind: 'failed', request: `GET ${SCHEMA_URL}` });
    expect(exitCodeFor(result)).toBe(2);
  });

  it('fails, naming the ecosystem probed, when a probe hits a network error', async () => {
    const result = await checkEcosystems({
      catalog: ['npm', 'GIT'],
      fetch: fakeFetch({ schema: ['npm'], probes: { npm: new TypeError('fetch failed') } }),
    });
    expect(result).toMatchObject({
      kind: 'failed',
      request: `POST ${QUERY_URL} (ecosystem "npm")`,
    });
    expect(renderReport(result)).toContain('fetch failed');
    expect(exitCodeFor(result)).toBe(2);
  });

  it('fails on a probe status other than 200 or an invalid-ecosystem 400', async () => {
    const result = await checkEcosystems({
      catalog: ['npm', 'GIT'],
      fetch: fakeFetch({
        schema: ['npm'],
        probes: { GIT: new Response('rate limited', { status: 429 }) },
      }),
    });
    expect(result).toMatchObject({
      kind: 'failed',
      request: `POST ${QUERY_URL} (ecosystem "GIT")`,
    });
    expect(renderReport(result)).toContain('HTTP 429');
  });

  it('fails rather than withholding on a 400 whose body is not the invalid-ecosystem error', async () => {
    const result = await checkEcosystems({
      catalog: ['npm', 'GIT'],
      fetch: fakeFetch({
        schema: ['npm', 'Odd'],
        probes: { Odd: Response.json({ code: 3, message: 'invalid version' }, { status: 400 }) },
      }),
    });
    expect(result.kind).toBe('failed');
  });

  const suffixDriftFetch = fakeFetch({
    schema: ['npm', 'PyPI', 'Future Ecosystem'],
    index: 'npm\nGitHub Actions\nDebian\nnpm:upstream\n',
    probes: { 'Future Ecosystem': 'reject' },
    exports: {
      npm: exportZip({
        'references/': '',
        'OSV-1.json': record(
          'OSV-1',
          affectedPackage('npm'),
          affectedPackage('npm-next:v1'),
          affectedPackage('GitHub Actions:wrong-export'),
          affectedPackage('npm:v1'),
        ),
        'another/layer/OSV-2.json': {
          ...record('OSV-2', {}, affectedPackage('npm:v1'), affectedPackage('npm:v2')),
          withdrawn: '2026-01-02T00:00:00Z',
        },
        'OSV-3.json': { id: 'OSV-3', modified: '2026-01-01T00:00:00Z' },
      }),
      'GitHub Actions': exportZip({
        'OSV-4.json': record('OSV-4', affectedPackage('GitHub Actions:qualified')),
      }),
    },
  });

  it('scans nested and withdrawn records for distinct suffixes of the exact checked bases', async () => {
    const onProgress = vi.fn();
    const result = await checkEcosystems({
      catalog: ['npm', 'PyPI', 'GIT'],
      fetch: suffixDriftFetch,
      onProgress,
    });
    expect(onProgress.mock.calls).toEqual([
      ['GitHub Actions', 'scan 0/1'],
      ['npm', 'scan 0/4'],
    ]);
    expect(checked(result)).toMatchObject({
      add: [],
      remove: [],
      withhold: ['Future Ecosystem'],
      suffixes: [
        { base: 'GitHub Actions', key: 'GitHub Actions:qualified' },
        { base: 'npm', key: 'npm:v1' },
        { base: 'npm', key: 'npm:v2' },
      ],
    });
    expect(exitCodeFor(result)).toBe(1);
    expect(renderReport(result)).toMatch(/suffix drift .*\(3\):/);
    expect(renderReport(result)).toContain('npm → npm:v2');
    expect(renderReport(result)).toContain('NO_SUFFIX_ECOSYSTEMS');
    const archiveRequests = vi
      .mocked(suffixDriftFetch)
      .mock.calls.map(([url]) => String(url))
      .filter((url) => url.endsWith('/all.zip'));
    expect(archiveRequests.sort()).toEqual([
      `${EXPORT_ORIGIN}/GitHub%20Actions/all.zip`,
      `${EXPORT_ORIGIN}/npm/all.zip`,
    ]);
  });

  it.each([
    ['failed index', new Response(null, { status: 503 }), 'HTTP 503'],
    ['empty index', '/\n', 'ecosystem index'],
  ])('exits 2 for an incomplete %s', async (_, index, reason) => {
    const result = await checkEcosystems({ catalog: ['GIT'], fetch: fakeFetch({ index }) });
    expect(result).toMatchObject({ kind: 'failed', request: `GET ${EXPORT_INDEX_URL}` });
    expect(exitCodeFor(result)).toBe(2);
    expect(renderReport(result)).toContain(reason);
  });

  it.each([
    ['missing listed export', new Response(null, { status: 404 }), 'HTTP 404'],
    ['partial response', new Response(null, { status: 206 }), 'HTTP 206'],
    ['corrupt archive', Buffer.from('not a zip'), 'File is not a zip file'],
    ['empty archive', exportZip({}), 'no JSON records'],
    ['invalid JSON', exportZip({ 'nested/OSV-1.json': '{' }), 'nested/OSV-1.json'],
    [
      'invalid package',
      exportZip({
        'OSV-1.json': record('OSV-1', affectedPackage('npm:v1')),
        'nested/OSV-2.json': record('OSV-2', { package: { name: 'x', ecosystem: 3 } }),
      }),
      'affected[0].package.ecosystem',
    ],
    [
      'missing package name',
      exportZip({ 'OSV-1.json': record('OSV-1', { package: { ecosystem: 'npm:v1' } }) }),
      'affected[0].package.name',
    ],
    [
      'empty suffix',
      exportZip({ 'OSV-1.json': record('OSV-1', affectedPackage('npm:')) }),
      'affected[0].package.ecosystem',
    ],
  ])('exits 2 on %s, even if catalog drift exists', async (_, archive, reason) => {
    const result = await checkEcosystems({
      catalog: ['GIT'],
      fetch: fakeFetch({ schema: ['npm'], index: 'npm\n', exports: { npm: archive } }),
    });
    expect(result).toMatchObject({ kind: 'failed', request: `GET ${EXPORT_ORIGIN}/npm/all.zip` });
    expect(exitCodeFor(result)).toBe(2);
    const report = renderReport(result);
    expect(report).toContain(reason);
    expect(report).toContain('no report');
  });
});

describe('renderReport', () => {
  it('prints the three lists with their entries and the verdict', () => {
    const text = renderReport({
      kind: 'checked',
      add: ['Homebrew'],
      withhold: ['Future Ecosystem'],
      remove: [{ name: 'Gone', reason: 'not in the schema' }],
      probed: 4,
      exportsScanned: 2,
      suffixes: [],
    });
    expect(text).toMatch(/^add\b.*\(1\):\n {2}- Homebrew$/m);
    expect(text).toMatch(/^withhold\b.*\(1\):\n {2}- Future Ecosystem$/m);
    expect(text).toMatch(/^remove\b.*\(1\):\n {2}- Gone — not in the schema$/m);
    expect(text).toContain('Drift');
  });

  it('prints "(none)" under empty lists and an in-sync verdict', () => {
    const text = renderReport({
      kind: 'checked',
      add: [],
      withhold: [],
      remove: [],
      probed: 3,
      exportsScanned: 0,
      suffixes: [],
    });
    expect(text.match(/\(none\)/g)).toHaveLength(4);
    expect(text).toContain('In sync');
  });
});

describe('watchArchiveProgress', () => {
  it('keeps an advancing scan running past one inactivity window', () => {
    vi.useFakeTimers();
    const progress = new PassThrough();
    const abort = new AbortController();
    try {
      const stop = watchArchiveProgress(progress, abort, 100);
      vi.advanceTimersByTime(75);
      progress.write('progress: index 30000\n');
      vi.advanceTimersByTime(75);
      progress.write('progress: scan 0/30000\n');
      vi.advanceTimersByTime(75);
      progress.write('progress: scan 16384/30000\n');
      vi.advanceTimersByTime(75);
      expect(abort.signal.aborted).toBe(false);
      stop();
      vi.advanceTimersByTime(100);
      expect(abort.signal.aborted).toBe(false);
    } finally {
      progress.destroy();
      vi.useRealTimers();
    }
  });

  it('aborts after incomplete, repeated, or diagnostic messages without progress', () => {
    vi.useFakeTimers();
    const progress = new PassThrough();
    const abort = new AbortController();
    try {
      const stop = watchArchiveProgress(progress, abort, 100);
      progress.write('progress: scan 0/30000\n');
      vi.advanceTimersByTime(75);
      progress.write('archive warning\nprogress: scan 0/30000\nprogress: scan 8192');
      vi.advanceTimersByTime(25);
      expect(abort.signal.reason).toMatchObject({
        message: 'Archive scan made no progress for 100 ms.',
      });
      stop();
    } finally {
      progress.destroy();
      vi.useRealTimers();
    }
  });
});
