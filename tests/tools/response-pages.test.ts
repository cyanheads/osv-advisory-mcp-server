/**
 * @fileoverview Completeness and size accounting for shared overflow responses.
 * @module tests/tools/response-pages.test
 */
import { McpError } from '@cyanheads/mcp-ts-core/errors';
import { describe, expect, it } from 'vitest';
import {
  boundResponse,
  pageRows,
  pageValue,
  RESPONSE_BYTES,
  RetrievalOutput,
  renderRetrieval,
  resolvePointer,
  wireMeasure,
} from '@/mcp-server/tools/response-pages.js';

const measure = wireMeasure(renderRetrieval);

describe('resolvePointer', () => {
  /** The `available` hint an unknown pointer fails with. */
  function availableFor(root: unknown, path: string): unknown {
    try {
      resolvePointer(root, path);
    } catch (error) {
      if (!(error instanceof McpError)) throw error;
      expect(error.data).toMatchObject({ reason: 'invalid_page_path' });
      return error.data?.available;
    }
    throw new Error(`${path} resolved`);
  }

  it('lists only the keys whose value is defined', () => {
    const root = { id: 'OSV-TEST', withdrawn: undefined, schemaVersion: '1.7.3' };
    expect(availableFor(root, '/missing')).toEqual(['id', 'schemaVersion']);
    expect(availableFor(root, '/withdrawn')).toEqual(['id', 'schemaVersion']);
    expect(availableFor({ affected: [{ x: undefined, y: 1 }] }, '/affected/0/z')).toEqual(['y']);
  });

  it('keeps undefined-valued keys from taking any of the twelve listed slots', () => {
    const defined = Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`k${i}`, i]));
    const metadata = { a: undefined, ...defined, b: undefined, last: 'x' };
    for (const field of ['database_specific', 'ecosystem_specific'])
      expect(availableFor({ [field]: metadata }, `/${field}/missing`)).toEqual(
        Object.keys(defined),
      );
  });

  it('lists every defined key of a schema-defined object, past the twelfth', () => {
    const defined = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`k${i}`, i]));
    const root = { a: undefined, ...defined, b: undefined, last: 'x' };
    expect(availableFor(root, '/missing')).toEqual([...Object.keys(defined), 'last']);
    expect(availableFor({ affected: [root] }, '/affected/0/missing')).toEqual([
      ...Object.keys(defined),
      'last',
    ]);
  });

  it('bounds arrays and every node below free-form metadata to twelve', () => {
    const wide = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`k${i}`, i]));
    const first = Object.keys(wide).slice(0, 12);
    expect(availableFor({ list: Object.values(wide) }, '/list/20')).toEqual(
      first.map((_, i) => String(i)),
    );
    expect(
      availableFor(
        { database_specific: { nested: { deeper: wide } } },
        '/database_specific/nested/deeper/x',
      ),
    ).toEqual(first);
    expect(
      availableFor(
        { affected: [{ ecosystem_specific: [wide] }] },
        '/affected/0/ecosystem_specific/0/x',
      ),
    ).toEqual(first);
  });
});

describe('pageValue', () => {
  it('fails a field page that cannot fit one deferred entry', () => {
    expect(() =>
      pageValue([{ id: 'OSV-TEST' }], { path: '/results', offset: 0 }, () => RESPONSE_BYTES + 1),
    ).toThrow(
      expect.objectContaining({
        message: 'The child path is too long to retrieve. Select a shorter parent path.',
        data: expect.objectContaining({ reason: 'invalid_page_path' }),
      }),
    );
  });
});

describe('compact advisory preview rows (#70)', () => {
  const meta = { advisoryListComplete: true, truncated: false };
  const ansiTerm = { id: 'RUSTSEC-2021-0139', aliases: [], severityLabel: null, fixedVersions: [] };
  const typemapGhsa = {
    id: 'GHSA-vfv3-9w6v-23jp',
    aliases: ['RUSTSEC-2019-0039'],
    severityLabel: 'CRITICAL',
    fixedVersions: ['1.0.1'],
  };
  const previewText = (vulns: unknown[]) =>
    renderRetrieval({ preview: { vulns, ...meta } })[0]?.text;

  it('keeps rows without informational byte-identical, with and without upstream', () => {
    expect(previewText([ansiTerm, typemapGhsa])).toBe(
      '### preview\n<advisory_text>\n{"advisoryListComplete":true,"truncated":false}\nAdvisories: id | aliases | severityLabel | fixedVersions\n["RUSTSEC-2021-0139",[],null,[]]\n["GHSA-vfv3-9w6v-23jp",["RUSTSEC-2019-0039"],"CRITICAL",["1.0.1"]]\n</advisory_text>',
    );
    expect(previewText([ansiTerm, { ...typemapGhsa, upstream: ['CVE-2026-0001'] }])).toBe(
      '### preview\n<advisory_text>\n{"advisoryListComplete":true,"truncated":false}\nAdvisories: id | aliases | severityLabel | fixedVersions | upstream (when present)\n\n```json\n[["RUSTSEC-2021-0139",[],null,[]],["GHSA-vfv3-9w6v-23jp",["RUSTSEC-2019-0039"],"CRITICAL",["1.0.1"],["CVE-2026-0001"]]]\n```\n</advisory_text>',
    );
  });

  it('gives every row an informational slot, null when absent, once any row carries one', () => {
    const informational = { ...ansiTerm, informational: 'unmaintained' };
    expect(previewText([informational, typemapGhsa])).toBe(
      '### preview\n<advisory_text>\n{"advisoryListComplete":true,"truncated":false}\nAdvisories: id | aliases | severityLabel | fixedVersions | informational\n["RUSTSEC-2021-0139",[],null,[],"unmaintained"]\n["GHSA-vfv3-9w6v-23jp",["RUSTSEC-2019-0039"],"CRITICAL",["1.0.1"],null]\n</advisory_text>',
    );
  });

  it('keeps the informational slot ahead of the trailing upstream slot', () => {
    const rows = [
      { ...ansiTerm, informational: 'unmaintained' },
      { ...typemapGhsa, upstream: ['CVE-2026-0001'] },
      {
        ...ansiTerm,
        id: 'RUSTSEC-2020-0145',
        informational: 'unsound',
        upstream: ['CVE-2026-0002'],
      },
    ];
    expect(previewText(rows)).toBe(
      '### preview\n<advisory_text>\n{"advisoryListComplete":true,"truncated":false}\nAdvisories: id | aliases | severityLabel | fixedVersions | informational | upstream (when present)\n\n```json\n[["RUSTSEC-2021-0139",[],null,[],"unmaintained"],["GHSA-vfv3-9w6v-23jp",["RUSTSEC-2019-0039"],"CRITICAL",["1.0.1"],null,["CVE-2026-0001"]],["RUSTSEC-2020-0145",[],null,[],"unsound",["CVE-2026-0002"]]]\n```\n</advisory_text>',
    );
  });

  it('adds a positional knownExploited column after optional informational and ahead of optional upstream (#99)', () => {
    const kev = [{ cveId: 'CVE-2021-44228', dateAdded: '2021-12-10' }];
    expect(previewText([{ ...typemapGhsa, knownExploited: kev }, ansiTerm])).toBe(
      '### preview\n<advisory_text>\n{"advisoryListComplete":true,"truncated":false}\nAdvisories: id | aliases | severityLabel | fixedVersions | knownExploited\n["GHSA-vfv3-9w6v-23jp",["RUSTSEC-2019-0039"],"CRITICAL",["1.0.1"],[{"cveId":"CVE-2021-44228","dateAdded":"2021-12-10"}]]\n["RUSTSEC-2021-0139",[],null,[],null]\n</advisory_text>',
    );

    const combined = [
      { ...ansiTerm, informational: 'unmaintained' },
      { ...typemapGhsa, knownExploited: kev, upstream: ['CVE-2021-44228'] },
    ];
    expect(previewText(combined)).toBe(
      '### preview\n<advisory_text>\n{"advisoryListComplete":true,"truncated":false}\nAdvisories: id | aliases | severityLabel | fixedVersions | informational | knownExploited | upstream (when present)\n\n```json\n[["RUSTSEC-2021-0139",[],null,[],"unmaintained",null],["GHSA-vfv3-9w6v-23jp",["RUSTSEC-2019-0039"],"CRITICAL",["1.0.1"],null,[{"cveId":"CVE-2021-44228","dateAdded":"2021-12-10"}],["CVE-2021-44228"]]]\n```\n</advisory_text>',
    );
  });
});

describe('pageRows retained support (#99)', () => {
  it('merges and measures static and per-included-row retained fields within RESPONSE_BYTES', async () => {
    const staticPage = await pageRows(
      2,
      { path: '/results', offset: 0 },
      '0'.repeat(64),
      async (i) => ({ id: i }),
      measure,
      () => false,
      { knownExploitedCatalogUnavailable: true },
    );
    expect(staticPage).toMatchObject({
      knownExploitedCatalogUnavailable: true,
      page: { path: '/results', offset: 0, total: 2, nextOffset: null },
    });

    // Dynamic retained callback drops an unavailable flag if the triggering row is popped on overflow
    const unavailableFlags: boolean[] = [];
    const dynMeasure = wireMeasure((v) => [
      ...renderRetrieval(v),
      ...(v.knownExploitedCatalogUnavailable ? [{ type: 'text', text: 'UNAVAILABLE' }] : []),
    ]);
    const dynPage = await pageRows(
      2,
      { path: '/results', offset: 0 },
      '0'.repeat(64),
      async (i) => {
        unavailableFlags.push(i === 1);
        return { id: i, pad: i === 0 ? 'a'.repeat(11_400) : 'b'.repeat(20_000) };
      },
      dynMeasure,
      () => false,
      (includedCount) =>
        unavailableFlags.slice(0, includedCount).some(Boolean)
          ? { knownExploitedCatalogUnavailable: true }
          : {},
    );
    expect(dynMeasure(dynPage)).toBeLessThanOrEqual(RESPONSE_BYTES);
    expect(dynPage.page?.entries?.length).toBeGreaterThanOrEqual(1);
  });
});

describe('boundResponse', () => {
  it('returns a fitting response unchanged', () => {
    const full = { id: 'OSV-TEST', details: 'Complete details.' };
    expect(boundResponse(full, measure, { id: full.id })).toBe(full);
  });

  it('retains complete top-level fields and omits source collections without a preview', () => {
    const summary = { totalPackages: 1 };
    const result = boundResponse({ results: ['x'.repeat(30000)], summary }, measure, undefined, {
      summary,
    });
    expect(result.summary).toEqual({ totalPackages: 1 });
    expect(RetrievalOutput.parse(result).overflow).toMatchObject({
      complete: ['summary'],
      omitted: [{ path: '/results', type: 'array', total: 1 }],
      page: { path: '', offset: 0 },
    });
  });

  it('classifies complete preview values without treating helper fields or projections as complete', () => {
    const source = {
      vulns: [{ id: 'OSV-TEST', details: 'x'.repeat(30000) }],
      truncated: false,
      queryMeta: { package: 'example', vulnCount: 1 },
    };
    const preview = {
      vulns: [{ id: 'OSV-TEST' }],
      truncated: false,
      queryMeta: { vulnCount: 1, package: 'example' },
      advisoryListComplete: true,
    };
    const result = RetrievalOutput.parse(boundResponse(source, measure, preview));
    expect(result.preview).toEqual(preview);
    expect(result.overflow).toMatchObject({
      complete: ['truncated', 'queryMeta'],
      omitted: [{ path: '/vulns', type: 'array', total: 1 }],
      page: { path: '', offset: 0 },
    });
    const content = renderRetrieval(result)
      .map((block) => block.text)
      .join('\n');
    expect(content).toContain('"complete":["truncated","queryMeta"]');
    expect(content).toContain('"omitted":[{"path":"/vulns","type":"array","total":1}]');
    expect(measure(result)).toBeLessThanOrEqual(RESPONSE_BYTES);
  });

  it('keeps partial objects and arrays omitted with their original totals', () => {
    const source = { array: [1, 2], object: { a: 1, b: 2 }, details: 'x'.repeat(30000) };
    const result = RetrievalOutput.parse(
      boundResponse(source, measure, { array: [1], object: { a: 1 } }),
    );
    expect(result.overflow).toMatchObject({
      complete: [],
      omitted: [
        { path: '/array', type: 'array', total: 2 },
        { path: '/object', type: 'object', total: 2 },
        { path: '/details', type: 'string', total: 30000 },
      ],
    });
  });

  it('recognizes full advisory preview arrays and nulls without changing retained names', () => {
    const source = {
      id: 'OSV-TEST',
      summary: 'Advisory summary',
      aliases: ['CVE-2026-1234'],
      severityLabel: null,
      details: 'x'.repeat(30000),
    };
    const preview = {
      id: 'OSV-TEST',
      summary: 'Advisory summary',
      aliases: ['CVE-2026-1234'],
      severityLabel: null,
    };
    const result = RetrievalOutput.parse(boundResponse(source, measure, preview));
    expect(result.overflow).toMatchObject({
      complete: ['id', 'summary', 'aliases', 'severityLabel'],
      omitted: [{ path: '/details', type: 'string', total: 30000 }],
    });
    expect(result.preview).toEqual(preview);
  });

  it('restores all preview-only values to omitted when the preview cannot fit', () => {
    const source = { id: 'OSV-TEST', summary: 'x'.repeat(30000), aliases: ['CVE-2026-1234'] };
    const result = RetrievalOutput.parse(boundResponse(source, measure, { ...source }));
    expect(result.preview).toBeUndefined();
    expect(result.overflow).toMatchObject({
      complete: [],
      omitted: [
        { path: '/id', type: 'string', total: 8 },
        { path: '/summary', type: 'string', total: 30000 },
        { path: '/aliases', type: 'array', total: 1 },
      ],
    });
    expect(measure(result)).toBeLessThanOrEqual(RESPONSE_BYTES);
  });

  it('measures completeness metadata with a near-ceiling surviving preview', () => {
    const source = { summary: 'x'.repeat(11500), details: 'y'.repeat(30000) };
    const result = RetrievalOutput.parse(
      boundResponse(source, measure, { summary: source.summary }),
    );
    expect(result.preview).toEqual({ summary: source.summary });
    expect(result.overflow).toMatchObject({
      complete: ['summary'],
      omitted: [{ path: '/details', type: 'string', total: 30000 }],
    });
    expect(measure(result)).toBeLessThanOrEqual(RESPONSE_BYTES);
  });
});
