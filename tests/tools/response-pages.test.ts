/**
 * @fileoverview Completeness and size accounting for shared overflow responses.
 * @module tests/tools/response-pages.test
 */
import { McpError } from '@cyanheads/mcp-ts-core/errors';
import { describe, expect, it, vi } from 'vitest';
import {
  boundResponse,
  nodeRevision,
  PageInput,
  pageNode,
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

  it('defaults offset to 0 and rejects malformed non-64-hex revision values at every offset', () => {
    expect(PageInput.parse({ path: '/vulns' })).toEqual({ path: '/vulns', offset: 0 });
    for (const offset of [undefined, 0, 1]) {
      for (const revision of ['not-hex', '0'.repeat(63), '0'.repeat(65), 'A'.repeat(64)]) {
        const parsed = PageInput.safeParse({
          path: '/vulns',
          ...(offset === undefined ? {} : { offset }),
          revision,
        });
        expect(parsed.success).toBe(false);
      }
    }
  });

  it('accepts a matching revision at offset > 0 and rejects a mismatched revision at offset > 0 including past end', () => {
    const items = ['a', 'b', 'c'];
    const currentRevision = nodeRevision(items);
    const staleRevision = 'f'.repeat(64);
    expect(currentRevision).not.toBe(staleRevision);

    const continued = pageValue(
      items,
      { path: '/items', offset: 1, revision: currentRevision },
      measure,
    );
    expect(continued.page).toMatchObject({
      path: '/items',
      offset: 1,
      total: 3,
      nextOffset: null,
      revision: currentRevision,
      entries: [
        { key: '1', value: 'b' },
        { key: '2', value: 'c' },
      ],
    });

    const pastEndMatch = pageValue(
      items,
      { path: '/items', offset: 10, revision: currentRevision },
      measure,
    );
    expect(pastEndMatch.page).toMatchObject({
      offset: 10,
      total: 3,
      nextOffset: null,
      entries: [],
      revision: currentRevision,
    });

    for (const offset of [1, 10]) {
      expect(() =>
        pageValue(items, { path: '/items', offset, revision: staleRevision }, measure),
      ).toThrow(
        expect.objectContaining({
          data: expect.objectContaining({ reason: 'stale_page_revision' }),
        }),
      );
    }

    const text = 'abcdef';
    const textRevision = nodeRevision(text);
    const textContinued = pageValue(
      text,
      { path: '/summary', offset: 2, revision: textRevision },
      measure,
    );
    expect(textContinued.page).toMatchObject({
      type: 'string',
      offset: 2,
      text: 'cdef',
      nextOffset: null,
      revision: textRevision,
    });
    expect(() =>
      pageValue(text, { path: '/summary', offset: 2, revision: staleRevision }, measure),
    ).toThrow(
      expect.objectContaining({
        data: expect.objectContaining({ reason: 'stale_page_revision' }),
      }),
    );
  });

  it('ignores a mismatched schema-valid revision at offset 0 across nested paths and boundaries (#113)', () => {
    const hugeDetails = '🧬'.repeat(12_000);
    const root = {
      items: [{ id: 'OSV-1', details: hugeDetails }],
      emptyArray: [] as unknown[],
      emptyObject: {},
      emptyString: '',
      count: 42,
    };
    const staleRevision = '0'.repeat(64);

    // Nested hierarchy walk: each child call passes its parent's revision at offset 0 (explicit and omitted).
    const itemsPage = pageNode(
      root,
      PageInput.parse({ path: '/items', revision: staleRevision }),
      measure,
    );
    const itemsRev = itemsPage.page!.revision;
    expect(itemsRev).toBe(nodeRevision(root.items));
    expect(itemsRev).not.toBe(staleRevision);
    expect(itemsPage.page!.entries?.[0]?.deferred?.path).toBe('/items/0');
    expect(
      renderRetrieval(itemsPage)
        .map((b) => b.text)
        .join('\n'),
    ).toContain(itemsRev);

    const item0Page = pageNode(root, { path: '/items/0', offset: 0, revision: itemsRev }, measure);
    const item0Rev = item0Page.page!.revision;
    expect(item0Rev).toBe(nodeRevision(root.items[0]));
    expect(item0Rev).not.toBe(itemsRev);
    expect(item0Page.page!.entries?.find((e) => e.key === 'details')?.deferred?.path).toBe(
      '/items/0/details',
    );
    expect(
      renderRetrieval(item0Page)
        .map((b) => b.text)
        .join('\n'),
    ).toContain(item0Rev);

    // Multi-page nested string: offset 0 tolerates parent's revision; continuation at nextOffset enforces child's revision.
    const detailsChunk0 = pageNode(
      root,
      PageInput.parse({ path: '/items/0/details', revision: item0Rev }),
      measure,
    );
    const detailsRev = detailsChunk0.page!.revision;
    expect(detailsRev).toBe(nodeRevision(hugeDetails));
    expect(detailsRev).not.toBe(item0Rev);
    expect(detailsChunk0.page!.offset).toBe(0);
    expect(detailsChunk0.page!.nextOffset).toBeGreaterThan(0);
    expect(
      renderRetrieval(detailsChunk0)
        .map((b) => b.text)
        .join('\n'),
    ).toContain(detailsRev);

    const nextOffset = detailsChunk0.page!.nextOffset!;
    expect(() =>
      pageNode(root, { path: '/items/0/details', offset: nextOffset, revision: item0Rev }, measure),
    ).toThrow(
      expect.objectContaining({
        data: expect.objectContaining({ reason: 'stale_page_revision' }),
      }),
    );

    const detailsChunk1 = pageNode(
      root,
      { path: '/items/0/details', offset: nextOffset, revision: detailsRev },
      measure,
    );
    expect(detailsChunk1.page!.offset).toBe(nextOffset);
    expect(detailsChunk1.page!.revision).toBe(detailsRev);
    expect(detailsChunk1.page!.text!.length).toBeGreaterThan(0);

    // Boundaries: empty array, empty object, empty string, and scalar at offset 0 with mismatched revision.
    for (const [path, expectedValue, expectedType, expectedTotal] of [
      ['/emptyArray', root.emptyArray, 'array', 0],
      ['/emptyObject', root.emptyObject, 'object', 0],
      ['/emptyString', root.emptyString, 'string', 0],
      ['/count', root.count, 'scalar', 1],
    ] as const) {
      for (const req of [
        PageInput.parse({ path, revision: staleRevision }),
        { path, offset: 0, revision: staleRevision },
      ]) {
        const res = pageNode(root, req, measure);
        const expectedRev = nodeRevision(expectedValue);
        expect(res.page).toMatchObject({
          path,
          type: expectedType,
          offset: 0,
          total: expectedTotal,
          nextOffset: null,
          revision: expectedRev,
        });
        expect(
          renderRetrieval(res)
            .map((b) => b.text)
            .join('\n'),
        ).toContain(expectedRev);
      }
    }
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

  it('rejects a mismatched revision at offset > 0 before invoking fetchRow and accepts a matching revision', async () => {
    const currentRevision = 'a'.repeat(64);
    const staleRevision = 'b'.repeat(64);
    const fetchRow = vi.fn(async (i: number) => ({ id: i }));

    for (const offset of [1, 5]) {
      await expect(
        pageRows(
          2,
          { path: '/results', offset, revision: staleRevision },
          currentRevision,
          fetchRow,
          measure,
          () => false,
        ),
      ).rejects.toMatchObject({
        data: expect.objectContaining({ reason: 'stale_page_revision' }),
      });
    }
    expect(fetchRow).not.toHaveBeenCalled();

    const continued = await pageRows(
      2,
      { path: '/results', offset: 1, revision: currentRevision },
      currentRevision,
      fetchRow,
      measure,
      () => false,
    );
    expect(fetchRow).toHaveBeenCalledTimes(1);
    expect(fetchRow).toHaveBeenCalledWith(1);
    expect(continued.page).toMatchObject({
      path: '/results',
      offset: 1,
      total: 2,
      nextOffset: null,
      revision: currentRevision,
      entries: [{ key: '1', value: { id: 1 } }],
    });
  });

  it('ignores a mismatched schema-valid revision at offset 0 across normal, empty, and overflow boundaries (#113)', async () => {
    const currentRevision = 'a'.repeat(64);
    const staleRevision = 'b'.repeat(64);

    for (const req of [
      PageInput.parse({ path: '/results', revision: staleRevision }),
      { path: '/results', offset: 0, revision: staleRevision },
    ]) {
      const fetchRow = vi.fn(async (i: number) => ({ id: i }));
      const res = await pageRows(2, req, currentRevision, fetchRow, measure, () => false);
      expect(fetchRow).toHaveBeenCalledTimes(2);
      expect(res.page).toMatchObject({
        path: '/results',
        offset: 0,
        total: 2,
        nextOffset: null,
        revision: currentRevision,
        entries: [
          { key: '0', value: { id: 0 } },
          { key: '1', value: { id: 1 } },
        ],
      });
      expect(
        renderRetrieval(res)
          .map((b) => b.text)
          .join('\n'),
      ).toContain(currentRevision);
    }

    // Empty collection at offset 0 with mismatched revision succeeds with zero fetchRow calls.
    const emptyFetch = vi.fn(async (i: number) => ({ id: i }));
    const emptyRes = await pageRows(
      0,
      { path: '/results', offset: 0, revision: staleRevision },
      currentRevision,
      emptyFetch,
      measure,
      () => false,
    );
    expect(emptyFetch).not.toHaveBeenCalled();
    expect(emptyRes.page).toMatchObject({
      offset: 0,
      total: 0,
      nextOffset: null,
      revision: currentRevision,
      entries: [],
    });

    // Cap/overflow boundary at offset 0 defers oversized row and returns current revision; nextOffset rejects stale revision before fetchRow.
    const overflowFetch = vi.fn(async (i: number) => ({ id: i, pad: 'x'.repeat(25_000) }));
    const capped = await pageRows(
      2,
      { path: '/results', offset: 0, revision: staleRevision },
      currentRevision,
      overflowFetch,
      measure,
      () => false,
    );
    expect(overflowFetch).toHaveBeenCalledTimes(1);
    expect(capped.page).toMatchObject({
      offset: 0,
      total: 2,
      nextOffset: 1,
      revision: currentRevision,
      entries: [{ key: '0', deferred: { path: '/results/0', type: 'object', total: 2 } }],
    });
    expect(
      renderRetrieval(capped)
        .map((b) => b.text)
        .join('\n'),
    ).toContain(currentRevision);

    overflowFetch.mockClear();
    await expect(
      pageRows(
        2,
        { path: '/results', offset: 1, revision: staleRevision },
        currentRevision,
        overflowFetch,
        measure,
        () => false,
      ),
    ).rejects.toMatchObject({
      data: expect.objectContaining({ reason: 'stale_page_revision' }),
    });
    expect(overflowFetch).not.toHaveBeenCalled();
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
