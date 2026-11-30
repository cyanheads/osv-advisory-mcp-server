/**
 * @fileoverview Local version matching for ecosystems OSV.dev cannot order: the saved live
 * GitHub Actions records, the OSV schema evaluation under SemVer 2.0, and its CPU bound.
 * @module tests/services/local-version-match.test
 */

import { describe, expect, it } from 'vitest';
import {
  matchVersionLocally,
  needsLocalVersionMatch,
} from '@/services/osv-api/local-version-match.js';
import type { RawOsvVulnerability } from '@/services/osv-api/types.js';
import { loadOsvRecord } from '../helpers/osv-fixtures.js';

const GHA = 'GitHub Actions';

/** The saved live advisories OSV returns for each action queried without a version. */
const ADVISORIES: Record<string, string[]> = {
  'tj-actions/changed-files': ['GHSA-mcph-m25j-8j63', 'GHSA-mrrh-fwg8-r2c3'],
  'actions/download-artifact': ['GHSA-cxww-7g56-2vh6'],
  'step-security/harden-runner': [
    'GHSA-46g3-37rh-v698',
    'GHSA-cpmj-h4f6-r6pq',
    'GHSA-g699-3x6g-wm3g',
    'GHSA-g85v-wf27-67xc',
    'GHSA-mxr3-8whj-j74r',
  ],
  'pypa/gh-action-pypi-publish': ['GHSA-5xjx-3w67-w9x9', 'GHSA-vxmw-7h4f-hqxh'],
  'reviewdog/action-setup': ['GHSA-qmg3-hpqr-gqvc'],
  'tmatens/compose-lint': [
    'GHSA-6f4g-xm8v-pgv6',
    'GHSA-6wcv-rj3c-mhv3',
    'GHSA-88f4-frh5-gmcr',
    'GHSA-jf3h-8jvx-vcrg',
    'GHSA-rm8w-w798-g545',
    'GHSA-whr6-fgpq-fpv9',
    'GHSA-xcf7-88g6-7xr8',
  ],
};

function match(name: string, version: string, records: RawOsvVulnerability[], complete = true) {
  const result = matchVersionLocally(records, { name, ecosystem: GHA }, version, complete);
  return {
    ids: result.records.map(({ id }) => id).sort(),
    versionOrderingUnavailable: result.versionOrderingUnavailable,
  };
}

/** One advisory for owner/action: an optional ECOSYSTEM range of `events`, plus `fields`. */
function advisory(
  events: Array<Record<string, string>> | undefined,
  fields: Record<string, unknown> = {},
): RawOsvVulnerability {
  return {
    id: 'GHSA-local',
    affected: [
      {
        package: { name: 'owner/action', ecosystem: GHA },
        ...(events === undefined ? {} : { ranges: [{ type: 'ECOSYSTEM', events }] }),
        ...fields,
      },
    ],
  };
}

const covers = (events: Array<Record<string, string>>, version: string) =>
  match('owner/action', version, [advisory(events)]);

describe('needsLocalVersionMatch', () => {
  it('selects GitHub Actions only, with no suffix', () => {
    expect(
      ['GitHub Actions', 'GitHub Actions:x', 'npm', 'GIT'].map(needsLocalVersionMatch),
    ).toEqual([true, false, false, false]);
  });
});

describe('matchVersionLocally over saved live GitHub Actions advisories', () => {
  it.each([
    ['tj-actions/changed-files', '45.0.7', ['GHSA-mrrh-fwg8-r2c3'], false],
    ['tj-actions/changed-files', 'v45.0.7', ['GHSA-mrrh-fwg8-r2c3'], false],
    ['tj-actions/changed-files', '40.2.3', ['GHSA-mcph-m25j-8j63', 'GHSA-mrrh-fwg8-r2c3'], false],
    ['tj-actions/changed-files', '46.0.1', [], false],
    ['actions/download-artifact', 'v4.1.0', ['GHSA-cxww-7g56-2vh6'], false],
    ['actions/download-artifact', '4.1.0-beta.1', ['GHSA-cxww-7g56-2vh6'], false],
    ['actions/download-artifact', '4.0.0-rc.1', [], false],
    ['actions/download-artifact', '4.1.3', [], false],
    ['actions/download-artifact', 'v4', [], true],
    ['actions/download-artifact', 'v4.1', [], true],
    ['actions/download-artifact', 'fa0a91b85d4f404e444e00e005971372dc801d16', [], true],
    ['actions/download-artifact', 'main', [], true],
    [
      'step-security/harden-runner',
      '2.10.1',
      [
        'GHSA-46g3-37rh-v698',
        'GHSA-cpmj-h4f6-r6pq',
        'GHSA-g699-3x6g-wm3g',
        'GHSA-g85v-wf27-67xc',
        'GHSA-mxr3-8whj-j74r',
      ],
      false,
    ],
    ['pypa/gh-action-pypi-publish', '1.0.0', ['GHSA-5xjx-3w67-w9x9', 'GHSA-vxmw-7h4f-hqxh'], false],
    ['pypa/gh-action-pypi-publish', 'v1.14.2', ['GHSA-5xjx-3w67-w9x9'], false],
    ['pypa/gh-action-pypi-publish', '1.14.3', [], false],
    ['pypa/gh-action-pypi-publish', 'v1.0.0a0', ['GHSA-5xjx-3w67-w9x9'], true],
    // GHSA-qmg3 lists versions ["1"] and carries no range, so no advisory is left undecided.
    ['reviewdog/action-setup', '1', ['GHSA-qmg3-hpqr-gqvc'], false],
    ['reviewdog/action-setup', 'v1', ['GHSA-qmg3-hpqr-gqvc'], false],
    ['reviewdog/action-setup', '1.0.0', [], false],
    [
      'tmatens/compose-lint',
      '0.30.0',
      [
        'GHSA-6f4g-xm8v-pgv6',
        'GHSA-6wcv-rj3c-mhv3',
        'GHSA-88f4-frh5-gmcr',
        'GHSA-jf3h-8jvx-vcrg',
        'GHSA-xcf7-88g6-7xr8',
      ],
      false,
    ],
  ] as const)('%s @ %s → %j, ordering unavailable %s', (name, version, ids, unavailable) => {
    const records = (ADVISORIES[name] ?? []).map(loadOsvRecord);
    expect(match(name, version, records)).toEqual({
      ids: [...ids],
      versionOrderingUnavailable: unavailable,
    });
  });
});

describe('matchVersionLocally range evaluation', () => {
  it.each([
    ['1.0.0-alpha', '1.0.0-alpha.1'],
    ['1.0.0-alpha.1', '1.0.0-alpha.beta'],
    ['1.0.0-alpha.beta', '1.0.0-beta'],
    ['1.0.0-beta', '1.0.0-beta.2'],
    ['1.0.0-beta.2', '1.0.0-beta.11'],
    ['1.0.0-beta.11', '1.0.0-rc.1'],
    ['1.0.0-rc.1', '1.0.0'],
    ['1.0.0-1', '1.0.0-alpha'],
    ['1.9.9', '1.10.0'],
    ['18446744073709551616.0.0', '18446744073709551617.0.0'],
  ])('orders %s below %s under SemVer 2.0 precedence', (lower, upper) => {
    const events = [{ introduced: lower }, { fixed: upper }];
    expect(covers(events, lower).ids).toEqual(['GHSA-local']);
    expect(covers(events, upper).ids).toEqual([]);
  });

  it.each([
    ['pads a major-only fixed event', [{ introduced: '0' }, { fixed: '41' }], '40.99.99', true],
    ['pads a major-only fixed event', [{ introduced: '0' }, { fixed: '41' }], '41.0.0', false],
    ['drops a leading v on events', [{ introduced: 'v2.0' }, { fixed: 'v3' }], '2.5.0', true],
    ['drops a leading v on events', [{ introduced: 'v2.0' }, { fixed: 'v3' }], '1.9.0', false],
    ['drops a leading v on the version', [{ introduced: '2.0.0' }], 'v2.0.0', true],
    [
      'sorts introduced 0 below prereleases',
      [{ introduced: '0' }, { fixed: '1' }],
      '0.0.0-0',
      true,
    ],
    [
      'includes last_affected',
      [{ introduced: '1.0.0' }, { last_affected: '1.2.3' }],
      '1.2.3',
      true,
    ],
    [
      'stops after last_affected',
      [{ introduced: '1.0.0' }, { last_affected: '1.2.3' }],
      '1.2.4-rc.1',
      false,
    ],
    ['stays below a limit', [{ introduced: '0' }, { limit: '2.0.0' }], '1.9.9', true],
    ['stops at a limit', [{ introduced: '0' }, { limit: '2.0.0' }], '2.0.0', false],
    [
      'takes any of several limits',
      [{ introduced: '0' }, { limit: '2' }, { limit: '5' }],
      '4.0.0',
      true,
    ],
    ['reads a * limit as unbounded', [{ introduced: '0' }, { limit: '*' }], '99.0.0', true],
    [
      'ignores build metadata',
      [{ introduced: '0' }, { last_affected: '1.0.0' }],
      '1.0.0+b.5',
      true,
    ],
    ['ignores build metadata', [{ introduced: '0' }, { fixed: '1.0.0+b.1' }], '1.0.0+b.9', false],
    [
      'compares leading zeros numerically',
      [{ introduced: '0' }, { fixed: '1.2.3' }],
      '01.02.03',
      false,
    ],
    [
      'reads an equal introduced and fixed as fixed',
      [{ introduced: '1.0.0' }, { fixed: '1.0.0' }],
      '1.0.0',
      false,
    ],
  ])('%s (%j at %s → %s)', (_rule, events, version, affected) => {
    expect(covers(events, version)).toEqual({
      ids: affected ? ['GHSA-local'] : [],
      versionOrderingUnavailable: false,
    });
  });

  it('evaluates every interval of an unsorted multi-interval range', () => {
    const events = [{ fixed: '3' }, { introduced: '2' }, { fixed: '1' }, { introduced: '0' }];
    const affected = ['0.5.0', '1.5.0', '2.5.0', '3.0.0'].map(
      (version) => covers(events, version).ids.length > 0,
    );
    expect(affected).toEqual([true, false, true, false]);
  });

  it('evaluates SEMVER ranges and skips GIT ranges', () => {
    const ranged = (type: string) =>
      advisory(undefined, {
        ranges: [{ type, events: [{ introduced: '0' }, { fixed: '2.0.0' }] }],
      });
    expect(match('owner/action', '1.0.0', [ranged('SEMVER')]).ids).toEqual(['GHSA-local']);
    expect(match('owner/action', '1.0.0', [ranged('GIT')])).toEqual({
      ids: [],
      versionOrderingUnavailable: false,
    });
  });

  it.each([
    ['an unparseable bound', [{ introduced: '0' }, { fixed: '4.x' }]],
    ['a fourth numeric component', [{ introduced: '1.2.3.4' }]],
    ['an empty bound', [{ introduced: '' }]],
  ])('reports ordering unavailable for %s', (_case, events) => {
    expect(covers(events, '1.0.0')).toEqual({ ids: [], versionOrderingUnavailable: true });
    const listed = advisory(events, { versions: ['1.0.0'] });
    expect(match('owner/action', '1.0.0', [listed])).toEqual({
      ids: ['GHSA-local'],
      versionOrderingUnavailable: true,
    });
  });
});

describe('matchVersionLocally explicit versions and scope', () => {
  it.each([
    [['v1.0.0'], '1.0.0', true, false],
    [['1.0.0'], 'v1.0.0', true, false],
    [['1'], 'v1', true, false],
    [['v1.0.0'], '1.0', false, false],
    [['1'], '1.0.0', false, false],
    // OSV.dev's own fuzzy versions match, which answered these pins before local matching.
    [['1'], 'V1', true, false],
    [['1'], 'release/v1', true, false],
    [['1'], 'release-1', true, false],
    [['1'], '1.', true, false],
    [['v0.30.0'], '0_30_0', true, false],
    [['v1.0.0a0'], '1.0.0.0', true, false],
    [['rc1'], 'arc1', false, false],
  ])(
    'matches listed %j at %s → %s, ordering unavailable %s',
    (versions, version, hit, unavailable) => {
      expect(match('owner/action', version, [advisory(undefined, { versions })])).toEqual({
        ids: hit ? ['GHSA-local'] : [],
        versionOrderingUnavailable: unavailable,
      });
    },
  );

  it('reads only the queried package’s entries', () => {
    const other: RawOsvVulnerability = {
      id: 'GHSA-other',
      affected: [
        {
          package: { name: 'other/action', ecosystem: GHA },
          versions: ['1.0.0'],
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: 'x' }] }],
        },
        {
          package: { name: 'owner/action', ecosystem: 'PyPI' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
        },
      ],
    };
    for (const version of ['1.0.0', 'v4'])
      expect(match('owner/action', version, [other])).toEqual({
        ids: [],
        versionOrderingUnavailable: false,
      });
  });

  it.each([
    ['an ECOSYSTEM range', 'ECOSYSTEM', true],
    ['a SEMVER range', 'SEMVER', true],
    ['only a GIT range', 'GIT', false],
  ])('flags an unordered version against an entry with %s → %s', (_case, type, unavailable) => {
    const ranged = advisory(undefined, {
      versions: ['v4'],
      ranges: [{ type, events: [{ introduced: '0' }, { fixed: '9.0.0' }] }],
    });
    expect(match('owner/action', 'v4', [ranged])).toEqual({
      ids: ['GHSA-local'],
      versionOrderingUnavailable: unavailable,
    });
  });

  it('reads sparse records as covering nothing', () => {
    const sparse: RawOsvVulnerability[] = [
      { id: 'GHSA-no-affected' },
      advisory(undefined),
      advisory(undefined, { ranges: [{ type: 'ECOSYSTEM' }] }),
      advisory([{}]),
    ];
    expect(match('owner/action', '1.0.0', sparse)).toEqual({
      ids: [],
      versionOrderingUnavailable: false,
    });
  });

  it.each([
    [true, false],
    [false, true],
  ])(
    'flags an unordered version without advisories only when the lookup is incomplete (complete %s)',
    (complete, unavailable) => {
      expect(match('owner/action', 'v4', [], complete)).toEqual({
        ids: [],
        versionOrderingUnavailable: unavailable,
      });
      expect(match('owner/action', '4.0.0', [], complete).versionOrderingUnavailable).toBe(false);
    },
  );
});

describe('matchVersionLocally CPU bound on caller-sized versions', () => {
  const records = [
    advisory(
      [
        { introduced: '0' },
        { fixed: '1.0.0-a.1' },
        { introduced: '2' },
        { last_affected: '3.0.0' },
      ],
      { versions: ['v1.0.0', '1.2.3-rc.1', '1'] },
    ),
    advisory(undefined, {
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { limit: '9.0.0-z' }] }],
    }),
  ];
  const cpuPerCall = (run: () => void, calls: number) => {
    const start = process.threadCpuUsage();
    for (let i = 0; i < calls; i++) run();
    const { user, system } = process.threadCpuUsage(start);
    return (user + system) / calls;
  };

  it.each([
    ['a long major component', (size: number) => `${'1'.repeat(size)}.0.0`],
    ['leading zeros', (size: number) => `${'0'.repeat(size)}1.0.0`],
    ['a long numeric prerelease', (size: number) => `1.0.0-${'1'.repeat(size)}`],
    ['many prerelease identifiers', (size: number) => `1.0.0-${'a.'.repeat(size / 2)}a`],
    ['build metadata', (size: number) => `1.0.0+${'b.'.repeat(size / 2)}b`],
    ['one long line ending in a break', (size: number) => `${'§1 x'.repeat(size / 4)}\ny`],
    ['breaks throughout', (size: number) => '  \r\n'.repeat(size / 4)],
  ])(
    'stays linear for %s across 5k to 320k characters',
    (_shape, build) => {
      const run = (size: number) => {
        const version = build(size);
        return () => {
          matchVersionLocally(records, { name: 'owner/action', ecosystem: GHA }, version, true);
        };
      };
      const base = run(5_000);
      for (const size of [10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
        const sample = run(size);
        const calls = Math.max(1, (32 * 5_000) / size);
        let leastGrowth = Number.POSITIVE_INFINITY;
        let leastCpu = Number.POSITIVE_INFINITY;
        for (let trial = 0; trial < 5; trial++) {
          const baseline = cpuPerCall(base, 32);
          const cpu = cpuPerCall(sample, calls);
          leastGrowth = Math.min(leastGrowth, cpu / baseline);
          leastCpu = Math.min(leastCpu, cpu);
        }
        expect(leastGrowth).toBeLessThan(4 * (size / 5_000));
        expect(leastCpu).toBeLessThan(50_000);
      }
    },
    0,
  );
});
