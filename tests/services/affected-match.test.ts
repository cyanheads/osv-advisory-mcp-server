/**
 * @fileoverview Tests for the affected-entry matcher — which OSV `affected[]` entries
 * belong to a queried package, mirroring how OSV.dev indexes entries for /v1/query.
 * @module tests/services/affected-match.test
 */

import { describe, expect, it } from 'vitest';
import { matchesAffectedEntry, matchesQueriedPackage } from '@/services/osv-api/affected-match.js';
import { canonicalGitRepo } from '@/services/osv-api/git-url.js';
import type { RawOsvAffected } from '@/services/osv-api/types.js';
import { ubuntuQueryEcosystem } from '@/services/osv-api/ubuntu-source-resolution.js';
import { loadOsvRecord } from '../helpers/osv-fixtures.js';

describe('matchesQueriedPackage', () => {
  it('matches an identical name and ecosystem', () => {
    expect(
      matchesQueriedPackage(
        { name: 'lodash', ecosystem: 'npm' },
        { name: 'lodash', ecosystem: 'npm' },
      ),
    ).toBe(true);
  });

  it('rejects another package in the same ecosystem', () => {
    expect(
      matchesQueriedPackage(
        { name: 'gzip', ecosystem: 'Ubuntu:22.04:LTS' },
        { name: 'xz-utils', ecosystem: 'Ubuntu:22.04:LTS' },
      ),
    ).toBe(false);
  });

  it.each([
    ['Debian', 'Debian:12', true],
    ['Debian', 'Debian:13', true],
    ['Debian:12', 'Debian:13', false],
    ['Debian:12', 'Debian', false],
    ['Ubuntu:22.04', 'Ubuntu:22.04:LTS', true],
    ['Ubuntu:22.04:LTS', 'Ubuntu:22.04:LTS', true],
    ['Ubuntu', 'Ubuntu:22.04:LTS', true],
    ['Ubuntu:18.04', 'Ubuntu:Pro:18.04:LTS', true],
    ['Ubuntu:Pro:18.04', 'Ubuntu:Pro:18.04:LTS', true],
    ['Ubuntu:Pro:18.04:LTS', 'Ubuntu:18.04:LTS', true],
    ['Ubuntu:Pro:20.04:LTS', 'Ubuntu:20.04:LTS', true],
    ['Ubuntu:Pro:20.04:LTS', 'Ubuntu:Pro:20.04:LTS', true],
    ['Ubuntu:Pro:20.04:LTS', 'Ubuntu:20.04', true],
    ['Ubuntu:Pro:22.04:LTS', 'Ubuntu:22.04:LTS', true],
    ['Ubuntu:Pro:24.04:LTS', 'Ubuntu:24.04:LTS', true],
    ['Ubuntu:Pro:25.10', 'Ubuntu:25.10', true],
    ['Ubuntu:Pro:25.10', 'Ubuntu:Pro:25.10', true],
    ['Ubuntu:Pro:12.04:LTS', 'Ubuntu:12.04:LTS', true],
    // Named Ubuntu variants and other releases stay isolated from plain Ubuntu:Pro (#111).
    ['Ubuntu:Pro:20.04:LTS', 'Ubuntu:Pro:FIPS:20.04:LTS', false],
    ['Ubuntu:Pro:20.04:LTS', 'Ubuntu:Pro:FIPS-updates:20.04:LTS', false],
    ['Ubuntu:Pro:22.04:LTS', 'Ubuntu:Pro:FIPS-preview:22.04:LTS', false],
    ['Ubuntu:Pro:22.04:LTS', 'Ubuntu:Pro:Realtime:22.04:LTS', false],
    ['Ubuntu:Pro:22.04:LTS', 'Ubuntu:Nvidia-BlueField:22.04:LTS', false],
    ['Ubuntu:Pro:20.04:LTS', 'Ubuntu:22.04:LTS', false],
    ['Ubuntu:Pro:20.04:LTS', 'Ubuntu:Pro:22.04:LTS', false],
    // Non-Pro Ubuntu:<MM.YY>:LTS stays isolated from Ubuntu:Pro:<MM.YY>:LTS (#111).
    ['Ubuntu:20.04:LTS', 'Ubuntu:Pro:20.04:LTS', false],
    ['Ubuntu:22.04:LTS', 'Ubuntu:Pro:22.04:LTS', false],
    // Named variants keep exact matching only.
    ['Ubuntu:Pro:FIPS:20.04:LTS', 'Ubuntu:20.04:LTS', false],
    ['Ubuntu:Pro:FIPS:20.04:LTS', 'Ubuntu:Pro:20.04:LTS', false],
    ['Ubuntu:Pro:FIPS:20.04:LTS', 'Ubuntu:Pro:FIPS:20.04:LTS', true],
    ['Ubuntu:Pro:FIPS:20.04:LTS', 'Ubuntu:Pro:FIPS-updates:20.04:LTS', false],
    ['Ubuntu:Pro:Realtime:22.04:LTS', 'Ubuntu:22.04:LTS', false],
    ['Ubuntu:Nvidia-BlueField:22.04:LTS', 'Ubuntu:22.04:LTS', false],
    ['Ubuntu:ESM:16.04', 'Ubuntu:16.04:LTS', false],
    ['Ubuntu:22.04', 'Ubuntu:Pro:14.04:LTS', false],
    ['Alpine', 'Alpine:v3.15', true],
    ['Alpine:v3.16', 'Alpine:v3.15', false],
    ['npm', 'PyPI', false],
  ])('queried ecosystem %s vs entry ecosystem %s → %s', (queried, entry, expected) => {
    expect(
      matchesQueriedPackage({ name: 'pkg', ecosystem: entry }, { name: 'pkg', ecosystem: queried }),
    ).toBe(expected);
  });

  it.each([
    ['PyYAML', 'pyyaml', 'PyPI', true],
    ['python_multipart', 'python-multipart', 'PyPI', true],
    ['Zope.Interface', 'zope-interface', 'PyPI', true],
    ['Django', 'django', 'Echo:PyPI', true],
    ['Lodash', 'lodash', 'npm', false],
    ['newtonsoft.json', 'Newtonsoft.Json', 'NuGet', true],
    ['CROSSBEAM_UTILS', 'crossbeam-utils', 'crates.io', true],
    ['crossbeam_utils', 'crossbeam-utils', 'crates.io', true],
    ['Éxample', 'éxample', 'NuGet', false],
    ['Éxample', 'éxample', 'crates.io', false],
    ['Zope.Interface', 'zope-interface', 'Red Hat Lightwell:PyPI', true],
    ['log4j_core', 'log4j-core', 'Maven', false],
  ])('queried name %s vs entry name %s in %s → %s', (queried, entry, ecosystem, expected) => {
    expect(matchesQueriedPackage({ name: entry, ecosystem }, { name: queried, ecosystem })).toBe(
      expected,
    );
  });

  it('never matches a package-less entry (characterization)', () => {
    expect(matchesQueriedPackage(undefined, { name: 'lodash', ecosystem: 'npm' })).toBe(false);
    expect(matchesQueriedPackage({}, { name: 'lodash', ecosystem: 'npm' })).toBe(false);
    expect(
      matchesQueriedPackage(undefined, { name: 'https://github.com/curl/curl', ecosystem: 'GIT' }),
    ).toBe(false);
  });
});

describe('ubuntuQueryEcosystem (#111)', () => {
  it.each([
    ['Ubuntu:Pro:14.04:LTS', 'Ubuntu:14.04'],
    ['Ubuntu:Pro:16.04:LTS', 'Ubuntu:16.04'],
    ['Ubuntu:Pro:18.04:LTS', 'Ubuntu:18.04'],
    ['Ubuntu:Pro:20.04:LTS', 'Ubuntu:20.04'],
    ['Ubuntu:Pro:22.04:LTS', 'Ubuntu:22.04'],
    ['Ubuntu:Pro:24.04:LTS', 'Ubuntu:24.04'],
    ['Ubuntu:Pro:25.10', 'Ubuntu:25.10'],
    ['Ubuntu:Pro:26.04:LTS', 'Ubuntu:26.04'],
    ['Ubuntu:Pro:12.04:LTS', 'Ubuntu:12.04'],
    ['Ubuntu:Pro:12.04', 'Ubuntu:12.04'],
    ['Ubuntu:Pro:6.06:LTS', 'Ubuntu:6.06'],
    ['Ubuntu:Pro:44.04', 'Ubuntu:44.04'],
    ['Ubuntu:Pro:44.04:LTS', 'Ubuntu:44.04'],
  ])('maps plain Ubuntu Pro key %s to wire ecosystem %s', (input, expected) => {
    expect(ubuntuQueryEcosystem(input)).toBe(expected);
  });

  it.each([
    'Ubuntu:Pro:FIPS:16.04:LTS',
    'Ubuntu:Pro:FIPS:20.04:LTS',
    'Ubuntu:Pro:FIPS-updates:22.04:LTS',
    'Ubuntu:Pro:FIPS-preview:22.04:LTS',
    'Ubuntu:Pro:Realtime:22.04:LTS',
    'Ubuntu:Nvidia-BlueField:22.04:LTS',
    'Ubuntu:Pro:Custom:22.04',
    'Ubuntu:Pro:Custom:22.04:LTS',
    'Ubuntu:ESM:16.04',
    'Ubuntu:20.04',
    'Ubuntu:20.04:LTS',
    'Ubuntu',
    'Debian:12',
    'npm',
  ])('keeps non-plain-Pro ecosystem %s unchanged', (ecosystem) => {
    expect(ubuntuQueryEcosystem(ecosystem)).toBe(ecosystem);
  });

  it('scopes real captured Ubuntu advisories (USN-6859-1, UBUNTU-CVE-2026-120667, LSN-0118-1)', () => {
    const usn = loadOsvRecord('USN-6859-1');
    const nobleMatches = (usn.affected ?? []).filter((entry) =>
      matchesAffectedEntry(entry, { name: 'openssh', ecosystem: 'Ubuntu:Pro:24.04:LTS' }),
    );
    expect(nobleMatches).toHaveLength(1);
    expect(nobleMatches[0]?.package?.ecosystem).toBe('Ubuntu:24.04:LTS');

    const cve = loadOsvRecord('UBUNTU-CVE-2026-120667');
    // FIPS and FIPS-updates openssl entries stay isolated from plain Ubuntu:Pro:20.04:LTS.
    const focalOpensslMatches = (cve.affected ?? []).filter((entry) =>
      matchesAffectedEntry(entry, { name: 'openssl', ecosystem: 'Ubuntu:Pro:20.04:LTS' }),
    );
    expect(focalOpensslMatches).toHaveLength(0);
    // Base Ubuntu:22.04:LTS edk2 entry matches plain Ubuntu:Pro:22.04:LTS.
    const jammyEdk2Matches = (cve.affected ?? []).filter((entry) =>
      matchesAffectedEntry(entry, { name: 'edk2', ecosystem: 'Ubuntu:Pro:22.04:LTS' }),
    );
    expect(jammyEdk2Matches).toHaveLength(1);
    expect(jammyEdk2Matches[0]?.package?.ecosystem).toBe('Ubuntu:22.04:LTS');

    const lsn = loadOsvRecord('LSN-0118-1');
    const questingLinuxMatches = (lsn.affected ?? []).filter((entry) =>
      matchesAffectedEntry(entry, { name: 'linux', ecosystem: 'Ubuntu:Pro:25.10' }),
    );
    expect(questingLinuxMatches).toHaveLength(1);
    expect(questingLinuxMatches[0]?.package?.ecosystem).toBe('Ubuntu:Pro:25.10');
  });
});

describe('canonicalGitRepo (#109)', () => {
  it.each([
    'https://github.com/curl/curl',
    'https://github.com/curl/curl.git',
    'https://github.com/curl/curl/',
    'https://github.com/curl/curl///',
    'https://github.com/curl/curl.git/',
    'https://github.com/curl/curl.git///',
    'http://github.com/curl/curl',
    'http://github.com/curl/curl.git',
    'git://github.com/curl/curl',
    'git://github.com/curl/curl.git',
    'ssh://github.com/curl/curl',
    'ssh://git@github.com/curl/curl.git',
    'https://user@github.com/curl/curl',
    'https://user:pass@github.com/curl/curl',
    'github.com/curl/curl',
    'github.com/curl/curl.git',
    'github.com/curl/curl/',
    'https://github.com/curl/curl?foo=bar#baz',
    'https://github.com/curl/curl.git?foo=bar#baz',
    'https://github.com/curl/curl/#baz?foo=bar',
    'HTTPS://GitHub.com/curl/curl',
    'https://github.com/curl/curl.GIT',
    'https://GitHub.com/curl/curl.Git/',
    'GitHub.com/curl/curl.GIT/',
  ])('normalizes live-OSV-equivalent URL %s to github.com/curl/curl', (url) => {
    expect(canonicalGitRepo(url)).toBe('github.com/curl/curl');
  });

  it('preserves explicit ports as distinct from portless URLs', () => {
    expect(canonicalGitRepo('https://github.com:443/curl/curl')).toBe('github.com:443/curl/curl');
    expect(canonicalGitRepo('http://github.com:80/curl/curl')).toBe('github.com:80/curl/curl');
    expect(canonicalGitRepo('https://github.com:443/curl/curl')).not.toBe(
      canonicalGitRepo('https://github.com/curl/curl'),
    );
    expect(canonicalGitRepo('http://github.com:80/curl/curl')).not.toBe(
      canonicalGitRepo('https://github.com/curl/curl'),
    );
  });

  it('strips at most one trailing .git and never strips a /.git segment', () => {
    expect(canonicalGitRepo('https://github.com/curl/curl.git.git')).toBe(
      'github.com/curl/curl.git',
    );
    expect(canonicalGitRepo('https://github.com/curl/curl.git.git')).not.toBe(
      canonicalGitRepo('https://github.com/curl/curl'),
    );
    expect(canonicalGitRepo('https://github.com/curl/curl/.git')).toBe('github.com/curl/curl/.git');
    expect(canonicalGitRepo('https://github.com/curl/curl/.git/')).toBe(
      'github.com/curl/curl/.git',
    );
    expect(canonicalGitRepo('https://github.com/.git')).toBe('github.com/.git');
    expect(canonicalGitRepo('https://github.com/a.git')).toBe('github.com/a');
  });

  it('preserves path casing while lowercasing the host', () => {
    expect(canonicalGitRepo('https://GitHub.com/Curl/Curl')).toBe('github.com/Curl/Curl');
    expect(canonicalGitRepo('https://github.com/HDFGroup/hdf5.git')).toBe(
      'github.com/HDFGroup/hdf5',
    );
    expect(canonicalGitRepo('https://github.com/Curl/Curl')).not.toBe(
      canonicalGitRepo('https://github.com/curl/curl'),
    );
  });

  it('keeps SCP-style repos distinct from URL forms and port-bearing URLs', () => {
    const scp = canonicalGitRepo('git@github.com:curl/curl');
    const scpDotGit = canonicalGitRepo('git@github.com:curl/curl.git');
    const url = canonicalGitRepo('https://github.com/curl/curl');
    expect(scp).toBeDefined();
    expect(scp).toBe(scpDotGit);
    expect(scp).not.toBe(url);
    expect(canonicalGitRepo('git@github.com:443/curl/curl')).not.toBe(
      canonicalGitRepo('https://github.com:443/curl/curl'),
    );
    expect(canonicalGitRepo('git@github.com:Curl/Curl')).not.toBe(scp);
  });

  it.each([
    '',
    '   ',
    '\t\n',
    'https://github.com',
    'https://github.com/',
    'https://github.com///',
    'https://github.com/?foo=bar',
    'https:///curl/curl',
    'https://user@/curl/curl',
    'github.com',
    'github.com/',
    'curl/curl',
    'git@github.com:',
    'git@github.com:///',
    '?foo=bar',
    '#frag',
  ])('returns undefined for empty, pathless, or non-repo value %j', (value) => {
    expect(canonicalGitRepo(value)).toBeUndefined();
  });
});

describe('matchesAffectedEntry (#109)', () => {
  it('matches real CURL package-less advisories with SEMVER + GIT ranges', () => {
    for (const id of ['CURL-CVE-2024-0853', 'CURL-CVE-2024-11053', 'CURL-CVE-2024-2004']) {
      const record = loadOsvRecord(id);
      const entry = record.affected?.[0];
      expect(entry).toBeDefined();
      expect(
        matchesAffectedEntry(entry!, { name: 'https://github.com/curl/curl', ecosystem: 'GIT' }),
      ).toBe(true);
      expect(
        matchesAffectedEntry(entry!, { name: 'http://GitHub.com/curl/curl/', ecosystem: 'GIT' }),
      ).toBe(true);
      expect(
        matchesAffectedEntry(entry!, { name: 'https://github.com/curl/other', ecosystem: 'GIT' }),
      ).toBe(false);
      // Non-GIT queries never match package-less entries.
      expect(
        matchesAffectedEntry(entry!, { name: 'https://github.com/curl/curl', ecosystem: 'npm' }),
      ).toBe(false);
    }
  });

  it('rejects packaged non-GIT entries carrying a matching GIT repo (PYSEC-2025-62, OSV-2023-104)', () => {
    const pysec = loadOsvRecord('PYSEC-2025-62');
    const pysecEntry = pysec.affected?.[0];
    expect(pysecEntry).toBeDefined();
    expect(
      matchesAffectedEntry(pysecEntry!, {
        name: 'https://github.com/python/cpython',
        ecosystem: 'GIT',
      }),
    ).toBe(false);
    expect(matchesAffectedEntry(pysecEntry!, { name: 'vllm', ecosystem: 'PyPI' })).toBe(true);

    const ossFuzz = loadOsvRecord('OSV-2023-104');
    const ossFuzzEntry = ossFuzz.affected?.[0];
    expect(ossFuzzEntry).toBeDefined();
    expect(
      matchesAffectedEntry(ossFuzzEntry!, {
        name: 'https://github.com/HDFGroup/hdf5',
        ecosystem: 'GIT',
      }),
    ).toBe(false);
    expect(matchesAffectedEntry(ossFuzzEntry!, { name: 'hdf5', ecosystem: 'OSS-Fuzz' })).toBe(true);
  });

  it('rejects partially populated package objects (purl-only, name-only, ecosystem-only) on GIT queries', () => {
    const baseRanges: RawOsvAffected['ranges'] = [
      { type: 'GIT', repo: 'https://github.com/curl/curl.git', events: [{ introduced: '0' }] },
    ];
    for (const pkg of [
      { purl: 'pkg:pypi/vllm' },
      { name: 'vllm' },
      { ecosystem: 'PyPI' },
    ] as const) {
      expect(
        matchesAffectedEntry(
          { package: pkg, ranges: baseRanges },
          { name: 'https://github.com/curl/curl', ecosystem: 'GIT' },
        ),
      ).toBe(false);
    }
  });

  it('isolates multi-repo advisories (CVE-2016-0718) and prefix-collision repos', () => {
    const multiRepo = loadOsvRecord('CVE-2016-0718');
    const expatMatches = (multiRepo.affected ?? []).filter((entry) =>
      matchesAffectedEntry(entry, {
        name: 'https://github.com/libexpat/libexpat',
        ecosystem: 'GIT',
      }),
    );
    expect(expatMatches).toHaveLength(1);
    expect(expatMatches[0]?.ranges?.[0]?.repo).toBe('https://github.com/libexpat/libexpat');

    const cpythonMatches = (multiRepo.affected ?? []).filter((entry) =>
      matchesAffectedEntry(entry, {
        name: 'https://github.com/python/cpython',
        ecosystem: 'GIT',
      }),
    );
    expect(cpythonMatches).toHaveLength(1);
    expect(cpythonMatches[0]?.ranges?.[0]?.repo).toBe('https://github.com/python/cpython');

    // Dual-spelling GIT-only entry (CVE-2025-14524) matches curl.
    const dualSpelling = loadOsvRecord('CVE-2025-14524');
    const dualEntry = dualSpelling.affected?.[0];
    expect(dualEntry).toBeDefined();
    expect(
      matchesAffectedEntry(dualEntry!, {
        name: 'https://github.com/curl/curl',
        ecosystem: 'GIT',
      }),
    ).toBe(true);

    // Prefix-collision repos never cross-match.
    const im6Entry: RawOsvAffected = {
      ranges: [
        { type: 'GIT', repo: 'https://github.com/imagemagick/imagemagick6.git', events: [] },
      ],
    };
    expect(
      matchesAffectedEntry(im6Entry, {
        name: 'https://github.com/imagemagick/imagemagick',
        ecosystem: 'GIT',
      }),
    ).toBe(false);
    expect(
      matchesAffectedEntry(im6Entry, {
        name: 'https://github.com/imagemagick/imagemagick6',
        ecosystem: 'GIT',
      }),
    ).toBe(true);
  });

  it('handles empty/null package objects, non-GIT range repos, missing repos, and pathless queries', () => {
    // Empty/null package fields count as package-less.
    expect(
      matchesAffectedEntry(
        {
          package: { name: null, ecosystem: null, purl: null },
          ranges: [{ type: 'GIT', repo: 'https://github.com/curl/curl.git' }],
        },
        { name: 'https://github.com/curl/curl', ecosystem: 'GIT' },
      ),
    ).toBe(true);
    // Non-GIT range carrying repo does not match.
    expect(
      matchesAffectedEntry(
        { ranges: [{ type: 'SEMVER', repo: 'https://github.com/curl/curl.git' }] },
        { name: 'https://github.com/curl/curl', ecosystem: 'GIT' },
      ),
    ).toBe(false);
    // GIT range missing repo or missing ranges does not match.
    expect(
      matchesAffectedEntry(
        { ranges: [{ type: 'GIT' }] },
        { name: 'https://github.com/curl/curl', ecosystem: 'GIT' },
      ),
    ).toBe(false);
    expect(
      matchesAffectedEntry({}, { name: 'https://github.com/curl/curl', ecosystem: 'GIT' }),
    ).toBe(false);
    // Pathless query never matches even a pathless range repo.
    expect(
      matchesAffectedEntry(
        { ranges: [{ type: 'GIT', repo: 'https://github.com/' }] },
        { name: 'https://github.com/', ecosystem: 'GIT' },
      ),
    ).toBe(false);
  });
});
