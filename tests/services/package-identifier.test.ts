/**
 * @fileoverview Exact-version resolution and wire identity tests.
 * @module tests/services/package-identifier.test
 */
import { describe, expect, it } from 'vitest';
import { matchesQueriedPackage } from '@/services/osv-api/affected-match.js';
import {
  type PackageIdentifier,
  packageBody,
  type ResolvedPackage,
  resolvePackage,
} from '@/services/osv-api/package-identifier.js';

describe('OSV wire package coordinates', () => {
  it.each([
    { name: 'example', ecosystem: 'Debian', version: '1' },
    { name: 'example', ecosystem: 'Unlisted:Case:Sensitive', version: '1' },
    { name: 'example', ecosystem: 'Alpine:v3.17', version: '1-r0' },
    { name: 'g:a', ecosystem: 'Maven:https://maven.google.com', version: '1' },
  ])('retains the tuple for $ecosystem', ({ name, ecosystem, version }) => {
    expect(packageBody(resolvePackage({ name, ecosystem, version }))).toEqual({
      package: { name, ecosystem },
      version,
    });
  });

  it.each(['pkg:gradle/g/a@1', 'pkg:maven/g/a@1', 'pkg:deb/debian/a@1?distro=bullseye'])(
    'retains the native wire PURL for %s',
    (purl) => expect(packageBody(resolvePackage({ purl }))).toEqual({ package: { purl } }),
  );

  it.each([
    ['pkg:deb/debian/a@1', 'Debian'],
    ['pkg:deb/ubuntu/a@1', 'Ubuntu'],
    ['pkg:deb/debian/a@1?arch=source&distro=12', 'Debian:12'],
  ])('keeps the existing native PURL and matching coordinate for %s', (purl, ecosystem) => {
    const resolved = resolvePackage({ purl });
    expect(resolved.ecosystem).toBe(ecosystem);
    expect(packageBody(resolved)).toEqual({ package: { purl } });
  });

  it.each([
    ['pypi', 'PyPI'],
    ['go', 'Go'],
    ['rubygems', 'RubyGems'],
    ['debian:11', 'Debian:11'],
    ['ubuntu:Pro:22.04:LTS', 'Ubuntu:Pro:22.04:LTS'],
    ['cargo', 'crates.io'],
    ['Cargo', 'crates.io'],
    ['crates', 'crates.io'],
    ['CRATES', 'crates.io'],
    ['composer', 'Packagist'],
    ['Composer', 'Packagist'],
    ['python', 'PyPI'],
    ['PYTHON', 'PyPI'],
    ['Pip', 'PyPI'],
    ['GEM', 'RubyGems'],
    ['pip:foo', 'pip:foo'],
    ['gem:foo', 'gem:foo'],
    ['cargo:foo', 'cargo:foo'],
    ['Python:3.12', 'Python:3.12'],
    ['deb', 'deb'],
    ['rpm', 'rpm'],
  ])('canonicalizes %s', (ecosystem, canonical) => {
    expect(resolvePackage({ name: 'example', ecosystem, version: '1.0.0' }).ecosystem).toBe(
      canonical,
    );
  });

  it.each([
    ['cargo', '0.1'],
    ['CRATES', '^0.1.44'],
    ['python', '>=3.2.0'],
    ['pip', '>=3.2.0'],
    ['gem', '~>2.2'],
  ])('validates a bare %s name against its mapped ecosystem', (ecosystem, version) => {
    expect(() => resolvePackage({ name: 'example', ecosystem, version })).toThrow(
      expect.objectContaining({ data: expect.objectContaining({ reason: 'invalid_version' }) }),
    );
  });

  it('validates versions against the canonical ecosystem', () => {
    expect(() => resolvePackage({ name: 'example', ecosystem: 'pypi', version: '>=1' })).toThrow(
      expect.objectContaining({ data: expect.objectContaining({ reason: 'invalid_version' }) }),
    );
  });

  it('keeps npm wire identity when an embedded exact-version marker is removed', () => {
    const purl = 'pkg:npm/Lodash@%3D4.17.20';
    const resolved = resolvePackage({ purl });
    expect(resolved).toMatchObject({ name: 'lodash', purl });
    expect(packageBody(resolved)).toEqual({ package: { purl: 'pkg:npm/lodash@4.17.20' } });
  });

  it.each([
    [{ purl: 'pkg:npm/%20Lodash@4.17.20' }, 'Lodash', 'pkg:npm/Lodash@4.17.20'],
    [
      { purl: 'pkg:npm/%40Babel/Traverse@7.23.1' },
      '@Babel/Traverse',
      'pkg:npm/%40Babel/Traverse@7.23.1',
    ],
    [{ purl: 'pkg:npm/Lodash', version: '4.17.20' }, 'Lodash', 'pkg:npm/Lodash'],
  ] as const)('uses the name from the effective wire PURL for %j', (input, name, wire) => {
    const resolved = resolvePackage(input);
    expect(resolved).toMatchObject({ name, purl: input.purl });
    expect(packageBody(resolved)).toEqual({
      package: { purl: wire },
      ...('version' in input ? { version: input.version } : {}),
    });
  });

  it.each([
    { purl: 'pkg:apk/alpine/openssl@3.0.8-r0?distro=3.17.3' },
    { purl: 'pkg:apk/alpine/openssl?distro=v3.17', version: '3.0.8-r0' },
  ])('uses an Alpine release tuple for $purl', (input) => {
    const resolved = resolvePackage(input);
    expect(resolved.purl).toBe(input.purl);
    expect(packageBody(resolved)).toEqual({
      package: { name: 'openssl', ecosystem: 'Alpine:v3.17' },
      version: '3.0.8-r0',
    });
  });

  it.each(['ubuntu-22.04', '22.04', 'ubuntu-22.04.1', 'UBUNTU-22.04', 'Ubuntu-22.04.1'])(
    'scopes the Ubuntu distro %s to its release tuple',
    (distro) => {
      const purl = `pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=${distro}`;
      const resolved = resolvePackage({ purl });
      expect(resolved.purl).toBe(purl);
      expect(resolved.wirePurl).toBeUndefined();
      expect(resolved.embeddedVersion).toBe(true);
      expect(packageBody(resolved)).toEqual({
        package: { name: 'openssl', ecosystem: 'Ubuntu:22.04' },
        version: '3.0.2-0ubuntu1',
      });
      const wide = resolvePackage({
        purl: `pkg:deb/ubuntu/openssl?distro=${distro}`,
        version: null,
      });
      expect(wide.ecosystem).toBe('Ubuntu:22.04');
      expect(wide.wirePurl).toBeUndefined();
    },
  );

  it.each([
    ['jammy', 'Ubuntu:22.04:LTS', false],
    ['ubuntu-jammy', 'Ubuntu:22.04:LTS', false],
    ['JAMMY', 'Ubuntu:22.04:LTS', false],
    ['focal', 'Ubuntu:20.04:LTS', false],
    ['bionic', 'Ubuntu:18.04:LTS', false],
    ['xenial', 'Ubuntu:16.04:LTS', false],
    ['dapper', 'Ubuntu:6.06:LTS', false],
    ['noble', 'Ubuntu:24.04:LTS', false],
    ['oracular', 'Ubuntu:24.10', false],
    ['Pro:FIPS-updates:22.04:LTS', 'Ubuntu:Pro:FIPS-updates:22.04:LTS', false],
    ['Nvidia-BlueField:24.04:LTS', 'Ubuntu:Nvidia-BlueField:24.04:LTS', false],
    ['Pro:FIPS:22.04:LTS', 'Ubuntu:Pro:FIPS:22.04:LTS', true],
    ['ESM:16.04', 'Ubuntu:ESM:16.04', true],
  ] as const)(
    'scopes exact Ubuntu PURL distro %s to release tuple %s (#94, #93)',
    (distro, ecosystem, unverified) => {
      const encoded = encodeURIComponent(distro);
      const embeddedPurl = `pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=${encoded}`;
      const embedded = resolvePackage({ purl: embeddedPurl });
      expect(embedded).toMatchObject({
        name: 'libssl3',
        ecosystem,
        version: '3.0.2-0ubuntu1',
        purl: embeddedPurl,
        embeddedVersion: true,
      });
      expect(embedded.wirePurl).toBeUndefined();
      if (unverified) expect(embedded.unverifiedEcosystemSuffix).toBe(true);
      else expect(embedded).not.toHaveProperty('unverifiedEcosystemSuffix');
      expect(packageBody(embedded)).toEqual({
        package: { name: 'libssl3', ecosystem },
        version: '3.0.2-0ubuntu1',
      });

      const separatePurl = `pkg:deb/ubuntu/libssl3?distro=${encoded}`;
      const separate = resolvePackage({ purl: separatePurl, version: '3.0.2-0ubuntu1' });
      expect(separate).toMatchObject({
        name: 'libssl3',
        ecosystem,
        version: '3.0.2-0ubuntu1',
        purl: separatePurl,
        embeddedVersion: false,
      });
      expect(separate.wirePurl).toBeUndefined();
    },
  );

  it.each([
    'nonexistent',
    'lts:22.04',
    'jammy:extra',
    'ubuntu-6.6',
    'Pro:FIPS:jammy',
    'Ubuntu:22.04:LTS',
    'Ubuntu:22.04',
    'Ubuntu:jammy',
    'Ubuntu:Pro:FIPS:20.04:LTS',
    'Pro:Ubuntu:22.04:LTS',
    '24.10:LTS',
    'Pro:24.10:LTS',
    'Pro::22.04',
    'Pro:FIPS-updates:24.10:LTS',
  ])(
    'rejects malformed exact Ubuntu PURL distro %s with non-looping qualifier phrasing (#94, #93)',
    (distro) => {
      let caught: unknown;
      try {
        resolvePackage({
          purl: `pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=${encodeURIComponent(distro)}`,
        });
      } catch (error) {
        caught = error;
      }
      expect(caught).toMatchObject({
        message: expect.stringContaining(`Ubuntu PURL distro qualifier "${distro}"`),
        data: { reason: 'invalid_ecosystem_suffix' },
      });
      const message = (caught as Error).message;
      // Never instruct a PURL caller to pass `Use Ubuntu:...` verbatim (which loops into ?distro=Ubuntu:...).
      expect(message).not.toContain('Use Ubuntu:');
      expect(message).not.toContain('Ecosystem "Ubuntu:');
      const qualifierHints = [...message.matchAll(/distro=([A-Za-z0-9:.-]+)/g)].map((m) => m[1]!);
      for (const suggested of qualifierHints) {
        const check = resolvePackage({
          purl: `pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=${suggested}`,
        });
        expect(check).not.toHaveProperty('unverifiedEcosystemSuffix');
      }
    },
  );

  it('scopes padded exact Ubuntu codename PURL while echoing original PURL (#94)', () => {
    const purl = 'pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=%20jammy';
    const resolved = resolvePackage({ purl });
    expect(resolved).toMatchObject({
      name: 'libssl3',
      ecosystem: 'Ubuntu:22.04:LTS',
      version: '3.0.2-0ubuntu1',
      purl,
      embeddedVersion: true,
    });
    expect(resolved.wirePurl).toBeUndefined();
    expect(packageBody(resolved)).toEqual({
      package: { name: 'libssl3', ecosystem: 'Ubuntu:22.04:LTS' },
      version: '3.0.2-0ubuntu1',
    });
  });

  it.each([
    ['ubuntu-6.06', 'Ubuntu:6.06'],
    ['6.06', 'Ubuntu:6.06'],
    ['ubuntu-8.04', 'Ubuntu:8.04'],
    ['8.04.4', 'Ubuntu:8.04'],
  ])('scopes exact pre-10 Ubuntu distro %s to its release tuple (#89)', (distro, ecosystem) => {
    const purl = `pkg:deb/ubuntu/libssl0.9.8@0.9.8g-4ubuntu3?distro=${distro}`;
    const resolved = resolvePackage({ purl });
    expect(resolved.purl).toBe(purl);
    expect(resolved.wirePurl).toBeUndefined();
    expect(packageBody(resolved)).toEqual({
      package: { name: 'libssl0.9.8', ecosystem },
      version: '0.9.8g-4ubuntu3',
    });
  });

  it.each(['debian-12', 'debian-bookworm'])('normalizes Debian distro %s on the wire', (distro) => {
    const purl = `pkg:deb/debian/openssl@3.0.8-1?arch=source&distro=${distro}`;
    const resolved = resolvePackage({ purl });
    expect(resolved).toMatchObject({ purl, ecosystem: 'Debian:12' });
    expect(packageBody(resolved)).toEqual({
      package: { purl: 'pkg:deb/debian/openssl@3.0.8-1?arch=source&distro=12' },
    });
  });

  // `wire` is the distro the outbound PURL carries; null keeps the caller's PURL byte for byte.
  it.each([
    ['12', 'Debian:12', null],
    ['bookworm', 'Debian:12', null],
    ['Bookworm', 'Debian:12', null],
    ['debian-12', 'Debian:12', '12'],
    ['DEBIAN-Bookworm', 'Debian:12', '12'],
    ['wheezy', 'Debian:7', null],
    ['sarge', 'Debian:3.1', null],
    ['debian-potato', 'Debian:2.2', '2.2'],
    ['1.3', 'Debian:1.3', null],
    ['debian-12.4', 'Debian:12', '12'],
    ['Debian-12.4', 'Debian:12', '12'],
    ['12.4', 'Debian:12', '12'],
    ['12.0', 'Debian:12', '12'],
    ['debian-12.15', 'Debian:12', '12'],
    ['7.11', 'Debian:7', '7'],
    ['13.8', 'Debian:13', '13'],
    ['etch', 'Debian:4.0', '4.0'],
    ['debian-etch', 'Debian:4.0', '4.0'],
    ['ETCH', 'Debian:4.0', '4.0'],
    ['4', 'Debian:4.0', '4.0'],
    ['4.0', 'Debian:4.0', null],
    ['debian-4.0', 'Debian:4.0', '4.0'],
    ['lenny', 'Debian:5.0', '5.0'],
    ['5', 'Debian:5.0', '5.0'],
    ['5.0.10', 'Debian:5.0', '5.0'],
    ['squeeze', 'Debian:6.0', '6.0'],
    ['6.0.10', 'Debian:6.0', '6.0'],
    ['debian-6.0.10', 'Debian:6.0', '6.0'],
    ['woody', 'Debian:3.0', '3.0'],
    ['3.0', 'Debian:3.0', null],
    ['hamm', 'Debian:2.0', '2.0'],
    ['2.0', 'Debian:2.0', null],
    ['1.3.1', 'Debian:1.3', '1.3'],
  ])('resolves Debian distro %s to %s', (distro, ecosystem, wire) => {
    const purl = `pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=${distro}`;
    const resolved = resolvePackage({ purl });
    expect(resolved).toMatchObject({ purl, ecosystem });
    expect(packageBody(resolved)).toEqual({
      package: {
        purl: wire === null ? purl : `pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=${wire}`,
      },
    });
  });

  it.each([
    ['1', 'Debian 1 names several releases (1.1, 1.2, 1.3).', 'Debian:1.1'],
    ['2', 'Debian 2 names several releases (2.0, 2.1, 2.2).', 'Debian:2.0'],
    ['debian-2', 'Debian 2 names several releases (2.0, 2.1, 2.2).', 'Debian:2.0'],
    ['DEBIAN-3', 'Debian 3 names several releases (3.0, 3.1).', 'Debian:3.0'],
  ])(
    'rejects the ambiguous Debian major %s, naming the releases it could mean',
    (distro, names, tuple) => {
      expect(() =>
        resolvePackage({ purl: `pkg:deb/debian/openssl@3.0.8-1?distro=${distro}` }),
      ).toThrow(
        expect.objectContaining({
          message: `${names} Provide one of them, a point release of it, or its codename, or use a release-qualified tuple such as ${tuple}.`,
          data: expect.objectContaining({ reason: 'invalid_debian_distro' }),
        }),
      );
    },
  );

  it.each([
    '4.1',
    '6.10',
    '12.4.1',
    '12.',
    '.12',
    '12.4a',
    'debian-unknown',
    'trixie/sid',
    'debian-trixie/sid',
    '99999',
  ])('rejects Debian distro %s before any request', (distro) => {
    expect(() =>
      resolvePackage({ purl: `pkg:deb/debian/openssl@3.0.8-1?distro=${distro}` }),
    ).toThrow(
      expect.objectContaining({
        message: expect.stringContaining('debian-12.4'),
        data: expect.objectContaining({ reason: 'invalid_debian_distro' }),
      }),
    );
  });

  it.each([
    [{ name: 'openssl', ecosystem: 'alpine', version: '3.0.8-r0' }, 'alpine_release_required'],
    [{ purl: 'pkg:apk/alpine/openssl@3.0.8-r0' }, 'alpine_release_required'],
    [{ purl: 'pkg:apk/alpine/openssl@3.0.8-r0?distro=edge' }, 'alpine_release_required'],
    [{ purl: 'pkg:deb/debian/openssl@3.0.8-1?distro=99999' }, 'invalid_debian_distro'],
    [{ name: 'a', ecosystem: 'Maven', version: '1' }, 'invalid_maven_name'],
    [{ name: 'g/a:b', ecosystem: 'Maven', version: '1' }, 'invalid_maven_name'],
    [{ name: 'g:', ecosystem: 'Maven', version: '1' }, 'invalid_maven_name'],
    [{ purl: 'pkg:maven/a@1' }, 'invalid_purl'],
    [{ purl: 'pkg:gradle/a@1' }, 'invalid_maven_name'],
  ] as const)('rejects incomplete coordinates %j', (input, reason) => {
    expect(() => resolvePackage(input)).toThrow(
      expect.objectContaining({ data: expect.objectContaining({ reason }) }),
    );
  });

  it('normalizes Maven slash coordinates and preserves a repository suffix', () => {
    const ecosystem = 'Maven:https://maven.google.com';
    expect(packageBody(resolvePackage({ name: 'g/a', ecosystem, version: '1' }))).toEqual({
      package: { name: 'g:a', ecosystem },
      version: '1',
    });
  });

  it.each([
    ['pkg:composer/guzzlehttp/guzzle@7.4.0', 'Packagist'],
    [
      'pkg:composer/guzzlehttp/guzzle@7.4.0?repository_url=https%3A%2F%2Fexample.org%2FRepo',
      'Packagist:https://example.org/Repo',
    ],
  ])('derives the Composer matching coordinate and preserves %s on the wire', (purl, ecosystem) => {
    const resolved = resolvePackage({ purl });
    expect(resolved).toMatchObject({ name: 'guzzlehttp/guzzle', ecosystem, purl });
    expect(packageBody(resolved)).toEqual({ package: { purl } });
  });
});

describe('tuple ecosystem suffixes', () => {
  const tuple = (ecosystem: string) => ({ name: 'openssl', ecosystem, version: '1' });

  // Every form here returns results from OSV.dev as sent, so its request never changes.
  it.each([
    'Debian',
    'Debian:3.0',
    'Debian:3.1',
    'Debian:4.0',
    'Debian:5.0',
    'Debian:6.0',
    'Debian:7',
    'Debian:8',
    'Debian:9',
    'Debian:10',
    'Debian:11',
    'Debian:12',
    'Debian:13',
    'Debian:14',
    'Ubuntu:22.04:LTS',
    'Ubuntu:22.04',
    'Ubuntu:Pro:22.04:LTS',
    'Ubuntu:Pro:FIPS-updates:22.04:LTS',
    'Ubuntu:Nvidia-BlueField:24.04:LTS',
    'Alpine:v3.17',
    'AlmaLinux:9',
    'Rocky Linux:9',
    'Azure Linux:3',
    'Mageia:9',
    'Alpaquita:23',
    'BellSoft Hardened Containers:23',
    'openEuler:22.03-LTS-SP1',
    'openSUSE:Leap 15.5',
    'SUSE:Linux Enterprise Server 15 SP4-LTSS',
    'Red Hat:enterprise_linux:9::baseos',
    'Red Hat Lightwell:PyPI',
    'Echo:PyPI',
    'Echo:PyPi',
    'Echo:Go',
    'Packagist:https://packages.drupal.org/8',
    'VSCode:https://open-vsx.org',
    'Root:PyPI',
    'TuxCare:npm',
    'TuxCare:AlmaLinux:9.2',
    'Root:Ubuntu:plucky',
    'BellSoft Hardened Containers:stream',
    'Ubuntu:44.04',
    'openEuler:29.03-LTS-SP1',
    'Homebrew:Example/Tap',
    'Docker Hardened Images:Debian:13',
    'Maven:https://maven.google.com',
    'Foo:bar',
    'cargo:foo',
  ])('keeps the exact request for %s', (ecosystem) => {
    const name = ecosystem.startsWith('Maven') ? 'g:a' : 'openssl';
    expect(packageBody(resolvePackage({ name, ecosystem, version: '1' }))).toEqual({
      package: { name, ecosystem },
      version: '1',
    });
  });

  it.each(['22.09', '23.03', '23.09', '26.09', 'future-variant'])(
    'preserves the openEuler coordinate %s without a verified LTS family',
    (release) => {
      const ecosystem = `openEuler:${release}`;
      expect(packageBody(resolvePackage(tuple(ecosystem)))).toEqual({
        package: { name: 'openssl', ecosystem },
        version: '1',
      });
    },
  );

  it.each([
    ['Ubuntu:jammy', 'Ubuntu:22.04:LTS'],
    ['Ubuntu:dapper', 'Ubuntu:6.06:LTS'],
    ['Ubuntu:Oracular', 'Ubuntu:24.10'],
    ['Ubuntu:22.04.1', 'Ubuntu:22.04:LTS'],
    ['Ubuntu:22.04:lts', 'Ubuntu:22.04:LTS'],
    ['Ubuntu:pro:22.04:lts', 'Ubuntu:Pro:22.04:LTS'],
    ['AlmaLinux:9.2', 'AlmaLinux:9'],
    ['AlmaLinux:el9', 'AlmaLinux:9'],
    ['Rocky Linux:9.0', 'Rocky Linux:9'],
    ['Azure Linux:3.0', 'Azure Linux:3'],
    ['Mageia:mga9', 'Mageia:9'],
    ['Alpaquita:23.1', 'Alpaquita:23'],
    ['BellSoft Hardened Containers:STREAM', 'BellSoft Hardened Containers:stream'],
    ['openEuler:22.03-lts-sp1', 'openEuler:22.03-LTS-SP1'],
    ['openSUSE:leap 15.5 nonfree', 'openSUSE:Leap 15.5 NonFree'],
    ['SUSE:linux enterprise server 15 sp4-ltss', 'SUSE:Linux Enterprise Server 15 SP4-LTSS'],
    ['Red Hat Lightwell:pypi', 'Red Hat Lightwell:PyPI'],
    ['Root:pypi', 'Root:PyPI'],
    ['Root:debian:12', 'Root:Debian:12'],
    ['TuxCare:NPM', 'TuxCare:npm'],
    ['TuxCare:almalinux:9.2', 'TuxCare:AlmaLinux:9.2'],
    ['Docker Hardened Images:debian:13', 'Docker Hardened Images:Debian:13'],
  ])('sends %s as %s', (ecosystem, resolved) => {
    expect(packageBody(resolvePackage(tuple(ecosystem)))).toEqual({
      package: { name: 'openssl', ecosystem: resolved },
      version: '1',
    });
  });

  it.each([
    'Ubuntu:16.04',
    'Ubuntu:22.04',
    'Ubuntu:24.10',
    'Ubuntu:25.10',
    'Ubuntu:Pro:25.10',
    'Ubuntu:44.04',
    'Ubuntu:44.04:LTS',
    'Ubuntu:Pro:44.04',
    'Ubuntu:Pro:44.04:LTS',
  ])(
    'characterization: preserves bare, non-LTS, and unknown future Ubuntu key %s without unverified flag',
    (ecosystem) => {
      const resolved = resolvePackage(tuple(ecosystem));
      expect(packageBody(resolved)).toEqual({
        package: { name: 'openssl', ecosystem },
        version: '1',
      });
      expect(resolved).not.toHaveProperty('unverifiedEcosystemSuffix');
    },
  );

  it.each([
    ['Ubuntu:Pro:16.04', 'Ubuntu:Pro:16.04:LTS'],
    ['Ubuntu:pro:16.04', 'Ubuntu:Pro:16.04:LTS'],
    ['Ubuntu:Pro:22.04', 'Ubuntu:Pro:22.04:LTS'],
    ['Ubuntu:Pro:FIPS:16.04', 'Ubuntu:Pro:FIPS:16.04:LTS'],
    ['Ubuntu:pro:fips:18.04', 'Ubuntu:Pro:FIPS:18.04:LTS'],
    ['Ubuntu:Pro:FIPS:20.04', 'Ubuntu:Pro:FIPS:20.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates:16.04', 'Ubuntu:Pro:FIPS-updates:16.04:LTS'],
    ['Ubuntu:pro:fips-updates:16.04', 'Ubuntu:Pro:FIPS-updates:16.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates:18.04', 'Ubuntu:Pro:FIPS-updates:18.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates:20.04', 'Ubuntu:Pro:FIPS-updates:20.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates:22.04', 'Ubuntu:Pro:FIPS-updates:22.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates:24.04', 'Ubuntu:Pro:FIPS-updates:24.04:LTS'],
    ['Ubuntu:Pro:FIPS-preview:22.04', 'Ubuntu:Pro:FIPS-preview:22.04:LTS'],
    ['Ubuntu:Pro:Realtime:22.04', 'Ubuntu:Pro:Realtime:22.04:LTS'],
    ['Ubuntu:pro:realtime:22.04:lts', 'Ubuntu:Pro:Realtime:22.04:LTS'],
    ['Ubuntu:Pro:Realtime:24.04', 'Ubuntu:Pro:Realtime:24.04:LTS'],
    ['Ubuntu:Nvidia-BlueField:22.04', 'Ubuntu:Nvidia-BlueField:22.04:LTS'],
    ['Ubuntu:Nvidia-BlueField:24.04', 'Ubuntu:Nvidia-BlueField:24.04:LTS'],
    ['Ubuntu:nvidia-bluefield:24.04', 'Ubuntu:Nvidia-BlueField:24.04:LTS'],
  ])(
    'completes populated verified Ubuntu stream %s to %s without unverified flag (#88, #93)',
    (ecosystem, expected) => {
      const resolved = resolvePackage(tuple(ecosystem));
      expect(packageBody(resolved)).toEqual({
        package: { name: 'openssl', ecosystem: expected },
        version: '1',
      });
      expect(resolved).not.toHaveProperty('unverifiedEcosystemSuffix');
    },
  );

  it.each([
    ['Ubuntu:Pro:FIPS:14.04', 'Ubuntu:Pro:FIPS:14.04:LTS'],
    ['Ubuntu:Pro:FIPS:22.04', 'Ubuntu:Pro:FIPS:22.04:LTS'],
    ['Ubuntu:Pro:FIPS:22.04:LTS', 'Ubuntu:Pro:FIPS:22.04:LTS'],
    ['Ubuntu:pro:fips:24.04', 'Ubuntu:Pro:FIPS:24.04:LTS'],
    ['Ubuntu:Nvidia-BlueField:20.04', 'Ubuntu:Nvidia-BlueField:20.04:LTS'],
    ['Ubuntu:nvidia-bluefield:20.04:lts', 'Ubuntu:Nvidia-BlueField:20.04:LTS'],
    ['Ubuntu:Pro:FIPS-preview:20.04', 'Ubuntu:Pro:FIPS-preview:20.04:LTS'],
    ['Ubuntu:Pro:FIPS-preview:24.04', 'Ubuntu:Pro:FIPS-preview:24.04:LTS'],
    ['Ubuntu:Pro:Realtime:20.04', 'Ubuntu:Pro:Realtime:20.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates:14.04', 'Ubuntu:Pro:FIPS-updates:14.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates:24.10', 'Ubuntu:Pro:FIPS-updates:24.10'],
    ['Ubuntu:Pro:FIPS-updates:26.04', 'Ubuntu:Pro:FIPS-updates:26.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates:44.04', 'Ubuntu:Pro:FIPS-updates:44.04'],
    ['Ubuntu:Pro:FIPS-updates:44.04:LTS', 'Ubuntu:Pro:FIPS-updates:44.04:LTS'],
  ])(
    'normalizes unpopulated named Ubuntu variant pair %s to %s with unverified flag (#93)',
    (ecosystem, expected) => {
      const resolved = resolvePackage(tuple(ecosystem));
      expect(packageBody(resolved)).toEqual({
        package: { name: 'openssl', ecosystem: expected },
        version: '1',
      });
      expect(resolved).toMatchObject({ unverifiedEcosystemSuffix: true });
      const distro = ecosystem.slice('Ubuntu:'.length);
      const purlWide = resolvePackage({
        purl: `pkg:deb/ubuntu/openssl?distro=${encodeURIComponent(distro)}`,
        version: null,
      });
      expect(purlWide).toMatchObject({ ecosystem: expected, unverifiedEcosystemSuffix: true });
      const purlExact = resolvePackage({
        purl: `pkg:deb/ubuntu/openssl@1?distro=${encodeURIComponent(distro)}`,
      });
      expect(purlExact).toMatchObject({ ecosystem: expected, unverifiedEcosystemSuffix: true });
    },
  );

  it.each([
    ['Ubuntu:ESM:16.04', 'Ubuntu:ESM:16.04'],
    ['Ubuntu:ESM:16.04:LTS', 'Ubuntu:ESM:16.04:LTS'],
    ['Ubuntu:Custom:22.04:LTS', 'Ubuntu:Custom:22.04:LTS'],
    ['Ubuntu:Pro:Custom:22.04', 'Ubuntu:Pro:Custom:22.04'],
    ['Ubuntu:Pro:Custom:22.04:LTS', 'Ubuntu:Pro:Custom:22.04:LTS'],
  ])(
    'preserves syntactically valid unverified Ubuntu stream %s and marks it unverified (#88)',
    (ecosystem, expected) => {
      const resolved = resolvePackage(tuple(ecosystem));
      expect(packageBody(resolved)).toEqual({
        package: { name: 'openssl', ecosystem: expected },
        version: '1',
      });
      expect(resolved).toMatchObject({ unverifiedEcosystemSuffix: true });
      const distro = ecosystem.slice('Ubuntu:'.length);
      const purlWide = resolvePackage({
        purl: `pkg:deb/ubuntu/openssl?distro=${encodeURIComponent(distro)}`,
        version: null,
      });
      expect(purlWide).toMatchObject({ ecosystem: expected, unverifiedEcosystemSuffix: true });
    },
  );

  it.each([
    ['Ubuntu:LTS:22.04', 'Ubuntu:22.04:LTS'],
    ['Ubuntu:Pro:LTS:22.04', 'Ubuntu:Pro:22.04:LTS'],
    ['Ubuntu:Pro:Pro:22.04:LTS', 'Ubuntu:Pro:22.04:LTS'],
    ['Ubuntu:Ubuntu:22.04:LTS', 'Ubuntu:22.04:LTS'],
    ['Ubuntu:Ubuntu:22.04', 'Ubuntu:22.04'],
    ['Ubuntu:Ubuntu:jammy', 'Ubuntu:22.04:LTS'],
    ['Ubuntu:Pro:Ubuntu:22.04:LTS', 'Ubuntu:Pro:22.04:LTS'],
    ['Ubuntu:Ubuntu:Pro:22.04:LTS', 'Ubuntu:Pro:22.04:LTS'],
    ['Ubuntu:Ubuntu:Pro:FIPS:20.04:LTS', 'Ubuntu:Pro:FIPS:20.04:LTS'],
    ['Ubuntu:xenial:Pro', 'Ubuntu:Pro:16.04:LTS'],
    ['Ubuntu:22.04:LTS:extra', 'Ubuntu:22.04:LTS'],
    ['Ubuntu:22.04:extra', 'Ubuntu:22.04'],
    ['Ubuntu:Pro:22.04:LTS:extra', 'Ubuntu:Pro:22.04:LTS'],
    ['Ubuntu:Pro::22.04', 'Ubuntu:Pro:22.04:LTS'],
    ['Ubuntu:Pro:FIPS', 'Ubuntu:Pro:FIPS:20.04:LTS'],
    ['Ubuntu:Pro:FIPS:jammy', 'Ubuntu:Pro:FIPS:20.04:LTS'],
    ['Ubuntu:Pro:FIPS:focal', 'Ubuntu:Pro:FIPS:20.04:LTS'],
    ['Ubuntu:Pro:FIPS:20.04:', 'Ubuntu:Pro:FIPS:20.04:LTS'],
    ['Ubuntu:Pro:FIPS:22.04:', 'Ubuntu:Pro:FIPS:20.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates', 'Ubuntu:Pro:FIPS-updates:22.04:LTS'],
    ['Ubuntu:Pro:FIPS:22.4', 'Ubuntu:Pro:FIPS:20.04:LTS'],
    ['Ubuntu:Pro:FIPS-preview:noble', 'Ubuntu:Pro:FIPS-preview:22.04:LTS'],
    ['Ubuntu:Pro:Realtime:focal', 'Ubuntu:Pro:Realtime:22.04:LTS'],
    ['Ubuntu:Nvidia-BlueField:focal', 'Ubuntu:Nvidia-BlueField:22.04:LTS'],
    ['Ubuntu:Nvidia-BlueField:jammy', 'Ubuntu:Nvidia-BlueField:22.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates:24.10:LTS', 'Ubuntu:Pro:FIPS-updates:22.04:LTS'],
    ['Ubuntu:Pro:FIPS-updates::24.10:LTS', 'Ubuntu:Pro:FIPS-updates:22.04:LTS'],
    ['Ubuntu:ESM::16.04', 'Ubuntu:16.04'],
    ['Ubuntu:ESM:24.10:LTS', 'Ubuntu:22.04:LTS'],
  ])(
    'rejects malformed Ubuntu suffix %s naming verified key %s (#88, #93)',
    (ecosystem, canonical) => {
      let caught: unknown;
      try {
        resolvePackage(tuple(ecosystem));
      } catch (error) {
        caught = error;
      }
      expect(caught).toMatchObject({
        message: expect.stringContaining(canonical),
        data: { reason: 'invalid_ecosystem_suffix' },
      });
      const guidance = (caught as Error).message.slice((caught as Error).message.indexOf('Use '));
      const recommended = guidance.match(/Ubuntu:[A-Za-z0-9:.-]+/g) ?? [];
      expect(recommended.length).toBeGreaterThan(0);
      for (const key of recommended) {
        const cleaned = key.replace(/\.$/, '');
        const check = resolvePackage(tuple(cleaned));
        expect(check).not.toHaveProperty('unverifiedEcosystemSuffix');
      }
    },
  );

  it.each([
    ['Ubuntu:fictional-release', 'Ubuntu:22.04:LTS'],
    ['Ubuntu:24.10:LTS', 'Ubuntu:24.10'],
    ['Ubuntu:oracular:lts', 'Ubuntu:22.04:LTS'],
    ['AlmaLinux:fictional-release', 'AlmaLinux:9'],
    ['openEuler:22.03', 'openEuler:22.03-LTS-SP1'],
    ['Echo:pypi', 'Echo:PyPi'],
  ])('explains unresolved suffix %s', (ecosystem, alternative) => {
    expect(() => resolvePackage(tuple(ecosystem))).toThrow(
      expect.objectContaining({
        message: expect.stringContaining(alternative),
        data: { reason: 'invalid_ecosystem_suffix' },
      }),
    );
  });

  // The 28 bases the OSV schema gives no suffix and OSV.dev stores under no suffixed key.
  it.each([
    'Android',
    'Bioconductor',
    'Bitnami',
    'Chainguard',
    'CleanStart',
    'ConanCenter',
    'CRAN',
    'crates.io',
    'GHC',
    'GIT',
    'GitHub Actions',
    'Go',
    'Hackage',
    'Hex',
    'Julia',
    'Kubernetes',
    'Linux',
    'MinimOS',
    'npm',
    'NuGet',
    'opam',
    'OSS-Fuzz',
    'Pub',
    'PyPI',
    'RubyGems',
    'SwiftURL',
    'vcpkg',
    'Wolfi',
  ])('rejects a suffix on %s, naming the bare base', (base) => {
    for (const ecosystem of [`${base}:foo`, `${base}:`, `${base.toLowerCase()}:x`]) {
      expect(() => resolvePackage(tuple(ecosystem))).toThrow(
        expect.objectContaining({
          message: `Ecosystem "${ecosystem}" is not valid: ${base} takes no suffix. Use "${base}".`,
          data: expect.objectContaining({ reason: 'invalid_ecosystem' }),
        }),
      );
    }
    expect(resolvePackage({ ...tuple(base), version: '1.0.0' }).ecosystem).toBe(base);
  });

  it('rejects the suffix before validating the version', () => {
    expect(() =>
      resolvePackage({ name: 'lodash', ecosystem: 'npm:x', version: '^4.17.20' }),
    ).toThrow(expect.objectContaining({ data: { reason: 'invalid_ecosystem' } }));
  });

  it.each([
    ['Debian:bookworm', 'Debian:12'],
    ['Debian:Bookworm', 'Debian:12'],
    ['Debian:12.4', 'Debian:12'],
    ['Debian:12.0', 'Debian:12'],
    ['Debian:debian-12', 'Debian:12'],
    ['Debian:DEBIAN-Bookworm', 'Debian:12'],
    ['debian:12', 'Debian:12'],
    ['debian:bookworm', 'Debian:12'],
    ['Debian:4', 'Debian:4.0'],
    ['Debian:etch', 'Debian:4.0'],
    ['Debian:4.0.9', 'Debian:4.0'],
    ['Debian:trixie', 'Debian:13'],
    ['Debian:woody', 'Debian:3.0'],
  ])('sends %s as %s', (ecosystem, resolved) => {
    expect(packageBody(resolvePackage(tuple(ecosystem)))).toEqual({
      package: { name: 'openssl', ecosystem: resolved },
      version: '1',
    });
  });

  it.each<[string, string]>([
    [
      'Debian:2',
      'Debian 2 names several releases (2.0, 2.1, 2.2). Provide one of them, a point release of it, or its codename, such as Debian:2.0.',
    ],
    [
      'Debian:3',
      'Debian 3 names several releases (3.0, 3.1). Provide one of them, a point release of it, or its codename, such as Debian:3.0.',
    ],
    ...['Debian:sid', 'Debian:', 'Debian:unstable', 'Debian:12:foo', 'Debian:4.1'].map(
      (ecosystem) =>
        [
          ecosystem,
          'Provide a Debian release, point release, or codename as the suffix, such as Debian:12, Debian:12.4, or Debian:bookworm.',
        ] as [string, string],
    ),
  ])('rejects %s before any request', (ecosystem, message) => {
    expect(() => resolvePackage(tuple(ecosystem))).toThrow(
      expect.objectContaining({ message, data: { reason: 'invalid_debian_distro' } }),
    );
  });

  it.each([
    'Alpine:3.17',
    'Alpine:v3.17.3',
    'Alpine:V3.17',
    'Alpine:alpine-3.17',
    'Alpine:ALPINE-3.17.0',
    'alpine:3.17',
  ])('sends %s as Alpine:v3.17', (ecosystem) => {
    expect(packageBody(resolvePackage(tuple(ecosystem)))).toEqual({
      package: { name: 'openssl', ecosystem: 'Alpine:v3.17' },
      version: '1',
    });
  });

  it.each(['Alpine', 'Alpine:', 'Alpine:edge', 'Alpine:3', 'Alpine:v3.17-r0'])(
    'requires a release branch for %s',
    (ecosystem) => {
      expect(() => resolvePackage(tuple(ecosystem))).toThrow(
        expect.objectContaining({
          message: 'Provide the Alpine release branch as Alpine:v<major>.<minor>.',
          data: { reason: 'alpine_release_required' },
        }),
      );
    },
  );

  it('reads an uppercase Alpine PURL distro as its release branch', () => {
    expect(
      packageBody(resolvePackage({ purl: 'pkg:apk/alpine/openssl@3.0.8-r0?distro=V3.17' })),
    ).toEqual({ package: { name: 'openssl', ecosystem: 'Alpine:v3.17' }, version: '3.0.8-r0' });
  });
});

/** Every character `String.prototype.trim()` removes, from the engine itself. */
const TRIM_SPACES = Array.from({ length: 0x10000 }, (_, code) => String.fromCharCode(code)).filter(
  (char) => char.trim() === '' && !/[\ud800-\udfff]/.test(char),
);
/** Spaces written unencoded: ASCII space, no-break space, ideographic space. */
const LITERAL_SPACES = [0x20, 0xa0, 0x3000].map((code) => String.fromCharCode(code));

describe('padded PURL components', () => {
  // The input schema trims the whole PURL, so every slot sits inside the string.
  const clean = 'pkg:golang/github.com/owner/repo@v1.2.3?goos=linux#sub/dir/leaf';
  const slots: [string, (pad: string, side: 'lead' | 'trail') => string][] = [
    [
      'namespace segment',
      (pad, side) => clean.replace('owner', side === 'lead' ? `${pad}owner` : `owner${pad}`),
    ],
    ['name', (pad, side) => clean.replace('repo', side === 'lead' ? `${pad}repo` : `repo${pad}`)],
    [
      'version',
      (pad, side) => clean.replace('v1.2.3', side === 'lead' ? `${pad}v1.2.3` : `v1.2.3${pad}`),
    ],
    [
      'qualifier value',
      (pad, side) => clean.replace('linux', side === 'lead' ? `${pad}linux` : `linux${pad}`),
    ],
    [
      'subpath segment',
      (pad, side) => clean.replace('dir', side === 'lead' ? `${pad}dir` : `dir${pad}`),
    ],
  ];
  const escapes = TRIM_SPACES.flatMap((char) => {
    const encoded = encodeURIComponent(char);
    return encoded === encoded.toLowerCase() ? [encoded] : [encoded, encoded.toLowerCase()];
  });

  it('covers every trim() space, as the issue lists them', () => {
    expect(TRIM_SPACES).toHaveLength(25);
    expect(escapes).toEqual(
      expect.arrayContaining([
        '%20',
        '%09',
        '%0A',
        '%0D',
        '%0B',
        '%0C',
        '%C2%A0',
        ...Array.from({ length: 11 }, (_, i) => `%E2%80%8${i.toString(16).toUpperCase()}`),
        '%E3%80%80',
        '%EF%BB%BF',
      ]),
    );
  });

  const resolvedClean = resolvePackage({ purl: clean });
  it.each(
    slots.flatMap(([slot, build]) =>
      (['lead', 'trail'] as const).flatMap((side) =>
        [...escapes, ...LITERAL_SPACES, ...(slot === 'qualifier value' ? ['+', '++'] : [])].map(
          (pad) => [slot, side, pad, build(pad, side)] as const,
        ),
      ),
    ),
  )('sends a %s padded at the %s with %j as the unpadded PURL', (_slot, _side, _pad, purl) => {
    const resolved = resolvePackage({ purl });
    expect(resolved).toEqual({ ...resolvedClean, purl });
    expect(packageBody(resolved)).toEqual({ package: { purl: clean } });
  });

  it.each(['\t', '\n', '\r'])('deletes a literal %j anywhere, as URL parsing does', (char) => {
    for (const purl of [
      `pkg:npm/${char}lodash@4.17.20`,
      `pkg:npm/lo${char}dash@4.17.20`,
      `pkg:npm/lodash@4.17${char}.20`,
      `pkg:n${char}pm/lodash@4.17.20`,
    ]) {
      expect(packageBody(resolvePackage({ purl }))).toEqual({
        package: { purl: 'pkg:npm/lodash@4.17.20' },
      });
    }
  });

  it.each([
    ['pkg:npm/%20lodash@4.17.20', 'pkg:npm/lodash@4.17.20'],
    ['pkg:npm/lodash@%204.17.20', 'pkg:npm/lodash@4.17.20'],
    ['pkg:npm/ lodash@4.17.20', 'pkg:npm/lodash@4.17.20'],
    ['pkg:npm/lodash%20@4.17.20', 'pkg:npm/lodash@4.17.20'],
    ['pkg:npm/%C2%A0lodash@4.17.20', 'pkg:npm/lodash@4.17.20'],
    ['pkg:npm/lodash@4.17.20%09', 'pkg:npm/lodash@4.17.20'],
    ['pkg:npm/lodash@4.17.20?foo=%20bar', 'pkg:npm/lodash@4.17.20?foo=bar'],
    ['pkg:npm/%20%40babel/traverse@7.23.1', 'pkg:npm/%40babel/traverse@7.23.1'],
    ['pkg:npm/%20@babel/traverse@7.23.1', 'pkg:npm/@babel/traverse@7.23.1'],
    ['pkg:npm/%20Lodash@4.17.20', 'pkg:npm/Lodash@4.17.20'],
    ['pkg:pypi/%20Jinja2@2.4.1', 'pkg:pypi/Jinja2@2.4.1'],
    [
      'pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=%2012',
      'pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=12',
    ],
    [
      'pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=+12',
      'pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=12',
    ],
    [
      'pkg:deb/debian/openssl@3.0.8-1?distro=%2012&arch=amd64',
      'pkg:deb/debian/openssl@3.0.8-1?distro=12&arch=amd64',
    ],
    [
      'pkg:deb/debian/openssl@3.0.8-1?arch=%20amd64&distro=12',
      'pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=12',
    ],
    ['pkg:deb/%20debian/openssl@3.0.8-1?distro=12', 'pkg:deb/debian/openssl@3.0.8-1?distro=12'],
    [
      'pkg:composer/drupal/permissions_by_term@1.34.0?repository_url=%20https://packages.drupal.org/8',
      'pkg:composer/drupal/permissions_by_term@1.34.0?repository_url=https://packages.drupal.org/8',
    ],
    [
      'pkg:maven/%20org.apache.logging.log4j/log4j-core@2.14.1',
      'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
    ],
    ['pkg:npm//%20lodash@4.17.20', 'pkg:npm//lodash@4.17.20'],
  ])('resolves %s exactly as %s, echoing the original', (purl, trimmed) => {
    const resolved = resolvePackage({ purl });
    expect(resolved).toEqual({ ...resolvePackage({ purl: trimmed }), purl });
    expect(packageBody(resolved)).toEqual({ package: { purl: trimmed } });
  });

  it('keeps every other byte of a padded mixed-case npm name, which toString() would lowercase', () => {
    const resolved = resolvePackage({ purl: 'pkg:npm/%20Lodash@4.17.20' });
    expect(packageBody(resolved)).toEqual({ package: { purl: 'pkg:npm/Lodash@4.17.20' } });
  });

  it('resolves a padded Debian distro through the trimmed release', () => {
    const purl = 'pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=%20debian-12';
    const resolved = resolvePackage({ purl });
    expect(resolved).toMatchObject({ purl, ecosystem: 'Debian:12' });
    expect(packageBody(resolved)).toEqual({
      package: { purl: 'pkg:deb/debian/openssl@3.0.8-1?arch=amd64&distro=12' },
    });
  });

  it('sends a padded versionless PURL with its separate version', () => {
    const resolved = resolvePackage({ purl: 'pkg:npm/%20lodash%09', version: '4.17.20' });
    expect(resolved).toMatchObject({ purl: 'pkg:npm/%20lodash%09', version: '4.17.20' });
    expect(packageBody(resolved)).toEqual({
      package: { purl: 'pkg:npm/lodash' },
      version: '4.17.20',
    });
  });

  it.each([
    [
      'pkg:apk/alpine/%20openssl@%203.0.8-r0?arch=x86_64&distro=%203.17.3',
      'openssl',
      'Alpine:v3.17',
      '3.0.8-r0',
    ],
    [
      'pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=%2022.04',
      'openssl',
      'Ubuntu:22.04',
      '3.0.2-0ubuntu1',
    ],
  ])('keeps sending padded %s as its release tuple', (purl, name, ecosystem, version) => {
    const resolved = resolvePackage({ purl });
    expect(resolved.purl).toBe(purl);
    expect(packageBody(resolved)).toEqual({ package: { name, ecosystem }, version });
  });

  // Unpadded PURLs keep their exact bytes, so their cursors stay valid.
  it.each([
    'pkg:npm/@babel/traverse@7.23.1',
    'pkg:npm/%40babel/traverse@7.23.1',
    'pkg:npm/Lodash@4.17.20',
    'pkg:pypi/Jinja2@2.4.1',
    'pkg:pypi/jinja2@2.4.1?foo=bar',
    'pkg:deb/debian/openssl@3.0.8-1?distro=12&arch=amd64',
    'pkg:deb/debian/openssl@3.0.8-1?distro=bookworm',
    'pkg:composer/drupal/permissions_by_term@1.34.0?repository_url=https://packages.drupal.org/8',
    'pkg:npm/lo%20dash@4.17.20',
    'pkg:npm/a+b@1.0.0',
    'pkg:npm/+lodash+@4.17.20',
    'pkg:npm/lodash%C2%85@4.17.20',
    'pkg:npm/lodash%E2%80%8B@4.17.20',
    'pkg:%20npm/lodash@4.17.20',
    'pkg: npm/lodash@4.17.20',
  ])('sends %s unchanged', (purl) => {
    expect(packageBody(resolvePackage({ purl }))).toEqual({ package: { purl } });
  });

  it('keeps rejecting a padded qualifier key as malformed', () => {
    expect(() => resolvePackage({ purl: 'pkg:npm/lodash@4.17.20?%20foo=bar' })).toThrow(
      expect.objectContaining({ data: { reason: 'invalid_purl' } }),
    );
  });
});

describe('exact installed versions', () => {
  it.each([
    ['npm', '04.17.20'],
    ['npm', '4.17.20-01'],
    ['npm', '4.17.20-alpha.01'],
    ['crates.io', '00.7.0'],
    ['crates.io', '0.7.0-01'],
  ])('retains legacy %s exact version %s', (ecosystem, version) => {
    const input = { name: 'example', ecosystem, version };
    expect(resolvePackage(input)).toEqual(input);
    expect(packageBody(resolvePackage(input))).toEqual({
      package: { name: 'example', ecosystem },
      version,
    });
  });
  it.each([
    ['npm', '^4.17.20'],
    ['npm', '~4.17.20'],
    ['npm', '>=4.17.20'],
    ['npm', '4.17'],
    ['npm', '4.17.x'],
    ['npm', 'not-a-version'],
    ['npm', '1.0.0-..'],
    ['npm', '1.0.0\n'],
    ['crates.io', '1'],
    ['PyPI', '>=3.2.0'],
    ['PyPI', '===3.2.0'],
    ['RubyGems', '~> 6.1.0'],
    ['Maven', '[2.9.0,2.10)'],
    ['Maven', '(,1.0],[1.2,)'],
    ['RubyGems', '~> 1.54.0-x86_64-linux'],
    ['RubyGems', '>=1.54.0-x86_64-linux'],
    ['RubyGems', '=1.54.0-java'],
    ['RubyGems', '!=1.54.0-ruby'],
    ['RubyGems', '<2.0.0-arm64-darwin'],
  ])('rejects %s constraint %s', (ecosystem, version) => {
    expect(() => resolvePackage({ name: 'example', ecosystem, version })).toThrow(
      expect.objectContaining({ data: expect.objectContaining({ reason: 'invalid_version' }) }),
    );
  });
  it.each(['npm', 'crates.io'])('normalizes exact pins for %s', (ecosystem) => {
    for (const version of ['=1.2.3', '==1.2.3']) {
      const resolved = resolvePackage({ name: 'example', ecosystem, version });
      expect(resolved.version).toBe('1.2.3');
      expect(packageBody(resolved)).toEqual({
        package: { name: 'example', ecosystem },
        version: '1.2.3',
      });
    }
  });
  it('normalizes the embedded PURL wire version while retaining the caller PURL', () => {
    const purl = 'pkg:npm/example@%3D%3D1.2.3?arch=source#child';
    const resolved = resolvePackage({ purl });
    expect(resolved).toMatchObject({ purl, version: '1.2.3' });
    expect(packageBody(resolved)).toEqual({
      package: { purl: 'pkg:npm/example@1.2.3?arch=source#child' },
    });
  });
  it.each([
    ['npm', 'v4.17.20'],
    ['npm', '1.0.0-alpha.1+build.42'],
    ['crates.io', '1.0.0-rc.1+build'],
    ['Debian', '1:2.36-9+deb12u4'],
    ['Debian', '1.0~rc1-1'],
    ['FreeBSD', '5.36.0_1,1'],
    ['PyPI', '1.0.post1'],
    ['Maven', '1.0-SNAPSHOT'],
    ['GIT', 'release/~nightly'],
    ['RubyGems', '7.0.0-rc1'],
    ['RubyGems', '7.0.0-rc3'],
    ['RubyGems', '1.4.0-beta.1'],
    ['RubyGems', '1.4.0-beta.2'],
    ['RubyGems', '4.0.0-beta.2'],
    ['RubyGems', '3.0.0-rc.1'],
    ['RubyGems', '1.0.0-alpha.1'],
    ['RubyGems', '1.0.0-pre'],
    ['RubyGems', '1.0.0-dev'],
    ['RubyGems', '1.0.0-1'],
    ['RubyGems', '3.0.0-preview1'],
    ['RubyGems', '1.2.3-p1'],
    ['RubyGems', '1.0.0-javascript'],
    ['RubyGems', 'x86_64-linux'],
    ['RubyGems', 'foo-java'],
    ['RubyGems', '1.0.0--java'],
    ['RubyGems', '1.0.0-'],
  ])('preserves %s version %s', (ecosystem, version) => {
    const input = {
      name: ecosystem === 'Maven' ? 'example:example' : 'example',
      ecosystem,
      version,
    };
    expect(resolvePackage(input)).toEqual(input);
    expect(packageBody(resolvePackage(input))).toEqual({
      package: { name: input.name, ecosystem },
      version,
    });
  });

  it('characterization: preserves RubyGems PURL platform qualifier and hyphenated prerelease PURLs verbatim', () => {
    for (const [purl, version] of [
      ['pkg:gem/grpc@1.54.0?platform=x86_64-linux', '1.54.0'],
      ['pkg:gem/openc3@7.0.0-rc3', '7.0.0-rc3'],
      ['pkg:gem/ember-source@1.4.0-beta.1', '1.4.0-beta.1'],
    ] as const) {
      const resolved = resolvePackage({ purl });
      expect(resolved).toMatchObject({ ecosystem: 'RubyGems', version, purl });
      expect(packageBody(resolved)).toEqual({ package: { purl } });
    }
  });

  it.each([
    ['1.54.0-x86_64-linux', '1.54.0'],
    ['1.18.9-x86_64-linux-gnu', '1.18.9'],
    ['1.18.9-x86_64-linux-musl', '1.18.9'],
    ['1.18.9-x86_64-linux-uclibc', '1.18.9'],
    ['1.18.9.rc1-x86_64-linux-gnu', '1.18.9.rc1'],
    ['2.10.2-aarch64-linux-gnu', '2.10.2'],
    ['2.10.2-aarch64-linux-musl', '2.10.2'],
    ['2.10.2-arm64-linux-gnu', '2.10.2'],
    ['2.10.2-arm-linux-gnueabihf', '2.10.2'],
    ['2.10.2-arm-linux-musleabihf', '2.10.2'],
    ['2.10.2-armv7l-linux-gnueabi', '2.10.2'],
    ['2.10.2-aarch64-linux-android', '2.10.2'],
    ['2.10.2-arm-linux-androideabi', '2.10.2'],
    ['2.10.2-i686-linux-gnu', '2.10.2'],
    ['2.10.2-i386-linux', '2.10.2'],
    ['2.10.2-x86-linux-musl', '2.10.2'],
    ['2.10.2-amd64-freebsd14', '2.10.2'],
    ['2.10.2-x86-freebsd-9', '2.10.2'],
    ['2.10.2-x86_64-openbsd7.4', '2.10.2'],
    ['2.10.2-x86_64-openbsd-7.4', '2.10.2'],
    ['2.10.2-x86_64-netbsdelf', '2.10.2'],
    ['2.10.2-x86_64-solaris-2.11', '2.10.2'],
    ['2.10.2-powerpc-aix7.2', '2.10.2'],
    ['2.10.2-ppc64le-linux-gnu', '2.10.2'],
    ['2.10.2-s390x-linux-gnu', '2.10.2'],
    ['2.10.2-sparc64-solaris2.10', '2.10.2'],
    ['2.10.2-riscv64-linux-gnu', '2.10.2'],
    ['2.10.2-mips64el-linux-gnuabi64', '2.10.2'],
    ['2.10.2-loongarch64-linux-gnu', '2.10.2'],
    ['2.10.2-ia64-hpux11', '2.10.2'],
    ['1.54.0-arm64-darwin', '1.54.0'],
    ['1.54.0-arm64-darwin-21', '1.54.0'],
    ['1.54.0-x86_64-darwin21', '1.54.0'],
    ['1.54.0-x86_64-darwin-20', '1.54.0'],
    ['1.54.0-universal-darwin-23', '1.54.0'],
    ['1.54.0-x64-mingw-ucrt', '1.54.0'],
    ['1.54.0-aarch64-mingw-ucrt', '1.54.0'],
    ['1.54.0-x64-mingw32', '1.54.0'],
    ['1.54.0-x86-mingw32', '1.54.0'],
    ['1.54.0-x86-mswin32-60', '1.54.0'],
    ['1.54.0-x64-mswin64_140', '1.54.0'],
    ['1.54.0-i386-mswin32', '1.54.0'],
    ['1.54.0-x86_64-cygwin', '1.54.0'],
    ['1.54.0-wasm32-wasi', '1.54.0'],
    ['1.54.0-wasm64-wasip1', '1.54.0'],
    ['1.54.0-universal-java-11', '1.54.0'],
    ['1.54.0-universal-dotnet4.0', '1.54.0'],
    ['1.54.0-universal-jruby', '1.54.0'],
    ['1.54.0-universal-truffleruby24', '1.54.0'],
    ['1.54.0-universal-dalvik21', '1.54.0'],
    ['1.54.0-universal-macruby0.12', '1.54.0'],
    ['1.54.0-java', '1.54.0'],
    ['1.54.0-jruby', '1.54.0'],
    ['1.54.0-truffleruby', '1.54.0'],
    ['1.54.0-ruby', '1.54.0'],
    ['1.54.0-mswin32', '1.54.0'],
    ['1.54.0-mswin32_60', '1.54.0'],
    ['1.54.0-mswin64_140', '1.54.0'],
    ['1.54.0-mingw32', '1.54.0'],
    ['1.54.0-cygwin', '1.54.0'],
    ['1.54.0-dalvik21', '1.54.0'],
    ['1.54.0-dotnet4.0', '1.54.0'],
    ['1.54.0-macruby0.12', '1.54.0'],
    ['1.54.0-X86_64-LINUX-GNU', '1.54.0'],
    ['1.54.0-Java', '1.54.0'],
  ])('strips RubyGems platform suffix %s to %s (#95)', (version, expected) => {
    for (const ecosystem of ['RubyGems', 'gem', 'rubygems']) {
      const resolved = resolvePackage({ name: 'grpc', ecosystem, version });
      expect(resolved).toMatchObject({ name: 'grpc', ecosystem: 'RubyGems', version: expected });
      expect(packageBody(resolved)).toEqual({
        package: { name: 'grpc', ecosystem: 'RubyGems' },
        version: expected,
      });
    }
  });

  it('rewrites embedded RubyGems PURL versions while preserving case, qualifiers, padding, and separate versions (#95)', () => {
    const embedded = resolvePackage({ purl: 'pkg:gem/grpc@1.54.0-x86_64-linux' });
    expect(embedded).toMatchObject({
      name: 'grpc',
      ecosystem: 'RubyGems',
      version: '1.54.0',
      purl: 'pkg:gem/grpc@1.54.0-x86_64-linux',
    });
    expect(packageBody(embedded)).toEqual({ package: { purl: 'pkg:gem/grpc@1.54.0' } });

    const mixedCase = resolvePackage({
      purl: 'pkg:gem/RedCloth@4.3.2-x86_64-linux-gnu?foo=bar#sub',
    });
    expect(packageBody(mixedCase)).toEqual({
      package: { purl: 'pkg:gem/RedCloth@4.3.2?foo=bar#sub' },
    });

    const padded = resolvePackage({ purl: 'pkg:gem/%20grpc@1.54.0-x86_64-linux' });
    expect(padded.purl).toBe('pkg:gem/%20grpc@1.54.0-x86_64-linux');
    expect(packageBody(padded)).toEqual({ package: { purl: 'pkg:gem/grpc@1.54.0' } });

    const separate = resolvePackage({ purl: 'pkg:gem/grpc', version: '1.54.0-x86_64-linux' });
    expect(packageBody(separate)).toEqual({
      package: { purl: 'pkg:gem/grpc' },
      version: '1.54.0',
    });

    // Non-RubyGems ecosystems never strip RubyGems platform suffixes.
    expect(
      resolvePackage({ name: 'example', ecosystem: 'PyPI', version: '1.54.0-x86_64-linux' })
        .version,
    ).toBe('1.54.0-x86_64-linux');
    expect(
      resolvePackage({ name: 'example', ecosystem: 'npm', version: '1.54.0-java' }).version,
    ).toBe('1.54.0-java');
  });
});

describe('linear version and name scans', () => {
  /** Least per-call CPU of three trials, each repeating the call for at least 5 ms. */
  const measure = (run: () => void) => {
    let best = Number.POSITIVE_INFINITY;
    for (let trial = 0; trial < 3; trial++) {
      const start = process.threadCpuUsage();
      let runs = 0;
      let elapsed = 0;
      do {
        run();
        runs++;
        const cpu = process.threadCpuUsage(start);
        elapsed = cpu.user + cpu.system;
      } while (elapsed < 5_000);
      best = Math.min(best, elapsed / runs);
    }
    return best;
  };

  /**
   * Double the input from 5k to 320k characters, timing the 5k call again beside each size and
   * keeping the least growth of three pairs, and fail at the first size past linear growth with
   * fourfold slack (below 256 across the full span).
   */
  const expectLinear = (runFor: (size: number) => () => void) => {
    const base = runFor(5_000);
    for (const size of [10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
      const sample = runFor(size);
      let leastGrowth = Number.POSITIVE_INFINITY;
      let leastCpu = Number.POSITIVE_INFINITY;
      for (let trial = 0; trial < 3; trial++) {
        const baseline = measure(base);
        const cpu = measure(sample);
        leastGrowth = Math.min(leastGrowth, cpu / baseline);
        leastCpu = Math.min(leastCpu, cpu);
      }
      expect(leastCpu).toBeLessThan(50_000);
      expect(leastGrowth).toBeLessThan(4 * (size / 5_000));
    }
  };

  /**
   * Assert one input's outcome, a rejection reason or a check on its resolution, and return a
   * call that repeats it.
   */
  const callFor = (
    input: PackageIdentifier,
    expected: string | ((resolved: ResolvedPackage) => void),
  ) => {
    if (typeof expected === 'string')
      expect(() => resolvePackage(input)).toThrow(
        expect.objectContaining({ data: expect.objectContaining({ reason: expected }) }),
      );
    else expected(resolvePackage(input));
    return () => {
      try {
        resolvePackage(input);
      } catch (error) {
        if (typeof expected !== 'string') throw error;
      }
    };
  };

  it.each(['plain', 'newline-ended', 'interspersed-newlines'])(
    'bounds %s caller text across a 64-fold span',
    (shape) => {
      let baseline = 0;
      for (const size of [5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
        const text =
          shape === 'plain'
            ? 'A_'.repeat(size / 2)
            : shape === 'newline-ended'
              ? `${'A_'.repeat(size / 2)}\n`
              : 'A_\n'.repeat(Math.floor(size / 3));
        const input = {
          name: text,
          ecosystem: 'npm',
          version: `1.0.0-${text.replaceAll('_', '-')}`,
        };
        const run = () => {
          if (shape === 'plain') resolvePackage(input);
          else {
            try {
              resolvePackage(input);
            } catch (error) {
              if (!(error instanceof Error)) throw error;
            }
          }
          matchesQueriedPackage(
            { name: text, ecosystem: 'crates.io' },
            { name: text, ecosystem: 'crates.io' },
          );
        };
        if (shape === 'plain') expect(resolvePackage(input).version).toBe(input.version);
        else
          expect(() => resolvePackage(input)).toThrow(
            expect.objectContaining({
              data: expect.objectContaining({ reason: 'invalid_version' }),
            }),
          );
        expect(
          matchesQueriedPackage(
            { name: text, ecosystem: 'crates.io' },
            { name: text, ecosystem: 'crates.io' },
          ),
        ).toBe(true);
        const start = process.threadCpuUsage();
        run();
        const cpu = process.threadCpuUsage(start);
        expect(cpu.user + cpu.system).toBeLessThan(50_000);
        const cost = measure(run);
        expect(cost).toBeLessThan(50_000);
        if (size === 5_000) baseline = cost;
        if (size === 320_000) expect(cost / baseline).toBeLessThan(256);
      }
    },
    0,
  );

  const debianShapes = [
    ['a point component digit run', (size: number) => `12.${'1'.repeat(size)}`, null],
    ['a digit run without a point', (size: number) => '1'.repeat(size), 'invalid_debian_distro'],
    ['repeated point components', (size: number) => '1.'.repeat(size / 2), 'invalid_debian_distro'],
    ['repeated prefixes', (size: number) => 'debian-'.repeat(size / 7), 'invalid_debian_distro'],
    [
      'one long line ending in a break',
      (size: number) => `12.${'1'.repeat(size)}\ny`,
      'invalid_debian_distro',
    ],
    [
      'breaks throughout',
      (size: number) => `${'1 \r\n'.repeat(size / 4)}1`,
      'invalid_debian_distro',
    ],
  ] as const;
  const debianRoutes = {
    'distro qualifier': (release: string): PackageIdentifier => ({
      purl: `pkg:deb/debian/a@1?distro=${encodeURIComponent(release)}`,
    }),
    'tuple suffix': (release: string): PackageIdentifier => ({
      name: 'a',
      ecosystem: `Debian:${release}`,
      version: '1',
    }),
  };

  it.each(
    Object.entries(debianRoutes).flatMap(([route, input]) =>
      debianShapes.map(([shape, build, reason]) => [route, shape, input, build, reason] as const),
    ),
  )(
    'bounds the Debian %s scan over %s across a 64-fold span',
    (_route, _shape, input, build, reason) => {
      expectLinear((size) =>
        callFor(
          input(build(size)),
          reason ?? ((resolved) => expect(resolved.ecosystem).toBe('Debian:12')),
        ),
      );
    },
    0,
  );

  it.each([
    ['a digit run without a point', (size: number) => '1'.repeat(size), false],
    ['a minor digit run before a letter', (size: number) => `3.${'1'.repeat(size)}x`, false],
    ['a patch digit run', (size: number) => `3.17.${'1'.repeat(size)}`, true],
    ['repeated prefixes', (size: number) => 'alpine-'.repeat(size / 7), false],
    ['one long line ending in a break', (size: number) => `3.${'1'.repeat(size)}\ny`, false],
    ['breaks throughout', (size: number) => `${'1 \r\n'.repeat(size / 4)}1`, false],
  ] as const)(
    'bounds the Alpine tuple suffix scan over %s across a 64-fold span',
    (_shape, build, resolves) => {
      expectLinear((size) =>
        callFor(
          { name: 'a', ecosystem: `Alpine:${build(size)}`, version: '1' },
          resolves
            ? (resolved) => expect(resolved.ecosystem).toBe('Alpine:v3.17')
            : 'alpine_release_required',
        ),
      );
    },
    0,
  );

  it.each([
    [
      'a leading %20 run in the name',
      (size: number) => `pkg:npm/${'%20'.repeat(size / 3)}lodash@4.17.20`,
      () => 'pkg:npm/lodash@4.17.20',
    ],
    [
      'a trailing %20 run in the name',
      (size: number) => `pkg:npm/lodash${'%20'.repeat(size / 3)}@4.17.20`,
      () => 'pkg:npm/lodash@4.17.20',
    ],
    [
      'a + run in distro',
      (size: number) => `pkg:deb/debian/openssl@3.0.8-1?distro=${'+'.repeat(size)}12`,
      () => 'pkg:deb/debian/openssl@3.0.8-1?distro=12',
    ],
    [
      'repeated %E2%80 in a qualifier',
      (size: number) => `pkg:npm/lodash@4.17.20?foo=%20${'%E2%80'.repeat(size / 6)}`,
      (size: number) => `pkg:npm/lodash@4.17.20?foo=${'%E2%80'.repeat(size / 6)}`,
    ],
    [
      'one long line ending in a break',
      (size: number) => `pkg:npm/lodash@4.17.20?foo=${'§1 x'.repeat(size / 4)}\ny`,
      (size: number) => `pkg:npm/lodash@4.17.20?foo=${'§1 x'.repeat(size / 4)}y`,
    ],
    [
      'breaks throughout',
      (size: number) => `pkg:npm/lodash@4.17.20?foo=${'  \r\n'.repeat(size / 4)}x`,
      () => 'pkg:npm/lodash@4.17.20?foo=x',
    ],
  ] as const)(
    'bounds the PURL padding scan over %s across a 64-fold span',
    (_shape, build, trimmed) => {
      expectLinear((size) =>
        callFor({ purl: build(size) }, (resolved) =>
          expect(packageBody(resolved)).toEqual({ package: { purl: trimmed(size) } }),
        ),
      );
    },
    0,
  );
});
