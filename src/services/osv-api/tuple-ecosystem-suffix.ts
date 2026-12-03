/**
 * @fileoverview Resolve aliases for OSV tuple ecosystem suffixes.
 * @module services/osv-api/tuple-ecosystem-suffix
 */
import { validationError } from '@cyanheads/mcp-ts-core/errors';

/** Ubuntu series from https://debian.pages.debian.net/distro-info-data/ubuntu.csv. */
const UBUNTU_RELEASES = new Map([
  ['warty', '4.10'],
  ['hoary', '5.04'],
  ['breezy', '5.10'],
  ['dapper', '6.06:LTS'],
  ['edgy', '6.10'],
  ['feisty', '7.04'],
  ['gutsy', '7.10'],
  ['hardy', '8.04:LTS'],
  ['intrepid', '8.10'],
  ['jaunty', '9.04'],
  ['karmic', '9.10'],
  ['lucid', '10.04:LTS'],
  ['maverick', '10.10'],
  ['natty', '11.04'],
  ['oneiric', '11.10'],
  ['precise', '12.04:LTS'],
  ['quantal', '12.10'],
  ['raring', '13.04'],
  ['saucy', '13.10'],
  ['trusty', '14.04:LTS'],
  ['utopic', '14.10'],
  ['vivid', '15.04'],
  ['wily', '15.10'],
  ['xenial', '16.04:LTS'],
  ['yakkety', '16.10'],
  ['zesty', '17.04'],
  ['artful', '17.10'],
  ['bionic', '18.04:LTS'],
  ['cosmic', '18.10'],
  ['disco', '19.04'],
  ['eoan', '19.10'],
  ['focal', '20.04:LTS'],
  ['groovy', '20.10'],
  ['hirsute', '21.04'],
  ['impish', '21.10'],
  ['jammy', '22.04:LTS'],
  ['kinetic', '22.10'],
  ['lunar', '23.04'],
  ['mantic', '23.10'],
  ['noble', '24.04:LTS'],
  ['oracular', '24.10'],
  ['plucky', '25.04'],
  ['questing', '25.10'],
  ['resolute', '26.04:LTS'],
  ['stonking', '26.10'],
  ['tenacious', '27.04'],
]);
const UBUNTU_RELEASE_BY_NUMBER = new Map(
  Array.from(UBUNTU_RELEASES.values(), (release) => [release.replace(':LTS', ''), release]),
);

/** Majors whose aliases can be resolved. Exact numeric keys remain open to new releases. */
const MAJOR_RELEASES = new Map([
  ['AlmaLinux', { alias: /^(?:el(\d+)|(\d+)\.\d+)$/, majors: ['8', '9', '10'], example: '9' }],
  ['Alpaquita', { alias: /^(\d+)\.\d+$/, majors: ['23', '25'], example: '23' }],
  ['Azure Linux', { alias: /^(\d+)\.0$/, majors: ['2', '3'], example: '3' }],
  ['BellSoft Hardened Containers', { alias: /^(\d+)\.\d+$/, majors: ['23', '25'], example: '23' }],
  [
    'Mageia',
    { alias: /^mga(\d+)$/, majors: ['2', '3', '4', '5', '6', '7', '8', '9', '10'], example: '9' },
  ],
  ['Rocky Linux', { alias: /^(\d+)\.\d+$/, majors: ['8', '9', '10'], example: '9' }],
]);

/** Indexed openEuler LTS families with a baseline and every service pack through this number. */
const OPENEULER_LTS_SERVICE_PACKS = new Map([
  ['20.03', 4],
  ['22.03', 4],
  ['24.03', 4],
]);

/** OSV namespaces whose first suffix segment has a stable spelling. Later segments are opaque. */
const VARIANTS = new Map([
  ['Docker Hardened Images', ['Alpine', 'Debian']],
  ['Echo', ['Go', 'Maven', 'npm', 'NuGet', 'PyPI', 'PyPi']],
  ['Red Hat Lightwell', ['Maven', 'PyPI']],
  [
    'Root',
    [
      'Alpine',
      'Cargo',
      'Composer',
      'Debian',
      'Go',
      'Maven',
      'npm',
      'NuGet',
      'PyPI',
      'Ruby',
      'Ubuntu',
    ],
  ],
  [
    'TuxCare',
    [
      'AlmaLinux',
      'CentOS',
      'CentOS-Stream',
      'Debian',
      'Maven',
      'npm',
      'OracleLinux',
      'Packagist',
      'PyPI',
      'RHEL',
      'Ubuntu',
    ],
  ],
]);

function invalidSuffix(base: string, suffix: string, guide: string): never {
  throw validationError(
    `Ecosystem "${base}:${suffix}" does not name one release or variant. ${guide}`,
    {
      reason: 'invalid_ecosystem_suffix',
    },
  );
}

function ubuntuSuffix(suffix: string): string {
  const guide = 'Use a release or codename such as Ubuntu:22.04:LTS or Ubuntu:jammy.';
  const explicit = /^(Pro:)?(\d{1,2}\.\d{2})(:LTS)?$/i.exec(suffix);
  if (explicit) {
    const [, pro, number = '', lts] = explicit;
    if (lts && UBUNTU_RELEASE_BY_NUMBER.get(number) === number) {
      return invalidSuffix(
        'Ubuntu',
        suffix,
        `Use Ubuntu:${pro ? 'Pro:' : ''}${number} for this non-LTS release.`,
      );
    }
    return `${pro ? 'Pro:' : ''}${number}${lts ? ':LTS' : ''}`;
  }
  const alias = /^(Pro:)?(?:ubuntu-)?([a-z]+|\d{1,2}\.\d{2})(?:\.(\d+))?(?::(LTS))?$/i.exec(suffix);
  if (alias) {
    const [, pro, value = '', , lts] = alias;
    const release = UBUNTU_RELEASES.get(value.toLowerCase()) ?? UBUNTU_RELEASE_BY_NUMBER.get(value);
    if (release && (!lts || release.endsWith(':LTS'))) return `${pro ? 'Pro:' : ''}${release}`;
    return invalidSuffix('Ubuntu', suffix, guide);
  }
  // Preserve the open namespace used for variants such as Pro:FIPS-updates and Nvidia-BlueField.
  if (/^[^:]+:.+/.test(suffix)) return suffix;
  return invalidSuffix('Ubuntu', suffix, guide);
}

/** Resolve only the recognized release and variant spellings of a canonical base. */
export function tupleEcosystemSuffix(base: string, suffix: string): string {
  if (base === 'Ubuntu') return ubuntuSuffix(suffix);

  const major = MAJOR_RELEASES.get(base);
  if (major) {
    if (/^\d+$/.test(suffix)) return suffix;
    if (
      (base === 'Alpaquita' || base === 'BellSoft Hardened Containers') &&
      suffix.toLowerCase() === 'stream'
    )
      return 'stream';
    const match = major.alias.exec(suffix.toLowerCase());
    const release = match?.[1] ?? match?.[2];
    if (release && major.majors.includes(release)) return release;
    return invalidSuffix(base, suffix, `Use a major release such as ${base}:${major.example}.`);
  }

  if (base === 'openEuler') {
    if (/^\d{2}\.\d{2}-LTS(?:-SP\d+)?$/i.test(suffix)) return suffix.toUpperCase();
    const servicePacks = OPENEULER_LTS_SERVICE_PACKS.get(suffix);
    if (servicePacks === undefined) return suffix;
    const baseline = `openEuler:${suffix}-LTS`;
    const choices = [
      baseline,
      ...Array.from({ length: servicePacks }, (_, index) => `${baseline}-SP${index + 1}`),
    ];
    return invalidSuffix(base, suffix, `Choose the exact key: ${choices.join(', ')}.`);
  }

  if (base === 'openSUSE') {
    if (suffix.toLowerCase() === 'tumbleweed') return 'Tumbleweed';
    const leap = /^leap( micro)? (\d+\.\d+)( nonfree)?$/i.exec(suffix);
    if (leap) return `Leap${leap[1] ? ' Micro' : ''} ${leap[2]}${leap[3] ? ' NonFree' : ''}`;
  }

  if (base === 'SUSE') {
    const enterprise = /^linux enterprise (server|desktop) (\d+(?:\.\d+)?)( sp\d+)?(-ltss)?$/i.exec(
      suffix,
    );
    if (enterprise) {
      const family = enterprise[1]?.toLowerCase() === 'server' ? 'Server' : 'Desktop';
      return `Linux Enterprise ${family} ${enterprise[2]}${enterprise[3]?.toUpperCase() ?? ''}${enterprise[4]?.toUpperCase() ?? ''}`;
    }
  }

  const variants = VARIANTS.get(base);
  if (!variants) return suffix;
  const separator = suffix.indexOf(':');
  const variant = separator === -1 ? suffix : suffix.slice(0, separator);
  if (variants.includes(variant)) return suffix;
  const matches = variants.filter((known) => known.toLowerCase() === variant.toLowerCase());
  if (matches.length > 1) {
    return invalidSuffix(
      base,
      suffix,
      `Choose the exact variant: ${matches.map((known) => `${base}:${known}`).join(' or ')}.`,
    );
  }
  return matches[0] === undefined ? suffix : matches[0] + suffix.slice(variant.length);
}
