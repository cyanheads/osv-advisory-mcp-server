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

/**
 * Releases verified as populated under `Ubuntu:Pro` in OSV.dev. Unpopulated plain `Ubuntu:Pro`
 * releases keep canonical normalization and query `Ubuntu:<MM.YY>` on the wire, but set
 * `unverified: true` so empty streams never read clean.
 */
const UBUNTU_PRO_VERIFIED_RELEASES: ReadonlySet<string> = new Set([
  '14.04:LTS',
  '16.04:LTS',
  '18.04:LTS',
  '20.04:LTS',
  '22.04:LTS',
  '24.04:LTS',
  '25.10',
  '26.04:LTS',
]);

function resolvedUbuntuProSuffix(release: string): ResolvedEcosystemSuffix {
  return UBUNTU_PRO_VERIFIED_RELEASES.has(release)
    ? { suffix: `Pro:${release}` }
    : { suffix: `Pro:${release}`, unverified: true };
}

interface VerifiedUbuntuVariant {
  canonical: string;
  example: string;
  family?: 'fips';
  releases: ReadonlySet<string>;
}

/**
 * Verified Ubuntu variant prefixes mapped from lowercased spelling to canonical OSV casing and
 * the LTS releases verified as populated in OSV.dev.
 */
const UBUNTU_VERIFIED_VARIANTS: ReadonlyMap<string, VerifiedUbuntuVariant> = new Map([
  [
    'pro:fips',
    {
      canonical: 'Pro:FIPS',
      example: '20.04:LTS',
      family: 'fips',
      releases: new Set(['16.04:LTS', '18.04:LTS', '20.04:LTS']),
    },
  ],
  [
    'pro:fips-updates',
    {
      canonical: 'Pro:FIPS-updates',
      example: '22.04:LTS',
      family: 'fips',
      releases: new Set(['16.04:LTS', '18.04:LTS', '20.04:LTS', '22.04:LTS', '24.04:LTS']),
    },
  ],
  [
    'pro:fips-preview',
    {
      canonical: 'Pro:FIPS-preview',
      example: '22.04:LTS',
      family: 'fips',
      releases: new Set(['22.04:LTS']),
    },
  ],
  [
    'pro:realtime',
    {
      canonical: 'Pro:Realtime',
      example: '22.04:LTS',
      releases: new Set(['22.04:LTS', '24.04:LTS']),
    },
  ],
  [
    'nvidia-bluefield',
    {
      canonical: 'Nvidia-BlueField',
      example: '22.04:LTS',
      releases: new Set(['22.04:LTS', '24.04:LTS']),
    },
  ],
]);

/**
 * Verified Canonical slash-form Ubuntu PURL `distro` prefixes (`<prefix>/<lts-codename>`) mapped
 * to their canonical Ubuntu suffix prefix before `:<MM.YY>:LTS`. `trusty/esm` is handled
 * explicitly because `<codename>/esm` exists only for `trusty`.
 */
const UBUNTU_SLASH_QUALIFIER_PREFIXES: ReadonlyMap<string, string> = new Map([
  ['esm-infra', 'Pro'],
  ['esm-infra-legacy', 'Pro'],
  ['esm-apps', 'Pro'],
  ['esm-apps-legacy', 'Pro'],
  ['fips', 'Pro:FIPS'],
  ['fips-updates', 'Pro:FIPS-updates'],
  ['fips-preview', 'Pro:FIPS-preview'],
  ['realtime', 'Pro:Realtime'],
  ['bluefield', 'Nvidia-BlueField'],
]);

const MAX_UBUNTU_SLASH_SEGMENT_LENGTH = 32;
const UBUNTU_RELEASE_PATTERN = /^\d{1,2}\.\d{2}$/;
const UBUNTU_HINT_RELEASE_PATTERN = /^(?:ubuntu-)?(\d{1,2}\.\d{2})(?:\.\d+)?$/i;
const UBUNTU_VARIANT_PATTERN = /^[A-Za-z][A-Za-z0-9-]*$/;

/** Whether an Ubuntu suffix came from a tuple ecosystem or a PURL `distro` qualifier. */
export type EcosystemSuffixSource = 'tuple' | 'qualifier';

function ubuntuDefaultGuide(source: EcosystemSuffixSource): string {
  return source === 'qualifier'
    ? 'Use a release or codename distro qualifier such as ubuntu-22.04, jammy, or 22.04:LTS, or a tuple with ecosystem Ubuntu:22.04:LTS.'
    : 'Use a release or codename such as Ubuntu:22.04:LTS or Ubuntu:jammy.';
}

function ubuntuVerifiedExampleGuide(
  verified: VerifiedUbuntuVariant,
  source: EcosystemSuffixSource,
): string {
  return source === 'qualifier'
    ? `Use a verified release-qualified distro qualifier such as ${verified.canonical}:${verified.example}, or a tuple with ecosystem Ubuntu:${verified.canonical}:${verified.example}.`
    : `Use a verified release-qualified key such as Ubuntu:${verified.canonical}:${verified.example}.`;
}

function ubuntuUseHint(value: string, source: EcosystemSuffixSource): string {
  return source === 'qualifier'
    ? `Use distro=${value}, or a tuple with ecosystem Ubuntu:${value}.`
    : `Use Ubuntu:${value}.`;
}

function ubuntuNonLtsHint(value: string, source: EcosystemSuffixSource): string {
  return source === 'qualifier'
    ? `Use distro=${value} for this non-LTS release, or a tuple with ecosystem Ubuntu:${value}.`
    : `Use Ubuntu:${value} for this non-LTS release.`;
}

function formatUbuntuChoices(values: readonly string[], prefix: string): string {
  const formatted = values.map((value) => `${prefix}${value}`);
  if (formatted.length <= 2) return formatted.join(' or ');
  return `${formatted.slice(0, -1).join(', ')}, or ${formatted.at(-1)}`;
}

function ubuntuChoicesHint(values: readonly string[], source: EcosystemSuffixSource): string {
  return source === 'qualifier'
    ? `Use ${formatUbuntuChoices(values, 'distro=')}, or a tuple with ecosystem ${formatUbuntuChoices(values, 'Ubuntu:')}.`
    : `Use ${formatUbuntuChoices(values, 'Ubuntu:')}.`;
}

/** Resolved tuple ecosystem suffix plus whether an Ubuntu variant or variant-release stream is unverified. */
export interface ResolvedEcosystemSuffix {
  suffix: string;
  unverified?: true;
}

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

function invalidUbuntuSuffix(suffix: string, guide: string, source: EcosystemSuffixSource): never {
  if (source === 'qualifier') {
    throw validationError(
      `Ubuntu PURL distro qualifier "${suffix}" does not name one release or variant. ${guide}`,
      { reason: 'invalid_ecosystem_suffix' },
    );
  }
  return invalidSuffix('Ubuntu', suffix, guide);
}

type UbuntuParseResult = ResolvedEcosystemSuffix | { nonLts: string };

function tryParseUbuntuSlashQualifier(suffix: string): UbuntuParseResult | undefined {
  const slash = suffix.indexOf('/');
  if (
    slash <= 0 ||
    slash > MAX_UBUNTU_SLASH_SEGMENT_LENGTH ||
    suffix.length - slash - 1 <= 0 ||
    suffix.length - slash - 1 > MAX_UBUNTU_SLASH_SEGMENT_LENGTH ||
    suffix.indexOf('/', slash + 1) !== -1
  ) {
    return undefined;
  }
  const prefix = suffix.slice(0, slash).toLowerCase();
  const tail = suffix.slice(slash + 1).toLowerCase();
  if (prefix === 'trusty' && tail === 'esm') return { suffix: 'Pro:14.04:LTS' };
  const targetPrefix = UBUNTU_SLASH_QUALIFIER_PREFIXES.get(prefix);
  if (targetPrefix === undefined) return undefined;
  const release = UBUNTU_RELEASES.get(tail);
  if (release === undefined) return undefined;
  if (!release.endsWith(':LTS')) return { nonLts: release };
  return tryParseUbuntuSuffix(`${targetPrefix}:${release}`);
}

function tryParseUbuntuSuffix(suffix: string): UbuntuParseResult | undefined {
  const explicit = /^(Pro:)?(\d{1,2}\.\d{2})(:LTS)?$/i.exec(suffix);
  if (explicit) {
    const [, pro, number = '', lts] = explicit;
    const known = UBUNTU_RELEASE_BY_NUMBER.get(number);
    if (lts && known === number) {
      return {
        nonLts: pro && UBUNTU_PRO_VERIFIED_RELEASES.has(number) ? `Pro:${number}` : number,
      };
    }
    if (pro) {
      const resolved = known?.endsWith(':LTS') ? known : `${number}${lts ? ':LTS' : ''}`;
      return resolvedUbuntuProSuffix(resolved);
    }
    return { suffix: `${number}${lts ? ':LTS' : ''}` };
  }

  const alias = /^(Pro:)?(?:ubuntu-)?([a-z]+|\d{1,2}\.\d{2})(?:\.(\d+))?(?::(LTS))?$/i.exec(suffix);
  if (alias) {
    const [, pro, value = '', , lts] = alias;
    const release = UBUNTU_RELEASES.get(value.toLowerCase()) ?? UBUNTU_RELEASE_BY_NUMBER.get(value);
    if (release) {
      if (!lts || release.endsWith(':LTS')) {
        return pro ? resolvedUbuntuProSuffix(release) : { suffix: release };
      }
      return {
        nonLts: pro && UBUNTU_PRO_VERIFIED_RELEASES.has(release) ? `Pro:${release}` : release,
      };
    }
    return undefined;
  }

  const parts = suffix.split(':', 5);
  const hasPro = parts[0]?.toLowerCase() === 'pro';
  const index = hasPro ? 1 : 0;
  const variant = parts[index];
  const release = parts[index + 1];
  const ltsSegment = parts[index + 2];
  const validLength =
    parts.length === index + 2 ||
    (parts.length === index + 3 && ltsSegment?.toLowerCase() === 'lts');
  if (!validLength || variant === undefined || release === undefined) return undefined;
  if (!UBUNTU_VARIANT_PATTERN.test(variant) || !UBUNTU_RELEASE_PATTERN.test(release)) {
    return undefined;
  }
  const lowerVariant = variant.toLowerCase();
  if (
    lowerVariant === 'ubuntu' ||
    lowerVariant === 'pro' ||
    lowerVariant === 'lts' ||
    UBUNTU_RELEASES.has(lowerVariant)
  ) {
    return undefined;
  }

  const hasLts = parts.length === index + 3;
  const known = UBUNTU_RELEASE_BY_NUMBER.get(release);
  const verified = UBUNTU_VERIFIED_VARIANTS.get(`${hasPro ? 'pro:' : ''}${lowerVariant}`);
  if (hasLts && known === release) {
    return { nonLts: release };
  }
  if (verified !== undefined) {
    const normalizedRelease = hasLts ? `${release}:LTS` : (known ?? release);
    const resolved = `${verified.canonical}:${normalizedRelease}`;
    return verified.releases.has(normalizedRelease)
      ? { suffix: resolved }
      : { suffix: resolved, unverified: true };
  }
  return {
    suffix: `${hasPro ? 'Pro:' : ''}${variant}:${release}${hasLts ? ':LTS' : ''}`,
    unverified: true,
  };
}

function extractUbuntuRelease(segment: string): { number: string; known?: string } | undefined {
  const lower = segment.toLowerCase();
  const codename = lower.startsWith('ubuntu-') ? lower.slice('ubuntu-'.length) : lower;
  const byName = UBUNTU_RELEASES.get(codename);
  if (byName !== undefined) {
    const number = byName.endsWith(':LTS') ? byName.slice(0, -':LTS'.length) : byName;
    return { number, known: byName };
  }
  const match = UBUNTU_HINT_RELEASE_PATTERN.exec(segment);
  if (!match?.[1]) return undefined;
  const number = match[1];
  const known = UBUNTU_RELEASE_BY_NUMBER.get(number);
  return known === undefined ? { number } : { number, known };
}

function sameReleaseVariantHint(
  verified: VerifiedUbuntuVariant,
  release: { number: string; known?: string },
  source: EcosystemSuffixSource,
): string {
  const { number, known } = release;
  if (known === undefined) return ubuntuUseHint(number, source);
  if (!known.endsWith(':LTS')) return ubuntuNonLtsHint(number, source);
  if (verified.releases.has(known)) {
    return ubuntuUseHint(`${verified.canonical}:${known}`, source);
  }
  if (verified.family !== undefined) {
    const siblings: string[] = [];
    for (const candidate of UBUNTU_VERIFIED_VARIANTS.values()) {
      if (
        candidate !== verified &&
        candidate.family === verified.family &&
        candidate.releases.has(known)
      ) {
        siblings.push(`${candidate.canonical}:${known}`);
      }
    }
    if (siblings.length > 0) return ubuntuChoicesHint(siblings, source);
  }
  return ubuntuChoicesHint(
    [number, UBUNTU_PRO_VERIFIED_RELEASES.has(known) ? `Pro:${known}` : known],
    source,
  );
}

function ubuntuCanonicalHint(suffix: string, source: EcosystemSuffixSource): string {
  if (suffix.length > 128) return ubuntuDefaultGuide(source);
  const rawParts = suffix.split(':', 7);
  if (rawParts.length > 6) return ubuntuDefaultGuide(source);
  const parts = rawParts.filter(Boolean);
  if (parts.length === 0) return ubuntuDefaultGuide(source);

  if (parts.length < rawParts.length) {
    const cleaned = tryParseUbuntuSuffix(parts.join(':'));
    if (cleaned && 'suffix' in cleaned && !cleaned.unverified) {
      return ubuntuUseHint(cleaned.suffix, source);
    }
    if (cleaned && 'nonLts' in cleaned) {
      return ubuntuNonLtsHint(cleaned.nonLts, source);
    }
  }

  const hasPro = parts.some((part) => part.toLowerCase() === 'pro');
  const nonMeta = parts.filter((part) => {
    const lower = part.toLowerCase();
    return lower !== 'ubuntu' && lower !== 'pro' && lower !== 'lts';
  });

  for (const segment of nonMeta) {
    const lower = segment.toLowerCase();
    const verified =
      UBUNTU_VERIFIED_VARIANTS.get(`${hasPro ? 'pro:' : ''}${lower}`) ??
      UBUNTU_VERIFIED_VARIANTS.get(lower);
    if (verified) {
      for (const candidate of nonMeta) {
        if (candidate === segment) continue;
        const release = extractUbuntuRelease(candidate);
        if (release !== undefined) {
          return sameReleaseVariantHint(verified, release, source);
        }
      }
      return ubuntuVerifiedExampleGuide(verified, source);
    }
  }

  const hasLts = parts.some((part) => part.toLowerCase() === 'lts');
  for (const segment of nonMeta) {
    const lower = segment.toLowerCase();
    const byName = UBUNTU_RELEASES.get(lower);
    const byNumber = UBUNTU_RELEASE_BY_NUMBER.get(segment);
    if (byName || byNumber || UBUNTU_RELEASE_PATTERN.test(segment)) {
      const canonical = byName ?? byNumber ?? (hasLts ? `${segment}:LTS` : segment);
      if (hasLts && (byName || byNumber) && !canonical.endsWith(':LTS')) {
        return ubuntuNonLtsHint(
          hasPro && nonMeta.length === 1 && UBUNTU_PRO_VERIFIED_RELEASES.has(canonical)
            ? `Pro:${canonical}`
            : canonical,
          source,
        );
      }
      if (hasPro && UBUNTU_PRO_VERIFIED_RELEASES.has(canonical)) {
        return ubuntuUseHint(`Pro:${canonical}`, source);
      }
      if (hasLts && canonical.endsWith(':LTS')) return ubuntuUseHint(canonical, source);
      if (byName) return ubuntuUseHint(byName, source);
      if (byNumber?.endsWith(':LTS')) return ubuntuChoicesHint([segment, byNumber], source);
      return ubuntuUseHint(canonical, source);
    }
  }

  return ubuntuDefaultGuide(source);
}

function ubuntuSuffix(suffix: string, source: EcosystemSuffixSource): ResolvedEcosystemSuffix {
  const parsed =
    (source === 'qualifier' ? tryParseUbuntuSlashQualifier(suffix) : undefined) ??
    tryParseUbuntuSuffix(suffix);
  if (parsed) {
    if ('suffix' in parsed) return parsed;
    return invalidUbuntuSuffix(suffix, ubuntuNonLtsHint(parsed.nonLts, source), source);
  }
  return invalidUbuntuSuffix(suffix, ubuntuCanonicalHint(suffix, source), source);
}

/** Resolve only the recognized release and variant spellings of a canonical base. */
export function tupleEcosystemSuffix(
  base: string,
  suffix: string,
  source: EcosystemSuffixSource = 'tuple',
): ResolvedEcosystemSuffix {
  if (base === 'Ubuntu') return ubuntuSuffix(suffix, source);

  const major = MAJOR_RELEASES.get(base);
  if (major) {
    if (/^\d+$/.test(suffix)) return { suffix };
    if (
      (base === 'Alpaquita' || base === 'BellSoft Hardened Containers') &&
      suffix.toLowerCase() === 'stream'
    )
      return { suffix: 'stream' };
    const match = major.alias.exec(suffix.toLowerCase());
    const release = match?.[1] ?? match?.[2];
    if (release && major.majors.includes(release)) return { suffix: release };
    return invalidSuffix(base, suffix, `Use a major release such as ${base}:${major.example}.`);
  }

  if (base === 'openEuler') {
    if (/^\d{2}\.\d{2}-LTS(?:-SP\d+)?$/i.test(suffix)) return { suffix: suffix.toUpperCase() };
    const servicePacks = OPENEULER_LTS_SERVICE_PACKS.get(suffix);
    if (servicePacks === undefined) return { suffix };
    const baseline = `openEuler:${suffix}-LTS`;
    const choices = [
      baseline,
      ...Array.from({ length: servicePacks }, (_, index) => `${baseline}-SP${index + 1}`),
    ];
    return invalidSuffix(base, suffix, `Choose the exact key: ${choices.join(', ')}.`);
  }

  if (base === 'openSUSE') {
    if (suffix.toLowerCase() === 'tumbleweed') return { suffix: 'Tumbleweed' };
    const leap = /^leap( micro)? (\d+\.\d+)( nonfree)?$/i.exec(suffix);
    if (leap) {
      return { suffix: `Leap${leap[1] ? ' Micro' : ''} ${leap[2]}${leap[3] ? ' NonFree' : ''}` };
    }
  }

  if (base === 'SUSE') {
    const enterprise = /^linux enterprise (server|desktop) (\d+(?:\.\d+)?)( sp\d+)?(-ltss)?$/i.exec(
      suffix,
    );
    if (enterprise) {
      const family = enterprise[1]?.toLowerCase() === 'server' ? 'Server' : 'Desktop';
      return {
        suffix: `Linux Enterprise ${family} ${enterprise[2]}${enterprise[3]?.toUpperCase() ?? ''}${enterprise[4]?.toUpperCase() ?? ''}`,
      };
    }
  }

  const variants = VARIANTS.get(base);
  if (!variants) return { suffix };
  const separator = suffix.indexOf(':');
  const variant = separator === -1 ? suffix : suffix.slice(0, separator);
  if (variants.includes(variant)) return { suffix };
  const matches = variants.filter((known) => known.toLowerCase() === variant.toLowerCase());
  if (matches.length > 1) {
    return invalidSuffix(
      base,
      suffix,
      `Choose the exact variant: ${matches.map((known) => `${base}:${known}`).join(' or ')}.`,
    );
  }
  return { suffix: matches[0] === undefined ? suffix : matches[0] + suffix.slice(variant.length) };
}
