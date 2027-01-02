/**
 * @fileoverview Translate standards-parsed PURLs using OSV's Go PURL registry.
 * @module services/osv-api/package-identifier
 */
import { validationError } from '@cyanheads/mcp-ts-core/errors';
import { PackageURL } from 'packageurl-js';
import { canonicalEcosystem, NO_SUFFIX_ECOSYSTEMS } from './ecosystem-catalog.js';
import { isSemver } from './local-version-match.js';
import { type EcosystemSuffixSource, tupleEcosystemSuffix } from './tuple-ecosystem-suffix.js';
import { ubuntuMappingRelease } from './ubuntu-source-resolution.js';

type TupleIdentifier = { name: string; ecosystem: string; version: string; purl?: never };
type PurlIdentifier = {
  purl: string;
  version?: string | undefined;
  name?: never;
  ecosystem?: never;
};

/** The two accepted package-version identifiers. */
export type PackageIdentifier = TupleIdentifier | PurlIdentifier;

type PackageWide = (Omit<TupleIdentifier, 'version'> | Omit<PurlIdentifier, 'version'>) & {
  version: null;
};

/** Matcher coordinate plus original PURL and optional native PURL wire identity. */
export interface ResolvedPackage {
  ecosystem: string;
  /** Omit the separate upstream version when it was embedded in the PURL. */
  embeddedVersion?: boolean;
  /** Case-preserved `<owner>/<repo>` for `GitHub Actions` lookups paired with `pkg:github` PURLs. */
  githubActionsName?: string;
  name: string;
  purl?: string;
  /** Go module path without `#subpath` for deps.dev release checks on `pkg:golang/` subpackage PURLs. */
  releaseName?: string;
  /** Lowercased non-`ruby` RubyGems platform preserved for RubyGems.org fallback on deps.dev misses. */
  rubygemsPlatform?: string;
  /** True when an Ubuntu tuple or PURL used an unverified variant or variant-release suffix. */
  unverifiedEcosystemSuffix?: true;
  version: string;
  /** Absent when the effective coordinate must be sent as a tuple. */
  wirePurl?: string;
}

/** Null selects package-wide matching. Batch identifiers always resolve to exact pins. */
export type PackageLookup = Omit<ResolvedPackage, 'version'> & { version: string | null };

const ECOSYSTEMS: Record<string, string> = {
  bitnami: 'Bitnami',
  cran: 'CRAN',
  conan: 'ConanCenter',
  hackage: 'Hackage',
  hex: 'Hex',
  julia: 'Julia',
  nuget: 'NuGet',
  generic: 'OSS-Fuzz',
  github: 'GIT',
  pub: 'Pub',
  pypi: 'PyPI',
  gem: 'RubyGems',
  swift: 'SwiftURL',
  cargo: 'crates.io',
  npm: 'npm',
  opam: 'opam',
  dhi: 'Docker Hardened Images',
  golang: 'Go',
  maven: 'Maven',
  gradle: 'Maven',
  'apk/chainguard': 'Chainguard',
  composer: 'Packagist',
  'apk/minimos': 'MinimOS',
  'apk/wolfi': 'Wolfi',
  'deb/echo': 'Echo',
  'deb/ubuntu': 'Ubuntu',
  'deb/debian': 'Debian',
  'rpm/almalinux': 'AlmaLinux',
  'rpm/azure-linux': 'Azure Linux',
  'rpm/mageia': 'Mageia',
  'rpm/openeuler': 'openEuler',
  'rpm/opensuse': 'openSUSE',
  'rpm/redhat': 'Red Hat',
  'rpm/rocky-linux': 'Rocky Linux',
  'rpm/suse': 'SUSE',
  'apk/alpaquita': 'Alpaquita',
  'apk/alpine': 'Alpine',
  'apk/bellsoft-hardened-containers': 'BellSoft Hardened Containers',
  'apk/dhi': 'Docker Hardened Images',
  'deb/dhi': 'Docker Hardened Images',
};
/**
 * Debian releases by codename, numbered as distro-info-data numbers them: the
 * `Debian:<release>` suffixes OSV's Debian converters write. Releases before 7 keep a
 * minor component (`4.0`); later releases are a bare major (`12`).
 */
const DEBIAN_RELEASES = new Map([
  ['buzz', '1.1'],
  ['rex', '1.2'],
  ['bo', '1.3'],
  ['hamm', '2.0'],
  ['slink', '2.1'],
  ['potato', '2.2'],
  ['woody', '3.0'],
  ['sarge', '3.1'],
  ['etch', '4.0'],
  ['lenny', '5.0'],
  ['squeeze', '6.0'],
  ['wheezy', '7'],
  ['jessie', '8'],
  ['stretch', '9'],
  ['buster', '10'],
  ['bullseye', '11'],
  ['bookworm', '12'],
  ['trixie', '13'],
  ['forky', '14'],
  ['duke', '15'],
]);
const DEBIAN_RELEASE_NUMBERS = new Set(DEBIAN_RELEASES.values());
/** Each major to the releases carrying it: `4` → `4.0`, `2` → `2.0`, `2.1`, `2.2`. */
const DEBIAN_MAJORS = new Map<string, string[]>();
for (const release of DEBIAN_RELEASE_NUMBERS) {
  const major = release.split('.')[0] ?? release;
  DEBIAN_MAJORS.set(major, [...(DEBIAN_MAJORS.get(major) ?? []), release]);
}

/**
 * The release a lowercased Debian distro qualifier without its `debian-` prefix selects:
 * a codename, a release, a release plus one numeric point component (`12.4`, `6.0.10`),
 * or a bare major that only one release carries (`4` → `4.0`; `2` names three).
 */
function debianRelease(value: string): string | undefined {
  const named = DEBIAN_RELEASES.get(value);
  if (named !== undefined) return named;
  if (DEBIAN_RELEASE_NUMBERS.has(value)) return value;
  const owners = DEBIAN_MAJORS.get(value);
  if (owners?.length === 1) return owners[0];
  const dot = value.lastIndexOf('.');
  if (dot <= 0 || !numericIdentifier(value.slice(dot + 1))) return undefined;
  const release = value.slice(0, dot);
  return DEBIAN_RELEASE_NUMBERS.has(release) ? release : undefined;
}

/**
 * The release a Debian PURL distro qualifier or tuple suffix selects, in any case and with an
 * optional `debian-` prefix. A value naming no single release fails before any request, with
 * guidance worded for where the caller wrote it.
 */
function resolveDebianRelease(distro: string, form: 'qualifier' | 'suffix'): string {
  const folded = distro.toLowerCase();
  const value = folded.startsWith('debian-') ? folded.slice('debian-'.length) : folded;
  const release = debianRelease(value);
  if (release !== undefined) return release;
  // A bare major several releases carry (`2`) names them, so the hint never points elsewhere.
  const candidates = DEBIAN_MAJORS.get(value);
  if (candidates !== undefined && candidates.length > 1) {
    const names = `Debian ${value} names several releases (${candidates.join(', ')}). Provide one of them, a point release of it, or its codename`;
    throw validationError(
      form === 'qualifier'
        ? `${names}, or use a release-qualified tuple such as Debian:${candidates[0]}.`
        : `${names}, such as Debian:${candidates[0]}.`,
      { reason: 'invalid_debian_distro' },
    );
  }
  throw validationError(
    form === 'qualifier'
      ? 'Provide a Debian release, point release, or codename, such as debian-12, debian-12.4, or bookworm, or use a release-qualified tuple such as Debian:12.'
      : 'Provide a Debian release, point release, or codename as the suffix, such as Debian:12, Debian:12.4, or Debian:bookworm.',
    { reason: 'invalid_debian_distro' },
  );
}

/**
 * The release OSV's own PURL parser reads from a lowercased distro qualifier
 * (google/osv.dev go/purl/ecosystem_debian.go): a codename becomes its release without a
 * `.0` minor, so `etch` reads as `4`, and any other value is read as written.
 */
function osvDebianRelease(folded: string): string {
  const release = DEBIAN_RELEASES.get(folded);
  if (release === undefined) return folded;
  return release.endsWith('.0') ? release.slice(0, -'.0'.length) : release;
}

function numericIdentifier(value: string): boolean {
  return value.length > 0 && !/[^0-9]/.test(value);
}

const MAX_RUBY_PLATFORM_SEGMENT_LENGTH = 32;

const RUBY_EXACT_CPUS = new Set([
  'x86_64',
  'x64',
  'x86',
  'amd64',
  'aarch64',
  'universal',
  'loongarch64',
  'wasm32',
  'wasm64',
  'ia64',
]);

const RUBY_SINGLE_PLATFORMS = new Set([
  'java',
  'jruby',
  'truffleruby',
  'ruby',
  'mingw32',
  'cygwin',
]);

const RUBY_VERSIONED_SINGLE_PLATFORMS = new Set([
  'mswin32',
  'mswin64',
  'java',
  'truffleruby',
  'dalvik',
  'dotnet',
  'macruby',
]);

const RUBY_VERSIONED_OSES = new Set([
  'darwin',
  'freebsd',
  'openbsd',
  'netbsd',
  'netbsdelf',
  'solaris',
  'aix',
  'hpux',
  'java',
  'truffleruby',
  'dalvik',
  'dotnet',
  'macruby',
]);

function isAsciiDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isAsciiAlnum(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAsciiHex(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 70) || // A-F
    (code >= 97 && code <= 102) // a-f
  );
}

/** True when `version` is a full 40-char SHA-1 or 64-char SHA-256 hex Git commit hash. */
function isFullCommitHash(version: string): boolean {
  const len = version.length;
  if (len !== 40 && len !== 64) return false;
  for (let i = 0; i < len; i++) {
    if (!isAsciiHex(version.charCodeAt(i))) return false;
  }
  return true;
}

function stripOuterSlashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) === 47) start++;
  while (end > start && value.charCodeAt(end - 1) === 47) end--;
  return value.slice(start, end);
}

/** Single-segment GitHub owner or repository name: `[A-Za-z0-9._-]+`, never `.` or `..`. */
function isValidGitHubSegment(value: string): boolean {
  if (value.length === 0 || value === '.' || value === '..') return false;
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (!isAsciiAlnum(code) && code !== 45 && code !== 46 && code !== 95) return false;
  }
  return true;
}

/** True only for `http:` / `https:` URLs pointing at the root of `github.com` with no port, credentials, query, or fragment. */
function isPublicGitHubRepositoryUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      (url.protocol === 'https:' || url.protocol === 'http:') &&
      url.hostname.toLowerCase() === 'github.com' &&
      url.port === '' &&
      url.username === '' &&
      url.password === '' &&
      (url.pathname === '' || url.pathname === '/') &&
      url.search === '' &&
      url.hash === ''
    );
  } catch {
    return false;
  }
}

function isDottedNumericVersion(value: string): boolean {
  return /^\d+(?:\.\d+)*$/.test(value);
}

function isRubyPlatformCpu(segment: string): boolean {
  return (
    RUBY_EXACT_CPUS.has(segment) ||
    /^i[3-6]86$/.test(segment) ||
    /^(?:arm|ppc|powerpc|s390|sparc|riscv|mips)[a-z0-9]*$/.test(segment)
  );
}

function isRubyPlatformOs(segment: string): boolean {
  return (
    segment === 'linux' ||
    segment === 'cygwin' ||
    segment === 'jruby' ||
    /^mingw[a-z0-9]*$/.test(segment) ||
    /^mswin(?:32|64)(?:_\d+|\d+)?$/.test(segment) ||
    /^wasi[a-z0-9.]*$/.test(segment) ||
    /^netbsd(?:elf)?(?:\d+(?:\.\d+)*)?$/.test(segment) ||
    /^(?:darwin|freebsd|openbsd|solaris|aix|hpux|java|truffleruby|dalvik|dotnet|macruby)(?:\d+(?:\.\d+)*)?$/.test(
      segment,
    )
  );
}

function isRubyPlatformOsWithTail(osSegment: string, tailSegment: string): boolean {
  if (osSegment === 'linux') {
    return /^(?:gnu(?:e?abi[a-z0-9]*)?|musl(?:eabi[a-z0-9]*)?|uclibc(?:eabi[a-z0-9]*)?|android[a-z0-9]*)$/.test(
      tailSegment,
    );
  }
  if (osSegment === 'mingw') {
    return (
      tailSegment === 'ucrt' || tailSegment === 'msvcrt' || isDottedNumericVersion(tailSegment)
    );
  }
  if (osSegment === 'mswin32' || osSegment === 'mswin64') {
    return /^\d+$/.test(tailSegment);
  }
  if (osSegment === 'wasi') {
    return /^[a-z0-9.]+$/.test(tailSegment);
  }
  return RUBY_VERSIONED_OSES.has(osSegment) && isDottedNumericVersion(tailSegment);
}

function isRubySinglePlatform(segment: string): boolean {
  return (
    RUBY_SINGLE_PLATFORMS.has(segment) ||
    /^mswin(?:32|64)(?:_\d+|\d+)?$/.test(segment) ||
    /^(?:dalvik|dotnet|macruby)(?:\d+(?:\.\d+)*)?$/.test(segment)
  );
}

function isRubySinglePlatformWithVersion(osSegment: string, versionSegment: string): boolean {
  return RUBY_VERSIONED_SINGLE_PLATFORMS.has(osSegment) && isDottedNumericVersion(versionSegment);
}

/** Normalize a RubyGems platform string to trimmed lowercase, omitting blank or `ruby` values. */
export function normalizeRubyGemsPlatform(platform: string | undefined): string | undefined {
  const trimmed = platform?.trim();
  if (!trimmed) return undefined;
  const lowered = trimmed.toLowerCase();
  return lowered === 'ruby' ? undefined : lowered;
}

/**
 * Split one trailing `Gem::Platform` suffix (1–3 hyphen-separated segments) from a digit-starting
 * RubyGems version in linear time via bounded right-to-left segment inspection.
 * Returns the stripped version plus the lowercased platform suffix when one was removed.
 */
export function splitRubyGemsPlatform(version: string): { version: string; platform?: string } {
  if (version.length === 0 || !isAsciiDigit(version.charCodeAt(0))) return { version };
  const h1 = version.lastIndexOf('-');
  if (h1 <= 0) return { version };
  const len1 = version.length - h1 - 1;
  if (len1 === 0 || len1 > MAX_RUBY_PLATFORM_SEGMENT_LENGTH) return { version };
  const seg1 = version.slice(h1 + 1).toLowerCase();

  const h2 = version.lastIndexOf('-', h1 - 1);
  if (h2 > 0) {
    const len2 = h1 - h2 - 1;
    if (len2 > 0 && len2 <= MAX_RUBY_PLATFORM_SEGMENT_LENGTH) {
      const seg2 = version.slice(h2 + 1, h1).toLowerCase();
      const h3 = version.lastIndexOf('-', h2 - 1);
      if (h3 > 0) {
        const len3 = h2 - h3 - 1;
        if (
          len3 > 0 &&
          len3 <= MAX_RUBY_PLATFORM_SEGMENT_LENGTH &&
          isAsciiAlnum(version.charCodeAt(h3 - 1))
        ) {
          const seg3 = version.slice(h3 + 1, h2).toLowerCase();
          if (isRubyPlatformCpu(seg3) && isRubyPlatformOsWithTail(seg2, seg1)) {
            return { version: version.slice(0, h3), platform: `${seg3}-${seg2}-${seg1}` };
          }
        }
      }
      if (
        isAsciiAlnum(version.charCodeAt(h2 - 1)) &&
        ((isRubyPlatformCpu(seg2) && isRubyPlatformOs(seg1)) ||
          isRubySinglePlatformWithVersion(seg2, seg1))
      ) {
        return { version: version.slice(0, h2), platform: `${seg2}-${seg1}` };
      }
    }
  }

  if (isAsciiAlnum(version.charCodeAt(h1 - 1)) && isRubySinglePlatform(seg1)) {
    return { version: version.slice(0, h1), platform: seg1 };
  }
  return { version };
}

/**
 * Strip one trailing `Gem::Platform` suffix (1–3 hyphen-separated segments) from a digit-starting
 * RubyGems version in linear time via bounded right-to-left segment inspection.
 */
export function stripRubyGemsPlatform(version: string): string {
  return splitRubyGemsPlatform(version).version;
}

/** Reject only constraints whose meaning is established for this ecosystem. */
function exactVersion(
  version: string,
  ecosystem: string,
): { version: string; strippedRubyGemsPlatform?: string } {
  let normalized = version;
  let strippedRubyGemsPlatform: string | undefined;
  let invalid = false;
  if (ecosystem === 'npm' || ecosystem === 'crates.io') {
    normalized = version.startsWith('==')
      ? version.slice(2)
      : version.startsWith('=')
        ? version.slice(1)
        : version;
    invalid = !isSemver(normalized);
  } else if (PEP_503_VERSION_ECOSYSTEMS.has(ecosystem)) {
    invalid = /^[<>=!~]/.test(version);
  } else if (ecosystem === 'RubyGems') {
    invalid = /^[<>=!~]/.test(version);
    if (!invalid) {
      const split = splitRubyGemsPlatform(version);
      normalized = split.version;
      strippedRubyGemsPlatform = split.platform;
    }
  } else if (ecosystem === 'Maven') {
    invalid = version.startsWith('[') || version.startsWith('(');
  } else if (ecosystem === 'GIT' && isFullCommitHash(version)) {
    throw validationError(
      'GIT package queries match release tags, not full Git commit hashes. Use osv_query_commit to query a full 40-character SHA-1 or 64-character SHA-256 commit hash, or pass a release tag instead. Note that osv_query_commit only matches advisories with GIT commit ranges and misses version-range-only GitHub Actions advisories; for a GitHub Action pinned by commit SHA, pass the resolved x.y.z release tag or query { name: "<owner>/<repo>", ecosystem: "GitHub Actions", all_versions: true }.',
      {
        reason: 'invalid_version',
        recovery: {
          hint: 'Call osv_query_commit with this full commit hash (matches GIT commit ranges only, missing version-range-only GitHub Actions advisories), or for a GitHub Action pass its resolved x.y.z release tag or query { name: "<owner>/<repo>", ecosystem: "GitHub Actions", all_versions: true }.',
        },
      },
    );
  }
  if (invalid)
    throw validationError(
      'Pass the exact resolved version from the lockfile, such as 4.17.20, not a range or constraint.',
      { reason: 'invalid_version' },
    );
  return {
    version: normalized,
    ...(strippedRubyGemsPlatform === undefined ? {} : { strippedRubyGemsPlatform }),
  };
}

const PEP_503_VERSION_ECOSYSTEMS = new Set(['PyPI', 'Echo:PyPI', 'Red Hat Lightwell:PyPI']);

function alpineReleaseRequired(): never {
  throw validationError('Provide the Alpine release branch as Alpine:v<major>.<minor>.', {
    reason: 'alpine_release_required',
  });
}

/**
 * The `v<major>.<minor>` branch an Alpine release names in any case, such as `3.17`, `v3.17.3`,
 * or `alpine-3.17`: the only suffix form OSV.dev's Alpine records write.
 */
function alpineBranch(release: string): string {
  const branch = /^(?:alpine-)?v?([0-9]+\.[0-9]+)(?:\.[0-9]+)?$/.exec(release.toLowerCase());
  if (!branch) alpineReleaseRequired();
  return `v${branch[1]}`;
}

/**
 * The ecosystem a tuple names, with its base folded and recognized suffix aliases resolved. A suffix on
 * a base that takes none fails before any request, since OSV.dev answers it with no results.
 */
function tupleEcosystem(
  value: string,
  source: EcosystemSuffixSource = 'tuple',
): { ecosystem: string; unverifiedEcosystemSuffix?: true } {
  const ecosystem = canonicalEcosystem(value);
  const separator = ecosystem.indexOf(':');
  const base = separator < 0 ? ecosystem : ecosystem.slice(0, separator);
  const suffix = separator < 0 ? undefined : ecosystem.slice(separator + 1);
  if (base === 'Alpine') return { ecosystem: `Alpine:${alpineBranch(suffix ?? '')}` };
  if (suffix === undefined) return { ecosystem };
  if (NO_SUFFIX_ECOSYSTEMS.has(base))
    throw validationError(
      `Ecosystem "${value}" is not valid: ${base} takes no suffix. Use "${base}".`,
      { reason: 'invalid_ecosystem' },
    );
  if (base === 'Debian') return { ecosystem: `Debian:${resolveDebianRelease(suffix, 'suffix')}` };
  const resolved = tupleEcosystemSuffix(base, suffix, source);
  return {
    ecosystem: `${base}:${resolved.suffix}`,
    ...(resolved.unverified ? { unverifiedEcosystemSuffix: true as const } : {}),
  };
}

type PurlParts = ReturnType<typeof PackageURL.parseString>;

/** Parse a PURL as packageurl-js reads it: the decoded, untrimmed parts and the normalized PURL. */
function parsePurl(purl: string, allVersions: boolean) {
  try {
    const parts = PackageURL.parseString(purl);
    // A missing type or name fails the constructor's own required-component check.
    const [type = '', namespace, name = '', version, qualifiers, subpath] = parts;
    return {
      parts,
      name,
      parsed: new PackageURL(type, namespace, name, version, qualifiers, subpath),
    };
  } catch (cause) {
    throw validationError(
      allVersions
        ? 'Malformed PURL. Provide a versionless pkg:type/name URL.'
        : 'Malformed PURL. Provide a complete pkg:type/name@version URL, or a versionless PURL with a separate version.',
      { reason: 'invalid_purl' },
      { cause },
    );
  }
}

/**
 * Whether packageurl-js read whitespace that OSV.dev's parser keeps: a namespace or subpath
 * segment, name, version, or qualifier value with surrounding `trim()` space, or a literal tab,
 * LF, or CR anywhere, which URL parsing deletes before packageurl-js reads the string. A padded
 * type never counts: packageurl-js mis-splits the rest of the PURL around it, and OSV.dev
 * rejects it as sent.
 */
function isPadded(purl: string, [type, namespace, name, version, qualifiers, subpath]: PurlParts) {
  if (type?.trim() !== type) return false;
  const values = [
    ...(namespace?.split('/') ?? []),
    name,
    version,
    ...new URLSearchParams(qualifiers).values(),
    ...(subpath?.split('/') ?? []),
  ];
  return /[\t\n\r]/.test(purl) || values.some((value) => value?.trim() !== value);
}

/**
 * Every character `String.prototype.trim()` removes (ECMAScript WhiteSpace and LineTerminator),
 * as the uppercase UTF-8 percent escapes a PURL can carry it in.
 */
const SPACE_ESCAPES: ReadonlySet<string> = new Set(
  [
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
    0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff,
  ].map((code) => encodeURIComponent(String.fromCharCode(code))),
);
/** Escape lengths of one-, two-, and three-byte UTF-8 characters; every `trim()` space is one. */
const ESCAPE_LENGTHS = [3, 6, 9] as const;

/** Raw length of the space at `index`: a literal space, its escape in either hex case, or a `+` read as one. */
function spaceLength(component: string, index: number, plusIsSpace: boolean): number {
  const char = component.charAt(index);
  if (char === '+') return plusIsSpace ? 1 : 0;
  if (char !== '%') return char.trim() === '' ? 1 : 0;
  for (const length of ESCAPE_LENGTHS) {
    if (SPACE_ESCAPES.has(component.slice(index, index + length).toUpperCase())) return length;
  }
  return 0;
}

/** One raw component cut of the spaces packageurl-js trims from its decoded form, in one pass. */
function trimEncoded(component: string, plusIsSpace: boolean): string {
  let start = -1;
  let end = 0;
  for (let index = 0; index < component.length; ) {
    const space = spaceLength(component, index, plusIsSpace);
    if (space > 0) {
      index += space;
      continue;
    }
    if (start < 0) start = index;
    index += 1;
    end = index;
  }
  return start < 0 ? '' : component.slice(start, end);
}

/**
 * The caller's PURL without the padding {@link isPadded} finds, split where packageurl-js splits
 * it, with every other byte kept: `toString()` would also lowercase npm and PyPI names, encode
 * an npm scope's `@`, sort qualifiers, and percent-encode a repository URL, so the request would
 * differ from the unpadded PURL's.
 */
function trimPadding(purl: string): string {
  const text = purl.replace(/[\t\n\r]/g, '');
  const hash = text.indexOf('#');
  const end = hash < 0 ? text.length : hash;
  const question = text.indexOf('?');
  const pathEnd = question >= 0 && question < end ? question : end;
  let typeStart = text.indexOf(':') + 1;
  while (text[typeStart] === '/') typeStart++;
  const typeEnd = text.indexOf('/', typeStart);
  let at = text.lastIndexOf('@', pathEnd - 1);
  // packageurl-js reads an `@` right after a slash as part of the name, such as an npm scope.
  if (at <= typeEnd || text[at - 1] === '/') at = -1;
  const segments = (path: string) =>
    path
      .split('/')
      .map((segment) => trimEncoded(segment, false))
      .join('/');
  const qualifiers = text
    .slice(pathEnd + 1, end)
    .split('&')
    .map((pair) => {
      const equals = pair.indexOf('=');
      return equals < 0
        ? pair
        : pair.slice(0, equals + 1) + trimEncoded(pair.slice(equals + 1), true);
    })
    .join('&');
  return (
    text.slice(0, typeEnd + 1) +
    segments(text.slice(typeEnd + 1, at < 0 ? pathEnd : at)) +
    (at < 0 ? '' : `@${trimEncoded(text.slice(at + 1, pathEnd), false)}`) +
    (pathEnd < end ? `?${qualifiers}` : '') +
    (hash < 0 ? '' : `#${segments(text.slice(hash + 1))}`)
  );
}

function mavenName(name: string): string {
  const parts = /^([^:/\s]+)[:/]([^:/\s]+)$/.exec(name);
  if (!parts || parts[0].length !== name.length)
    throw validationError('Provide the Maven name as groupId:artifactId.', {
      reason: 'invalid_maven_name',
    });
  return `${parts[1]}:${parts[2]}`;
}

/** Resolve the effective query coordinate and retain the caller's original PURL for echoes. */
export function resolvePackage(input: PackageIdentifier): ResolvedPackage;
export function resolvePackage(input: PackageIdentifier | PackageWide): PackageLookup;
export function resolvePackage(input: PackageIdentifier | PackageWide): PackageLookup {
  const pkg = input.purl === undefined ? resolveTuple(input) : resolvePurl(input);
  if (
    pkg.version === null &&
    (pkg.ecosystem === 'Debian' ||
      pkg.ecosystem === 'Ubuntu' ||
      (pkg.ecosystem.startsWith('Ubuntu:') && !ubuntuMappingRelease(pkg)))
  ) {
    throw validationError('Package-wide Ubuntu and Debian queries require a release.', {
      reason: 'release_required',
    });
  }
  return pkg;
}

function resolveTuple(
  input: Omit<TupleIdentifier, 'version'> & { version: string | null },
): PackageLookup {
  const { ecosystem, unverifiedEcosystemSuffix } = tupleEcosystem(input.ecosystem);
  const resolvedVersion = input.version === null ? null : exactVersion(input.version, ecosystem);
  const version = resolvedVersion === null ? null : resolvedVersion.version;
  const rubygemsPlatform =
    ecosystem === 'RubyGems'
      ? normalizeRubyGemsPlatform(resolvedVersion?.strippedRubyGemsPlatform)
      : undefined;
  const name =
    ecosystem === 'Maven' || ecosystem.startsWith('Maven:') ? mavenName(input.name) : input.name;
  return {
    name,
    ecosystem,
    version,
    ...(rubygemsPlatform === undefined ? {} : { rubygemsPlatform }),
    ...(unverifiedEcosystemSuffix ? { unverifiedEcosystemSuffix } : {}),
  };
}

/** A padded PURL resolves exactly as its unpadded form, keeping the caller's PURL for echoes. */
function resolvePurl(input: { purl: string; version?: string | null | undefined }): PackageLookup {
  const allVersions = input.version === null;
  const original = parsePurl(input.purl, allVersions);
  const wire = isPadded(input.purl, original.parts) ? trimPadding(input.purl) : input.purl;
  const {
    parsed,
    parts,
    name: wireName,
  } = wire === input.purl ? original : parsePurl(wire, allVersions);
  const namespacedType = `${parsed.type}/${parsed.namespace ?? ''}`;
  let ecosystem = Object.hasOwn(ECOSYSTEMS, namespacedType)
    ? ECOSYSTEMS[namespacedType]
    : Object.hasOwn(ECOSYSTEMS, parsed.type)
      ? ECOSYSTEMS[parsed.type]
      : undefined;
  if (!ecosystem)
    throw validationError(
      allVersions
        ? 'This PURL type or namespace is not supported by OSV. Use a supported PURL or the name/ecosystem tuple.'
        : 'This PURL type or namespace is not supported by OSV. Use a supported PURL or the name/ecosystem/version tuple.',
      { reason: 'unsupported_purl' },
    );
  let githubActionsName: string | undefined;
  if (parsed.type === 'github') {
    if (
      parsed.qualifiers?.repository_url !== undefined &&
      !isPublicGitHubRepositoryUrl(parsed.qualifiers.repository_url)
    ) {
      throw validationError(
        allVersions
          ? 'GitHub PURLs only support public github.com repository_url values. Use a name/ecosystem tuple with ecosystem "GIT" and the repository URL instead.'
          : 'GitHub PURLs only support public github.com repository_url values. Use a name/ecosystem/version tuple with ecosystem "GIT" and the repository URL instead.',
        { reason: 'unsupported_purl' },
      );
    }
    // packageurl-js lowercases github namespace/name and omits validation; read trimmed pre-normalized segments.
    const owner = stripOuterSlashes(parts[1] ?? '');
    const repo = wireName;
    if (!isValidGitHubSegment(owner) || !isValidGitHubSegment(repo)) {
      throw validationError(
        allVersions
          ? 'Malformed GitHub PURL. Provide pkg:github/<owner>/<repo> with single-segment owner and repository names.'
          : 'Malformed GitHub PURL. Provide pkg:github/<owner>/<repo>@version (or versionless pkg:github/<owner>/<repo> with a separate version) using single-segment owner and repository names.',
        { reason: 'invalid_purl' },
      );
    }
    githubActionsName = `${owner}/${repo}`;
  }
  if (allVersions && original.parts[3] !== undefined) {
    throw validationError('Omit the embedded PURL version with all_versions: true.', {
      reason: 'invalid_purl_version',
    });
  }
  const version = parsed.version ?? input.version;
  if (
    version === undefined ||
    version === '' ||
    (parsed.version !== undefined && input.version !== undefined)
  ) {
    throw validationError(
      'Provide exactly one version: embedded in the PURL or separate, never both or neither.',
      { reason: 'invalid_purl_version' },
    );
  }
  if (githubActionsName !== undefined) {
    const normalizedVersion = version === null ? null : exactVersion(version, 'GIT').version;
    return {
      name: `https://github.com/${githubActionsName}`,
      ecosystem: 'GIT',
      version: normalizedVersion,
      purl: input.purl,
      githubActionsName,
    };
  }
  let name = parsed.name;
  if (parsed.namespace && ['hex', 'swift', 'golang', 'composer'].includes(parsed.type)) {
    name = `${parsed.namespace}/${name}`;
  }
  if (ecosystem === 'Maven') {
    name = mavenName(`${parsed.namespace ?? ''}:${name}`);
  }
  let releaseName: string | undefined;
  if (parsed.type === 'golang' && parsed.subpath) {
    releaseName = name;
    name += `/${parsed.subpath}`;
  }
  const distro = parsed.qualifiers?.distro;
  if (ecosystem === 'Alpine') {
    return { name, ecosystem: `Alpine:${alpineBranch(distro ?? '')}`, version, purl: input.purl };
  }
  if (ecosystem === 'Ubuntu' && distro) {
    const release = /^(?:ubuntu-)?([0-9]{1,2}\.[0-9]{2})(?:\.[0-9]+)?$/i.exec(distro);
    if (release && release[0] === distro) {
      return {
        name,
        ecosystem: `Ubuntu:${release[1]}`,
        version,
        purl: input.purl,
        embeddedVersion: parsed.version !== undefined,
      };
    }
    return {
      name,
      ...tupleEcosystem(`Ubuntu:${distro}`, 'qualifier'),
      version,
      purl: input.purl,
      embeddedVersion: parsed.version !== undefined,
    };
  }
  if (ecosystem === 'Packagist' && parsed.qualifiers?.repository_url)
    ecosystem += `:${parsed.qualifiers.repository_url}`;
  let wirePurl = wire;
  if (ecosystem === 'Debian' && distro) {
    const release = resolveDebianRelease(distro, 'qualifier');
    ecosystem += `:${release}`;
    // Rewrite only qualifiers OSV would read as another release, keeping existing cursors valid.
    if (osvDebianRelease(distro.toLowerCase()) !== release) {
      parsed.qualifiers = { ...parsed.qualifiers, distro: release };
      wirePurl = parsed.toString();
    }
  }
  const resolvedVersion = version === null ? null : exactVersion(version, ecosystem);
  const normalizedVersion = resolvedVersion === null ? null : resolvedVersion.version;
  // Stripped platform suffix wins over `?platform=` when both appear; plain `ruby` and blank omit it.
  const rubygemsPlatform =
    ecosystem === 'RubyGems' && normalizedVersion !== null
      ? normalizeRubyGemsPlatform(
          resolvedVersion?.strippedRubyGemsPlatform ?? parsed.qualifiers?.platform,
        )
      : undefined;
  if (parsed.version && normalizedVersion !== null && normalizedVersion !== version) {
    parsed.version = normalizedVersion;
    wirePurl = parsed.toString();
  }
  if (parsed.type === 'npm') {
    let scope = parsed.namespace;
    if (wirePurl === wire) {
      // packageurl-js folds npm names and scopes, but OSV matches the decoded wire case.
      const [, rawScope = ''] = parts;
      scope = stripOuterSlashes(rawScope);
      name = wireName;
    }
    if (scope) name = `${scope}/${name}`;
  }
  return {
    name,
    ecosystem,
    version: normalizedVersion,
    purl: input.purl,
    embeddedVersion: Boolean(parsed.version),
    wirePurl,
    ...(releaseName === undefined ? {} : { releaseName }),
    ...(rubygemsPlatform === undefined ? {} : { rubygemsPlatform }),
  };
}

/** Return `purl` with component whitespace padding removed, matching the wire PURL v0.7.1 sent. */
export function legacyWirePurl(purl: string, allVersions = false): string {
  const original = parsePurl(purl, allVersions);
  return isPadded(purl, original.parts) ? trimPadding(purl) : purl;
}

/** OSV wire query identity, keeping PURL and separate-version semantics intact. */
export function packageBody(pkg: PackageLookup) {
  const coordinate =
    pkg.wirePurl === undefined
      ? { name: pkg.name, ecosystem: pkg.ecosystem }
      : { purl: pkg.wirePurl };
  return {
    package: coordinate,
    ...(pkg.version === null || (pkg.wirePurl !== undefined && pkg.embeddedVersion)
      ? {}
      : { version: pkg.version }),
  };
}
