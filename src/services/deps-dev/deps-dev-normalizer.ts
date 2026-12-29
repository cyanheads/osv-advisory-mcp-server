/**
 * @fileoverview Map eligible OSV package coordinates to normalized deps.dev VersionKey lookups.
 * Only the 7 bare ecosystems indexed by deps.dev are eligible; suffixed or vendor-prefixed
 * ecosystems and Go stdlib/toolchain are excluded.
 * @module services/deps-dev/deps-dev-normalizer
 */

import {
  normalizeRubyGemsPlatform,
  splitRubyGemsPlatform,
} from '@/services/osv-api/package-identifier.js';

/** Uppercase deps.dev system identifiers accepted by both v3 GET and v3alpha versionbatch. */
export type DepsDevSystem = 'NPM' | 'PYPI' | 'MAVEN' | 'GO' | 'CARGO' | 'NUGET' | 'RUBYGEMS';

/** Normalized deps.dev version lookup coordinate. */
export interface DepsDevKey {
  name: string;
  system: DepsDevSystem;
  version: string;
}

/** Package coordinate input to deps.dev normalization. */
export interface DepsDevTarget {
  ecosystem: string;
  name: string;
  /** Optional RubyGems platform preserved from a stripped suffix or `pkg:gem/?platform=` qualifier. */
  platform?: string;
  version: string;
}

/** Normalized platform-agnostic deps.dev coordinate paired with an optional non-`ruby` RubyGems platform. */
export interface NormalizedDepsDevTarget {
  key: DepsDevKey;
  /** Lowercased non-`ruby` RubyGems platform used only for RubyGems.org fallback on deps.dev `not_found`. */
  rubygemsPlatform?: string;
}

/** Exact bare-ecosystem mapping only; suffixed and vendor ecosystems must never match. */
const BARE_ECOSYSTEM_SYSTEMS: ReadonlyMap<string, DepsDevSystem> = new Map([
  ['npm', 'NPM'],
  ['PyPI', 'PYPI'],
  ['Maven', 'MAVEN'],
  ['Go', 'GO'],
  ['crates.io', 'CARGO'],
  ['NuGet', 'NUGET'],
  ['RubyGems', 'RUBYGEMS'],
]);

function isAsciiDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isAsciiDigits(value: string): boolean {
  if (value.length === 0) return false;
  for (let i = 0; i < value.length; i++) {
    if (!isAsciiDigit(value.charCodeAt(i))) return false;
  }
  return true;
}

function toAsciiLower(value: string): string {
  return value.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
}

function stripLeadingZeros(digits: string): string {
  let start = 0;
  while (start < digits.length - 1 && digits.charCodeAt(start) === 48) start++;
  return start === 0 ? digits : digits.slice(start);
}

/**
 * Canonicalize NuGet versions to match deps.dev's internal NuGet version key normalization:
 * strip `+build`, parse 1–4 dot-separated ASCII numeric segments without leading zeros, pad
 * 1–2-part cores to 3 parts, drop a trailing 4th `.0` while preserving non-zero 4th segments,
 * and ASCII-lowercase any `-prerelease` suffix. Unrecognized shapes pass through unchanged.
 */
function normalizeNuGetVersion(version: string): string {
  const plus = version.indexOf('+');
  if (plus === 0 || plus === version.length - 1) return version;
  const withoutBuild = plus > 0 ? version.slice(0, plus) : version;
  const dash = withoutBuild.indexOf('-');
  if (dash === 0 || dash === withoutBuild.length - 1) return version;
  const core = dash === -1 ? withoutBuild : withoutBuild.slice(0, dash);
  const prerelease = dash === -1 ? undefined : withoutBuild.slice(dash + 1);
  const parts = core.split('.', 5);
  if (parts.length > 4 || !parts.every(isAsciiDigits)) return version;
  const normalized = parts.map(stripLeadingZeros);
  while (normalized.length < 3) normalized.push('0');
  if (normalized.length === 4 && normalized[3] === '0') normalized.pop();
  const base = normalized.join('.');
  return prerelease === undefined ? base : `${base}-${toAsciiLower(prerelease)}`;
}

/**
 * Normalize an OSV package coordinate into a canonical platform-agnostic deps.dev `VersionKey`
 * plus an optional lowercased non-`ruby` RubyGems platform for RubyGems.org fallback, or return
 * `null` when the coordinate is outside deps.dev's eligible bare ecosystems, names Go
 * `stdlib`/`toolchain`, or has a blank name/version. Canonicalizes equivalent PyPI, crates.io,
 * and NuGet spellings before batch deduplication and caching so `v3alpha/versionbatch` never
 * collides on echoed keys.
 */
export function normalizeDepsDevTarget(target: DepsDevTarget): NormalizedDepsDevTarget | null {
  const system = BARE_ECOSYSTEM_SYSTEMS.get(target.ecosystem);
  if (system === undefined) return null;

  let name = target.name.trim();
  const rawVersion = target.version.trim();
  if (name.length === 0 || rawVersion.length === 0) return null;

  if (system === 'GO' && (name === 'stdlib' || name === 'toolchain')) {
    return null;
  }

  if (system === 'PYPI') {
    name = name.replace(/[-_.]+/g, '-').toLowerCase();
  } else if (system === 'CARGO') {
    name = toAsciiLower(name).replaceAll('_', '-');
  } else if (system === 'NUGET') {
    name = toAsciiLower(name);
  }

  let version = rawVersion;
  let rubygemsPlatform: string | undefined;
  if (system === 'NPM' || system === 'CARGO') {
    if (
      (version.startsWith('v') || version.startsWith('V')) &&
      version.length > 1 &&
      isAsciiDigit(version.charCodeAt(1))
    ) {
      version = version.slice(1);
    }
  } else if (system === 'GO') {
    if (version.startsWith('V') && version.length > 1 && isAsciiDigit(version.charCodeAt(1))) {
      version = `v${version.slice(1)}`;
    } else if (!version.startsWith('v')) {
      version = `v${version}`;
    }
  } else if (system === 'PYPI') {
    const plus = version.indexOf('+');
    if (plus > 0) {
      const publicPart = version.slice(0, plus).trim();
      if (publicPart.length > 0) version = publicPart;
    }
  } else if (system === 'NUGET') {
    version = normalizeNuGetVersion(version);
  } else if (system === 'RUBYGEMS') {
    const split = splitRubyGemsPlatform(version);
    version = split.version.trim();
    // Stripped version suffix takes precedence over explicit platform when both are provided.
    rubygemsPlatform = normalizeRubyGemsPlatform(split.platform ?? target.platform);
  }

  if (version.length === 0) return null;
  return {
    key: { system, name, version },
    ...(rubygemsPlatform === undefined ? {} : { rubygemsPlatform }),
  };
}

/**
 * Normalize an OSV package coordinate into a canonical deps.dev `VersionKey`, or return `null`
 * when the coordinate is outside deps.dev's eligible bare ecosystems, names Go `stdlib`/`toolchain`,
 * or has a blank name/version.
 */
export function normalizeDepsDevKey(target: DepsDevTarget): DepsDevKey | null {
  return normalizeDepsDevTarget(target)?.key ?? null;
}

/** Build a {@link DepsDevTarget} from a resolved OSV package coordinate or batch row. */
export function toDepsDevTarget(pkg: {
  ecosystem: string;
  name: string;
  releaseName?: string | undefined;
  rubygemsPlatform?: string | undefined;
  version: string;
}): DepsDevTarget {
  return {
    ecosystem: pkg.ecosystem,
    name: pkg.releaseName ?? pkg.name,
    version: pkg.version,
    ...(pkg.rubygemsPlatform === undefined ? {} : { platform: pkg.rubygemsPlatform }),
  };
}

/** Collision-free cache and deduplication key for a normalized deps.dev coordinate. */
export function depsDevCacheKey(key: DepsDevKey): string {
  return JSON.stringify([key.system, key.name, key.version]);
}

/** Collision-free cache and deduplication key for a platform-specific RubyGems release lookup. */
export function rubyGemsPlatformCacheKey(
  key: Pick<DepsDevKey, 'name' | 'version'>,
  platform: string,
): string {
  return JSON.stringify(['RUBYGEMS_PLATFORM', key.name, key.version, platform]);
}
