/**
 * @fileoverview Match a version against the advisories OSV.dev returns for a package in an
 * ecosystem it cannot order. OSV answers a versioned query there from explicit `versions` alone
 * and never reads range events, so the package is queried without a version and the OSV schema's
 * evaluation runs here, under SemVer 2.0 precedence.
 * @module services/osv-api/local-version-match
 */

import { matchesQueriedPackage, type PackageQuery } from './affected-match.js';
import type { RawOsvEvent, RawOsvVulnerability } from './types.js';

/**
 * True for an ecosystem whose versions OSV.dev cannot order, so this server matches them.
 * OSV's ordering map has no GitHub Actions entry (google/osv.dev go/osv/ecosystem/ecosystem.go).
 */
export function needsLocalVersionMatch(ecosystem: string): boolean {
  return ecosystem === 'GitHub Actions';
}

/** The advisories covering a version, and whether ordering left any advisory undecided. */
export interface LocalVersionMatch {
  records: RawOsvVulnerability[];
  versionOrderingUnavailable: boolean;
}

/** Numeric components without leading zeros, then the prerelease identifiers. */
interface SemverVersion {
  /** All three numeric components were written, rather than padded with zeros. */
  complete: boolean;
  core: [string, string, string];
  prerelease: string[] | undefined;
}

/** `introduced: "0"` sorts below every version, a `limit` containing `*` above every version. */
type Bound = SemverVersion | 'lowest' | 'highest';

type EventKind = 'introduced' | 'fixed' | 'last_affected' | 'limit';

const EVENT_KINDS: readonly EventKind[] = ['introduced', 'fixed', 'last_affected', 'limit'];

/** Equal bounds sort introduced first, so a version both introduces and fixes reads fixed. */
const TIE_ORDER: Record<EventKind, number> = {
  introduced: 0,
  fixed: 1,
  last_affected: 1,
  limit: 2,
};

function numeric(part: string): boolean {
  return part.length > 0 && !/[^0-9]/.test(part);
}

function identifier(part: string): boolean {
  return part.length > 0 && !/[^0-9A-Za-z-]/.test(part);
}

function withoutLeadingV(value: string): string {
  return value.startsWith('v') ? value.slice(1) : value;
}

/** Tag components OSV.dev's fuzzy versions match compares: digit runs and prerelease words. */
const TAG_COMPONENT = /\d+|rc\d*|alpha\d*|beta\d*|preview\d*/gi;

/**
 * OSV.dev's `normalizeTag` (go/internal/database/datastore/vulnerability_matching.go): the tag's
 * digit runs and rc/alpha/beta/preview words joined with `-`, a word counted only when no letter
 * precedes it; the tag itself when it has none.
 */
function normalizeTag(value: string): string {
  const tag = value.startsWith('.') ? `0${value}` : value;
  const components: string[] = [];
  for (const match of tag.matchAll(TAG_COMPONENT)) {
    if (/[a-z]/i.test(match[0].charAt(0)) && /[a-z]/i.test(tag.charAt(match.index - 1))) continue;
    components.push(match[0]);
  }
  return components.length === 0 ? tag : components.join('-');
}

/** OSV.dev's `canonicalizeVersion`: lowercased, `-`, `_` and `.` runs as one dot, outer dots trimmed. */
function canonicalVersion(value: string): string {
  return value
    .toLowerCase()
    .replace(/[-_.]+/g, '.')
    .replace(/^\.+|\.+$/g, '');
}

/**
 * Whether an explicit `versions` entry names `version`: equal once one leading `v` is dropped
 * from each, or equal under OSV.dev's fuzzy match (`fuzzyMatchString`), which answered these
 * queries before local matching, so a spelling it accepted (`V1`, `release/v1`) keeps matching.
 */
function listedVersionMatcher(version: string): (listed: string) => boolean {
  const bare = withoutLeadingV(version);
  const tag = normalizeTag(version);
  const canonical = canonicalVersion(version);
  return (listed) =>
    withoutLeadingV(listed) === bare ||
    normalizeTag(listed) === tag ||
    canonicalVersion(listed) === canonical;
}

function withoutLeadingZeros(digits: string): string {
  let start = 0;
  while (start < digits.length - 1 && digits[start] === '0') start++;
  return digits.slice(start);
}

/**
 * Read a version as OSV's SemVer comparator does: one leading `v` dropped, one to three numeric
 * components with missing ones as zero (`41` is `41.0.0`), an optional prerelease, and build
 * metadata ignored. Undefined for any other shape.
 */
function parseSemver(value: string): SemverVersion | undefined {
  const text = withoutLeadingV(value);
  const plus = text.indexOf('+');
  if (
    plus >= 0 &&
    !text
      .slice(plus + 1)
      .split('.')
      .every(identifier)
  )
    return undefined;
  const release = plus < 0 ? text : text.slice(0, plus);
  const dash = release.indexOf('-');
  const core = (dash < 0 ? release : release.slice(0, dash)).split('.');
  if (core.length > 3 || !core.every(numeric)) return undefined;
  const prerelease = dash < 0 ? undefined : release.slice(dash + 1).split('.');
  if (prerelease !== undefined && !prerelease.every(identifier)) return undefined;
  const [major = '0', minor = '0', patch = '0'] = core.map(withoutLeadingZeros);
  return { complete: core.length === 3, core: [major, minor, patch], prerelease };
}

/** Whether a version is exact SemVer: three numeric components, leading zeros accepted as OSV does. */
export function isSemver(version: string): boolean {
  return parseSemver(version)?.complete === true;
}

function compareNumeric(a: string, b: string): number {
  if (a.length !== b.length) return a.length < b.length ? -1 : 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

/** SemVer 2.0 §11: digits compare numerically, others in ASCII order, digits first. */
function compareIdentifier(a: string, b: string): number {
  const aNumeric = numeric(a);
  const bNumeric = numeric(b);
  if (aNumeric && bNumeric) return compareNumeric(withoutLeadingZeros(a), withoutLeadingZeros(b));
  if (aNumeric !== bNumeric) return aNumeric ? -1 : 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

/** A release sorts above its prereleases; a longer equal-prefix prerelease sorts higher. */
function comparePrerelease(a: string[] | undefined, b: string[] | undefined): number {
  if (a === undefined || b === undefined) return a === b ? 0 : a === undefined ? 1 : -1;
  for (const [index, left] of a.entries()) {
    const right = b[index];
    if (right === undefined) return 1;
    const order = compareIdentifier(left, right);
    if (order !== 0) return order;
  }
  return a.length < b.length ? -1 : 0;
}

function compareBound(a: Bound, b: Bound): number {
  if (a === b) return 0;
  if (a === 'lowest' || b === 'highest') return -1;
  if (a === 'highest' || b === 'lowest') return 1;
  return (
    compareNumeric(a.core[0], b.core[0]) ||
    compareNumeric(a.core[1], b.core[1]) ||
    compareNumeric(a.core[2], b.core[2]) ||
    comparePrerelease(a.prerelease, b.prerelease)
  );
}

/** Each event's kind and bound in record order, or undefined when a bound does not parse. */
function eventBounds(
  events: readonly RawOsvEvent[],
): Array<{ at: Bound; kind: EventKind }> | undefined {
  const bounds: Array<{ at: Bound; kind: EventKind }> = [];
  for (const event of events) {
    const kind = EVENT_KINDS.find((key) => event[key] !== undefined);
    const value = kind === undefined ? undefined : event[kind];
    if (kind === undefined || value === undefined) continue;
    const at =
      kind === 'introduced' && value === '0'
        ? 'lowest'
        : kind === 'limit' && value.includes('*')
          ? 'highest'
          : parseSemver(value);
    if (at === undefined) return undefined;
    bounds.push({ at, kind });
  }
  return bounds;
}

/**
 * The OSV schema's evaluation of one range: below some `limit` when any is given, then the sorted
 * events, `last_affected` inclusive. Undefined when an event bound does not parse.
 */
function rangeCovers(events: readonly RawOsvEvent[], version: SemverVersion): boolean | undefined {
  const bounds = eventBounds(events);
  if (bounds === undefined) return undefined;
  const limits = bounds.filter(({ kind }) => kind === 'limit');
  if (limits.length > 0 && !limits.some(({ at }) => compareBound(version, at) < 0)) return false;
  let affected = false;
  const timeline = bounds
    .filter(({ kind }) => kind !== 'limit')
    .sort((a, b) => compareBound(a.at, b.at) || TIE_ORDER[a.kind] - TIE_ORDER[b.kind]);
  for (const { at, kind } of timeline) {
    const order = compareBound(version, at);
    if (kind === 'introduced') {
      if (order >= 0) affected = true;
    } else if (kind === 'fixed' ? order >= 0 : order > 0) {
      affected = false;
    }
  }
  return affected;
}

/**
 * The advisories a version-less OSV query returned for `query` whose entries for that package
 * cover `version`: an explicit `versions` entry naming it ({@link listedVersionMatcher}), or a SEMVER or
 * ECOSYSTEM range under SemVer 2.0 precedence. GIT ranges are not evaluated.
 * Ordering is unavailable when a SEMVER or ECOSYSTEM range on the package's entries cannot be
 * compared with the version (the version is not full SemVer, or a range bound does not parse),
 * or when the version is not full SemVer and the lookup stopped early (`complete` is false).
 */
export function matchVersionLocally(
  records: readonly RawOsvVulnerability[],
  query: PackageQuery,
  version: string,
  complete: boolean,
): LocalVersionMatch {
  const parsed = parseSemver(version);
  const ordered = parsed?.complete ? parsed : undefined;
  const listsVersion = listedVersionMatcher(version);
  let versionOrderingUnavailable = ordered === undefined && !complete;
  const covering: RawOsvVulnerability[] = [];
  for (const record of records) {
    let covered = false;
    for (const entry of record.affected ?? []) {
      if (!matchesQueriedPackage(entry.package, query)) continue;
      if (entry.versions?.some(listsVersion)) covered = true;
      for (const range of entry.ranges ?? []) {
        if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') continue;
        const inRange = ordered && rangeCovers(range.events ?? [], ordered);
        if (inRange === undefined) versionOrderingUnavailable = true;
        else if (inRange) covered = true;
      }
    }
    if (covered) covering.push(record);
  }
  return { records: covering, versionOrderingUnavailable };
}
