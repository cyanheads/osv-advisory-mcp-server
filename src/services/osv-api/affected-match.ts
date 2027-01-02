/**
 * @fileoverview Decides which `affected[]` entries of an OSV record belong to a queried
 * package, mirroring OSV.dev's Go ecosystem NormalizeMatchName behavior.
 * Every entry that could have made OSV return the record for the query matches.
 * @module services/osv-api/affected-match
 */

import { canonicalGitRepo } from './git-url.js';
import type { RawOsvAffected, RawOsvPackage } from './types.js';
import { ubuntuQueryEcosystem } from './ubuntu-source-resolution.js';

/** The package a query named, as sent to OSV. */
export interface PackageQuery {
  ecosystem: string;
  name: string;
}

/** Ecosystems whose package names OSV compares after PEP 503 normalization. */
const PEP_503_ECOSYSTEMS = new Set(['PyPI', 'Echo:PyPI', 'Red Hat Lightwell:PyPI']);

/** PEP 503 name normalization: runs of `-`, `_`, `.` become `-`, then lowercase. */
function normalizePep503(name: string): string {
  return name.replace(/[-_.]+/g, '-').toLowerCase();
}

/** Match-name folding leaves non-ASCII letters distinct, as OSV's Go adapter does. */
function normalizeMatchName(name: string, ecosystem: string): string {
  if (PEP_503_ECOSYSTEMS.has(ecosystem)) return normalizePep503(name);
  const base = ecosystem.split(':', 1)[0];
  if (base !== 'NuGet' && base !== 'crates.io') return name;
  const folded = name.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  return base === 'crates.io' ? folded.replace(/_/g, '-') : folded;
}

/**
 * The query ecosystems OSV indexes an entry ecosystem under: itself, its base (text before the
 * first `:`), and for Ubuntu the ecosystem without its `:Pro` / `:LTS` variants. Plain
 * `Ubuntu:Pro:<MM.YY>[:LTS]` queries normalize through {@link ubuntuQueryEcosystem} so they
 * match both Pro and base-release entries without matching named variants.
 */
function ecosystemMatches(entryEcosystem: string, queriedEcosystem: string): boolean {
  const effectiveQuery = ubuntuQueryEcosystem(queriedEcosystem);
  if (effectiveQuery === entryEcosystem) return true;
  if (effectiveQuery === entryEcosystem.split(':', 1)[0]) return true;
  return (
    entryEcosystem.startsWith('Ubuntu') &&
    effectiveQuery === entryEcosystem.replace(':Pro', '').replace(':LTS', '')
  );
}

/**
 * True when an OSV `affected[].package` belongs to the queried package: the queried ecosystem
 * is one the entry is indexed under, and registry-normalized names are equal.
 * Package-less entries (GIT-only source ranges) never match.
 */
export function matchesQueriedPackage(
  entry: RawOsvPackage | undefined,
  query: PackageQuery,
): boolean {
  if (!entry?.name || !entry.ecosystem) return false;
  if (!ecosystemMatches(entry.ecosystem, query.ecosystem)) return false;
  return (
    normalizeMatchName(entry.name, entry.ecosystem) ===
    normalizeMatchName(query.name, entry.ecosystem)
  );
}

/**
 * True when an OSV `affected[]` entry belongs to the queried package. Packaged entries delegate
 * to {@link matchesQueriedPackage}; strictly package-less entries (no `package.name`,
 * `package.ecosystem`, or `package.purl`) match `GIT` queries iff any `GIT` range's canonical
 * `repo` equals the queried repository URL.
 */
export function matchesAffectedEntry(entry: RawOsvAffected, query: PackageQuery): boolean {
  const pkg = entry.package;
  if (pkg?.name || pkg?.ecosystem || pkg?.purl) {
    return matchesQueriedPackage(pkg, query);
  }
  if (query.ecosystem !== 'GIT') return false;
  const targetRepo = canonicalGitRepo(query.name);
  if (targetRepo === undefined) return false;
  return (entry.ranges ?? []).some(
    (range) =>
      range.type === 'GIT' &&
      range.repo !== undefined &&
      canonicalGitRepo(range.repo) === targetRepo,
  );
}
