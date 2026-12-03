/** @fileoverview Canonical names used by OSV queries and ecosystem discovery. */
/**
 * Supported ecosystem strings, last verified 2026-10-31. The rule: every member of the
 * `$defs.ecosystemName` enum in the OSV schema's `validation/schema.json` that live
 * `POST /v1/query` accepts, plus `GIT` — 53 named + `GIT` = 54. Schema membership alone
 * is not enough: a member OSV.dev still rejects is withheld until it is accepted. `GIT` is valid through
 * the `$defs.ecosystemWithSuffix` pattern, not the named enum. `GSD` is excluded: it is
 * a vulnerability-ID prefix (`GSD-2020-1000`, `$defs.prefix`), not an ecosystem.
 * `bun run check:ecosystems` reports drift against the live schema and API.
 * Entries use the canonical case OSV.dev requires on the wire.
 * Source: https://github.com/ossf/osv-schema/blob/main/validation/schema.json
 *         (rendered: https://ossf.github.io/osv-schema/#affectedpackageecosystem-field)
 */
export const SUPPORTED_ECOSYSTEMS: readonly string[] = [
  'AlmaLinux',
  'Alpaquita',
  'Alpine',
  'Android',
  'Azure Linux',
  'BellSoft Hardened Containers',
  'Bioconductor',
  'Bitnami',
  'Chainguard',
  'CleanStart',
  'ConanCenter',
  'CRAN',
  'crates.io',
  'Debian',
  'Docker Hardened Images',
  'Echo',
  'FreeBSD',
  'GHC',
  'GitHub Actions',
  'Go',
  'Hackage',
  'Hex',
  'Homebrew',
  'Julia',
  'Kubernetes',
  'Linux',
  'Mageia',
  'Maven',
  'MinimOS',
  'npm',
  'NuGet',
  'opam',
  'openEuler',
  'openSUSE',
  'OSS-Fuzz',
  'Packagist',
  'Photon OS',
  'Pub',
  'PyPI',
  'Raspberry Pi OS',
  'Red Hat',
  'Red Hat Lightwell',
  'Rocky Linux',
  'Root',
  'RubyGems',
  'SUSE',
  'SwiftURL',
  'TuxCare',
  'Ubuntu',
  'vcpkg',
  'VSCode',
  'Wolfi',
  'WordPress',
  // Accepted via the ecosystemWithSuffix pattern, not the named ecosystemName enum.
  'GIT',
] as const;

/**
 * Bases that take no suffix, last verified 2026-11-30. The rule: the OSV schema's
 * `ecosystems.json` defines no suffix for the base, and no `affected[].package.ecosystem` in
 * OSV.dev's per-ecosystem exports (`gs://osv-vulnerabilities/<ecosystem>/all.zip`, withdrawn
 * records included) writes the base with one. OSV.dev validates only the base before the
 * first colon and matches the whole string exactly, so a suffix on one of these bases matches
 * nothing and reads as a clean result. `GIT` belongs here because OSV.dev accepts only the
 * exact `GIT`. Docker Hardened Images does not: its schema entry names no suffix, yet OSV.dev
 * stores keys such as `Docker Hardened Images:Debian:13`.
 */
export const NO_SUFFIX_ECOSYSTEMS: ReadonlySet<string> = new Set([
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
]);

const byFoldedName = new Map<string, string | undefined>();
for (const ecosystem of SUPPORTED_ECOSYSTEMS) {
  const folded = ecosystem.toLowerCase();
  byFoldedName.set(folded, byFoldedName.has(folded) ? undefined : ecosystem);
}

/**
 * Package-manager and language names that each name exactly one OSV ecosystem, matched in
 * any case but only bare: OSV answers a suffix on a known base with no results, so
 * `cargo:foo` stays an unknown base OSV rejects rather than becoming a false clean.
 */
const BARE_NAME_ECOSYSTEMS = new Map([
  ['cargo', 'crates.io'],
  ['crates', 'crates.io'],
  ['composer', 'Packagist'],
  ['python', 'PyPI'],
  ['pip', 'PyPI'],
  ['gem', 'RubyGems'],
]);

/**
 * Fold a known base name to its canonical spelling, preserving any suffix verbatim, or map a
 * bare package-manager name to its ecosystem. A catalog name always wins over a bare-name mapping.
 */
export function canonicalEcosystem(ecosystem: string): string {
  const separator = ecosystem.indexOf(':');
  const base = separator < 0 ? ecosystem : ecosystem.slice(0, separator);
  const folded = base.toLowerCase();
  const canonical =
    byFoldedName.get(folded) ?? (separator < 0 ? BARE_NAME_ECOSYSTEMS.get(folded) : undefined);
  if (canonical === undefined || canonical === base) return ecosystem;
  return separator < 0 ? canonical : canonical + ecosystem.slice(separator);
}
