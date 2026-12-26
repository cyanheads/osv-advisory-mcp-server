/**
 * @fileoverview The rule that keeps a package lookup from reading clean when part of it went
 * unchecked, shared by the package and batch query tools.
 * @module mcp-server/tools/inconclusive-result
 */

import { z } from '@cyanheads/mcp-ts-core';

/** Output schema of the `unverifiedEcosystemSuffix` flag, shared by both query tools. */
export const UnverifiedEcosystemSuffixField = z
  .literal(true)
  .optional()
  .describe(
    'The Ubuntu ecosystem suffix uses an unverified variant stream not in the known OSV Ubuntu catalog. The suffix was queried as written so future OSV streams can still return advisories, but an empty result is inconclusive.',
  );

/** Caller-facing explanation of `unverifiedEcosystemSuffix`, shared by both query tools. */
export const UNVERIFIED_ECOSYSTEM_SUFFIX =
  'Ubuntu ecosystem suffix uses an unverified variant stream. The suffix was queried as written, so an empty result is inconclusive. Query a verified Ubuntu release or stream key (for example Ubuntu:22.04:LTS, Ubuntu:Pro:16.04:LTS, or Ubuntu:Pro:FIPS-updates:22.04:LTS).';

/** Output schema of the `versionOrderingUnavailable` flag, shared by both query tools. */
export const VersionOrderingUnavailableField = z
  .literal(true)
  .optional()
  .describe(
    'An advisory range could not be compared with this version: OSV cannot order GitHub Actions versions, and this one is not full SemVer (a major tag, branch or commit) or a range bound did not parse. Explicit version-list matches are kept. Findings may be incomplete; a result without findings is inconclusive.',
  );

/** Caller-facing explanation of `versionOrderingUnavailable`, shared by both query tools. */
export const VERSION_ORDERING_UNAVAILABLE =
  'Version ordering was unavailable, so an advisory range that could not be compared with this version was not evaluated. Findings may be incomplete, and an empty result is inconclusive. For a tag, branch or commit, query the exact x.y.z release it points to.';

/** The lookup flags that leave a result without findings unconfirmed. */
export interface LookupCoverage {
  sourceResolutionUnavailable?: true | undefined;
  unverifiedEcosystemSuffix?: true | undefined;
  versionOrderingUnavailable?: true | undefined;
}

/**
 * True when part of the package went unchecked: Ubuntu source resolution was unavailable, an
 * Ubuntu ecosystem suffix used an unverified variant stream, or an advisory range could not be
 * compared with the queried version. A result without findings is then inconclusive, never clean.
 */
export function isInconclusive(result: LookupCoverage): boolean {
  return (
    result.sourceResolutionUnavailable === true ||
    result.unverifiedEcosystemSuffix === true ||
    result.versionOrderingUnavailable === true
  );
}
