/**
 * @fileoverview The rule that keeps a package lookup from reading clean when part of it went
 * unchecked, shared by the package and batch query tools.
 * @module mcp-server/tools/inconclusive-result
 */

import { z } from '@cyanheads/mcp-ts-core';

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
  versionOrderingUnavailable?: true | undefined;
}

/**
 * True when part of the package went unchecked: Ubuntu source resolution was unavailable, or an
 * advisory range could not be compared with the queried version. A result without findings is
 * then inconclusive, never clean.
 */
export function isInconclusive(result: LookupCoverage): boolean {
  return result.sourceResolutionUnavailable === true || result.versionOrderingUnavailable === true;
}
