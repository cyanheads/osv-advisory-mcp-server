/**
 * @fileoverview The rule that keeps a package lookup from reading clean when part of it went
 * unchecked, shared by the package and batch query tools.
 * @module mcp-server/tools/inconclusive-result
 */

import { z } from '@cyanheads/mcp-ts-core';
import { escapeAdvisoryInline } from './render-escape.js';

/** Output schema of the `unverifiedEcosystemSuffix` flag, shared by both query tools. */
export const UnverifiedEcosystemSuffixField = z
  .literal(true)
  .optional()
  .describe(
    'The Ubuntu ecosystem suffix uses an unverified variant or variant-release stream not verified as populated in the OSV Ubuntu catalog. OSV was still queried so newly populated streams can return advisories, but an empty result is inconclusive.',
  );

/** Caller-facing explanation of `unverifiedEcosystemSuffix`, shared by both query tools. */
export const UNVERIFIED_ECOSYSTEM_SUFFIX =
  'Ubuntu ecosystem suffix uses an unverified variant or variant-release stream. OSV was still queried so newly populated streams can return advisories, but an empty result is inconclusive. Query a verified Ubuntu release or stream key (for example Ubuntu:22.04:LTS, Ubuntu:Pro:16.04:LTS, or Ubuntu:Pro:FIPS-updates:22.04:LTS).';

/** Output schema of the `unverifiedGitTag` flag, shared by both query tools. */
export const UnverifiedGitTagField = z
  .literal(true)
  .optional()
  .describe(
    'Complete initial exact GIT lookup returned zero advisories. OSV returns an empty result identically for unaffected tags, unknown tags, and unindexed repositories, and GIT tag lookups cannot match commit-range-only advisories, so GIT tags remain unverified even when pkg:github also checked GitHub Actions — an empty result is inconclusive rather than confirmed clean. Plain GIT tuples check GIT only (for GitHub Actions, use pkg:github or { name: "<owner>/<repo>", ecosystem: "GitHub Actions" }). Verify the tag and repository URL or call osv_query_commit with the resolved commit hash (osv_query_commit matches GIT commit ranges only, missing version-range-only GitHub Actions advisories).',
  );

/** Caller-facing explanation of `unverifiedGitTag`, shared by both query tools. */
export const UNVERIFIED_GIT_TAG =
  'OSV returns an empty result identically for unaffected tags, unknown tags, and unindexed GIT repositories (and tag lookups cannot match commit-range-only advisories), so GIT tags remain unverified even when pkg:github also checked GitHub Actions and zero findings is inconclusive rather than confirmed clean. Plain GIT tuples check GIT only (for GitHub Actions, use pkg:github or { name: "<owner>/<repo>", ecosystem: "GitHub Actions" }). Verify the tag and repository URL or call osv_query_commit with the resolved commit hash (osv_query_commit matches GIT commit ranges only, missing version-range-only GitHub Actions advisories).';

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

/** Output schema of optional deps.dev (and RubyGems.org v2 fallback) release verification, shared by both query tools. */
export const ReleaseVerificationSchema = z
  .object({
    status: z
      .enum(['found', 'not_found', 'unchecked'])
      .describe(
        'Public release verification status from deps.dev (falling back to RubyGems.org v2 ?platform= when a platform-specific RubyGems release is absent from deps.dev): "found" (indexed in deps.dev or RubyGems.org), "not_found" (absent from deps.dev public index, and from RubyGems.org for platform-specific gems — inconclusive, not confirmed clean), or "unchecked" (lookup failed, timed out, hit the batch cap, or was rate-limited; advisory result unchanged).',
      ),
    publishedAt: z
      .string()
      .optional()
      .describe(
        'ISO 8601 publication timestamp reported by deps.dev (or RubyGems.org v2 fallback for platform-specific RubyGems) when available.',
      ),
    deprecated: z
      .literal(true)
      .optional()
      .describe(
        'True when deps.dev (or RubyGems.org v2 fallback) reports the release is deprecated, yanked, or retracted in its package registry.',
      ),
    deprecatedReason: z
      .string()
      .optional()
      .describe(
        'Non-empty trimmed registry deprecation, yank, or retraction reason from deps.dev (or "yanked" from RubyGems.org v2 fallback). Upstream text.',
      ),
  })
  .describe(
    'Public release verification from deps.dev (falling back to RubyGems.org v2 ?platform= on deps.dev misses for platform-specific RubyGems releases) for complete, initial, exact, 0-advisory lookups in bare npm, PyPI, Maven, Go (excluding stdlib/toolchain), crates.io, NuGet, and RubyGems. Absent on all other lookups.',
  );

/** Typed deps.dev release verification payload shared across service and tools. */
export type ReleaseVerification = z.infer<typeof ReleaseVerificationSchema>;

/** Caller-facing explanation when deps.dev's public index (and RubyGems.org for platform-specific gems) has no entry for a release. */
export const RELEASE_NOT_FOUND =
  "Release was not found in deps.dev's public index (or RubyGems.org for platform-specific gems; it may be a typo, unreleased, yanked, private, or unindexed). An empty advisory result is inconclusive, not confirmed clean.";

/** Format a release verification summary for tool `content[]`, escaping upstream-controlled fields. */
export function formatReleaseDetails(release: ReleaseVerification): string {
  const parts: string[] = [release.status];
  if (release.publishedAt !== undefined) {
    parts.push(`published ${escapeAdvisoryInline(release.publishedAt)}`);
  }
  if (release.deprecated) {
    parts.push(
      release.deprecatedReason !== undefined
        ? `deprecated: ${escapeAdvisoryInline(release.deprecatedReason)}`
        : 'deprecated',
    );
  }
  return parts.join(', ');
}

/** The lookup flags that leave a result without findings unconfirmed. */
export interface LookupCoverage {
  release?: Pick<ReleaseVerification, 'status'> | undefined;
  sourceResolutionUnavailable?: true | undefined;
  unverifiedEcosystemSuffix?: true | undefined;
  unverifiedGitTag?: true | undefined;
  versionOrderingUnavailable?: true | undefined;
}

/**
 * True when part of the package went unchecked, a 0-advisory GIT tag could not be verified, or
 * the release was absent from deps.dev's public index: Ubuntu source resolution was unavailable,
 * an Ubuntu ecosystem suffix used an unverified variant or variant-release stream, a complete
 * initial exact GIT lookup returned zero advisories (`unverifiedGitTag`), an advisory range could
 * not be compared with the queried version, or deps.dev returned `not_found`. A result without
 * findings is then inconclusive, never clean. `release.status === 'unchecked'` (deps.dev
 * error/timeout) does not make a result inconclusive.
 */
export function isInconclusive(result: LookupCoverage): boolean {
  return (
    result.sourceResolutionUnavailable === true ||
    result.unverifiedEcosystemSuffix === true ||
    result.unverifiedGitTag === true ||
    result.versionOrderingUnavailable === true ||
    result.release?.status === 'not_found'
  );
}
