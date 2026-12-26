---
name: osv-advisory-guide
description: Use osv_* tools to audit resolved dependencies or Git commits, monitor package advisories across versions, retrieve oversized results, and choose fixes without mistaking incomplete coverage for a clean scan.
license: Apache-2.0
metadata:
  author: "cyanheads"
  version: "1.8"
---

## Scope

Use OSV to check exact package versions or full Git commits against public advisories, or to monitor advisories for a package across releases. This keyless lookup cannot assess source code or prove a dependency is safe. Resolve dependency ranges from a lockfile before auditing them.

## Identifiers

Take advisory IDs from `osv_query_package`, `osv_query_batch`, or `osv_query_commit` results and pass them to `osv_get_vulnerability`. CVE aliases identify the same reported vulnerability in another database. Distribution advisories may instead list several vulnerabilities in `upstream`; use CVE-shaped values from either list for NVD lookup, while retaining the original advisory count. `related` IDs describe relationships, not aliases. Within one result, `sameAs` and `distinctVulnCount` group the advisories that share an ID or alias, directly or through each other; `vulnCount` still counts every advisory. `upstream` and `related` never group, and the grouping covers only the advisories in that reply, so counts do not add across `nextCursor` segments. Retrieve affected-entry source metadata when remediation depends on imported Go packages or symbols.

Page paths and revisions come from the response being retrieved. Repeat the original batch in order, including clean and failed rows. Filtering the input changes which package a row pointer names. For one package alone, switch to `osv_query_package`.

Take the release from the audited system or SBOM. `Alpine:v3.17`, `Alpine:3.17.3`, and `distro=alpine-3.17.3` select the same branch. Debian tuples and PURLs can use a release, point release, or codename such as `debian-12`, `debian-12.4`, or `bookworm`; `Debian:bookworm` resolves to `Debian:12`. A suffix on a base that takes none, such as `npm`, `PyPI`, or `Go`, fails as `invalid_ecosystem`. For a tuple such as `Ubuntu:jammy`, check the effective ecosystem in the response. `Ubuntu:Pro:<release>` and verified named OSV Ubuntu variants (`Pro:FIPS`, `Pro:FIPS-updates`, `Pro:FIPS-preview`, `Pro:Realtime`, `Nvidia-BlueField`, matched case-insensitively) append `:LTS` on LTS releases, while bare `Ubuntu:<release>` and non-LTS releases stay without `:LTS`. Malformed multi-segment Ubuntu suffixes fail as `invalid_ecosystem_suffix` naming the canonical form. A syntactically valid unverified Ubuntu variant (such as `Ubuntu:ESM:16.04`) still queries OSV as written, but flags `unverifiedEcosystemSuffix` so an empty result is inconclusive rather than clean. If an abbreviated release or case variant matches several OSV keys, choose the exact stream from the audited system. Use a numeric Ubuntu PURL qualifier such as `ubuntu-22.04` or `ubuntu-6.06` to select `Ubuntu:22.04` or `Ubuntu:6.06`.

For Ubuntu binaries, pass the installed name and release, including its Pro, LTS, or named variant scope (including early releases such as `Ubuntu:6.06:LTS` and variants such as `Ubuntu:Pro:FIPS-updates:22.04:LTS`). Include the installed version for exposure checks. OSV indexes advisories by source package, and both exact and package-wide lookups map binaries on all release-qualified Ubuntu streams and numeric Ubuntu PURLs. A binary can map to several sources on one release and a single source on another. If source resolution is unavailable, record the audit as incomplete even when the supplied name returns no findings. In a batch, `summary.sourceResolutionUnavailableRowRanges` identifies the rows to retry by their original indices.

If an Ubuntu PURL cursor predates release-scoped lookup, omit it and repeat the original PURL query to start over within the requested release.

Maven coordinates need both group ID and artifact ID. Composer PURLs use the Packagist vendor/package identity. Preserve an explicit repository URL when the lockfile supplies it. A repository-scoped empty result does not establish that the public registry package is clean.

## Gates

1. Before reporting an audit complete, account for every input row. Check row errors and upstream `truncated` flags; an errored or truncated row cannot establish a clean result, nor can a row flagged `sourceResolutionUnavailable`, `unverifiedEcosystemSuffix`, or `versionOrderingUnavailable`. An `unverifiedEcosystemSuffix` row queried a syntactically valid Ubuntu variant outside the verified OSV catalog as written; re-query a verified Ubuntu release or stream key before treating an empty result as clean, and check `summary.unverifiedEcosystemSuffixRowRanges` in a batch. OSV cannot order GitHub Actions versions, so this server matches them, and a major tag, branch, or SHA cannot be compared with an advisory range: query the exact `x.y.z` release instead. In a batch, `summary.versionOrderingUnavailableRowRanges` lists those rows. Cancellation is a failed call, not a completed scan.
2. Before drawing conclusions from an oversized reply, retrieve the omitted fields needed for the decision. A preview is incomplete. Use `page` for fields and `cursor` to continue upstream matching.
3. Before recommending a fixed version, identify the affected interval and release line that contains the queried version. `fixedVersions` includes fixes for multiple intervals, in advisory order; it is not a sorted upgrade recommendation. Inspect ordered range events when the release line matters.
4. Keep package-scoped remediation attached to the original package query. A full advisory covers every affected package, and its severity may differ from the queried package's severity. When aliases disagree, compare each finding's `severitySource` before quoting a score. A provider label can take precedence over a CVSS vector. A missing severity label means severity is unknown.

## Core chain

Audit resolved dependencies with `osv_query_batch`, then fetch full advisory records only where the remediation decision needs more detail. Keep the original row identity when relating an advisory to a dependency. For a single dependency use `osv_query_package`; retain that query when retrieving package-scoped fixes and severity.

The initial batch summary retains ascending zero-based `vulnerableRows`, `informationalOnlyRows`, `errorRows`, and `truncatedRows`, including when the preview omits those rows. Memberships are independent: a vulnerable or errored row can also be truncated. `informationalOnlyRows` marks completely checked vulnerable rows whose every finding is a RustSec warning (`informational`: `unmaintained`, `unsound`, or `notice`). Those rows are still vulnerable, never clean. A GHSA advisory for the same notice carries no `informational` kind, so a row holding one stays out of the list. An unmaintained crate is remediated by replacing it, while `unsound` advisories can carry fixes. Retrieve a listed index with `/results/<index>`; continuation pages preserve original input indices and do not recompute the scan summary.

If `summary.nextInputOffset` is set, the scan processed only the prefix. Slice the current submission at that offset and submit the remainder. Accumulate the offsets across calls to map each chunk's row indices back to the original input. Repeat until `nextInputOffset` is null.

## Workflows

**Monitor a package.** Call `osv_query_package` with `all_versions: true` and omit the version, including in the PURL. For Ubuntu, Alpine or Debian, keep the distribution release. Preserve this scope through every cursor and field page. Compare advisory IDs and `modified` timestamps across complete lookups. If an ID disappears, retrieve it with `osv_get_vulnerability` and check `withdrawn` before marking it withdrawn. To assess exposure, start a fresh query for the exact installed version. A package-wide result cannot answer that question, even when empty.

**Retrieve an oversized result.** Repeat the original tool input with the announced `overflow.page`. Continue the same path using the returned next offset and revision until the next offset is null. Retrieve each deferred child separately from offset zero without the parent's revision. Reuse the announced advisory ID for package advisory pages. A lookup error on a batch row's field page, other than `stale_page_revision`, means the row is unchecked, not clean: retry the same path. Do not pass an output page object back as a request. A stale revision requires restarting that node without a revision; pages are fresh lookups, not a historical snapshot.

**Resume OSV matching.** Pass `nextCursor` as `cursor` with the same package identifier or commit. For a batch row, resume with `osv_query_package` and that row's original identifier. Repeat the input cursor when retrieving fields from a resumed reply. An empty terminal resume confirms exhaustion of that continuation.

**Inspect source revisions.** Use `osv_query_commit` for a full Git commit. Read GIT repositories and ordered events for source-level boundaries; a commit query has no package identity and supplies no package-specific fixed-version list. Switch to an exact package-version query when the task becomes choosing a dependency release.
