<div align="center">
  <h1>@cyanheads/osv-advisory-mcp-server</h1>
  <p><b>Query OSV.dev for package vulnerabilities, batch-audit dependency lists, and fetch full advisory records via MCP. STDIO or Streamable HTTP.</b>
  <div>5 Tools · 1 Skill</div>
  </p>
</div>

<div align="center">

[![Version](https://img.shields.io/badge/Version-0.7.4-blue.svg?style=flat-square)](./CHANGELOG.md) [![License](https://img.shields.io/badge/License-Apache%202.0-orange.svg?style=flat-square)](./LICENSE) [![Docker](https://img.shields.io/badge/Docker-ghcr.io-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/users/cyanheads/packages/container/package/osv-advisory-mcp-server) [![MCP SDK](https://img.shields.io/badge/MCP%20SDK-^2.6.0-green.svg?style=flat-square)](https://modelcontextprotocol.io/) [![npm](https://img.shields.io/npm/v/@cyanheads/osv-advisory-mcp-server?style=flat-square&logo=npm&logoColor=white)](https://www.npmjs.com/package/@cyanheads/osv-advisory-mcp-server) [![TypeScript](https://img.shields.io/badge/TypeScript-^7.1.2-3178C6.svg?style=flat-square)](https://www.typescriptlang.org/) [![Bun](https://img.shields.io/badge/Bun-v1.5.0%2B-blueviolet.svg?style=flat-square)](https://bun.sh/)

</div>

<div align="center">

[![Install in Claude Desktop](https://img.shields.io/badge/Install_in-Claude_Desktop-D97757?style=for-the-badge&logo=anthropic&logoColor=white)](https://github.com/cyanheads/osv-advisory-mcp-server/releases/latest/download/osv-advisory-mcp-server.mcpb) [![Install in Codex](https://img.shields.io/badge/Install_in-Codex-000000?style=for-the-badge&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyByb2xlPSJpbWciIHZpZXdCb3g9IjAgMCAyNCAyNCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj48dGl0bGU%2BT3BlbkFJPC90aXRsZT48cGF0aCBmaWxsPSJ3aGl0ZSIgZD0iTTIyLjI4MTkgOS44MjExYTUuOTg0NyA1Ljk4NDcgMCAwIDAtLjUxNTctNC45MTA4IDYuMDQ2MiA2LjA0NjIgMCAwIDAtNi41MDk4LTIuOUE2LjA2NTEgNi4wNjUxIDAgMCAwIDQuOTgwNyA0LjE4MThhNS45ODQ3IDUuOTg0NyAwIDAgMC0zLjk5NzcgMi45IDYuMDQ2MiA2LjA0NjIgMCAwIDAgLjc0MjcgNy4wOTY2IDUuOTggNS45OCAwIDAgMCAuNTExIDQuOTEwNyA2LjA1MSA2LjA1MSAwIDAgMCA2LjUxNDYgMi45MDAxQTUuOTg0NyA1Ljk4NDcgMCAwIDAgMTMuMjU5OSAyNGE2LjA1NTcgNi4wNTU3IDAgMCAwIDUuNzcxOC00LjIwNTggNS45ODk0IDUuOTg5NCAwIDAgMCAzLjk5NzctMi45MDAxIDYuMDU1NyA2LjA1NTcgMCAwIDAtLjc0NzUtNy4wNzI5em0tOS4wMjIgMTIuNjA4MWE0LjQ3NTUgNC40NzU1IDAgMCAxLTIuODc2NC0xLjA0MDhsLjE0MTktLjA4MDQgNC43NzgzLTIuNzU4MmEuNzk0OC43OTQ4IDAgMCAwIC4zOTI3LS42ODEzdi02LjczNjlsMi4wMiAxLjE2ODZhLjA3MS4wNzEgMCAwIDEgLjAzOC4wNTJ2NS41ODI2YTQuNTA0IDQuNTA0IDAgMCAxLTQuNDk0NSA0LjQ5NDR6bS05LjY2MDctNC4xMjU0YTQuNDcwOCA0LjQ3MDggMCAwIDEtLjUzNDYtMy4wMTM3bC4xNDIuMDg1MiA0Ljc4MyAyLjc1ODJhLjc3MTIuNzcxMiAwIDAgMCAuNzgwNiAwbDUuODQyOC0zLjM2ODV2Mi4zMzI0YS4wODA0LjA4MDQgMCAwIDEtLjAzMzIuMDYxNUw5Ljc0IDE5Ljk1MDJhNC40OTkyIDQuNDk5MiAwIDAgMS02LjE0MDgtMS42NDY0ek0yLjM0MDggNy44OTU2YTQuNDg1IDQuNDg1IDAgMCAxIDIuMzY1NS0xLjk3MjhWMTEuNmEuNzY2NC43NjY0IDAgMCAwIC4zODc5LjY3NjVsNS44MTQ0IDMuMzU0My0yLjAyMDEgMS4xNjg1YS4wNzU3LjA3NTcgMCAwIDEtLjA3MSAwbC00LjgzMDMtMi43ODY1QTQuNTA0IDQuNTA0IDAgMCAxIDIuMzQwOCA3Ljg3MnptMTYuNTk2MyAzLjg1NThMMTMuMTAzOCA4LjM2NCAxNS4xMTkyIDcuMmEuMDc1Ny4wNzU3IDAgMCAxIC4wNzEgMGw0LjgzMDMgMi43OTEzYTQuNDk0NCA0LjQ5NDQgMCAwIDEtLjY3NjUgOC4xMDQydi01LjY3NzJhLjc5Ljc5IDAgMCAwLS40MDctLjY2N3ptMi4wMTA3LTMuMDIzMWwtLjE0Mi0uMDg1Mi00Ljc3MzUtMi43ODE4YS43NzU5Ljc3NTkgMCAwIDAtLjc4NTQgMEw5LjQwOSA5LjIyOTdWNi44OTc0YS4wNjYyLjA2NjIgMCAwIDEgLjAyODQtLjA2MTVsNC44MzAzLTIuNzg2NmE0LjQ5OTIgNC40OTkyIDAgMCAxIDYuNjgwMiA0LjY2ek04LjMwNjUgMTIuODYzbC0yLjAyLTEuMTYzOGEuMDgwNC4wODA0IDAgMCAxLS4wMzgtLjA1NjdWNi4wNzQyYTQuNDk5MiA0LjQ5OTIgMCAwIDEgNy4zNzU3LTMuNDUzN2wtLjE0Mi4wODA1TDguNzA0IDUuNDU5YS43OTQ4Ljc5NDggMCAwIDAtLjM5MjcuNjgxM3ptMS4wOTc2LTIuMzY1NGwyLjYwMi0xLjQ5OTggMi42MDY5IDEuNDk5OHYyLjk5OTRsLTIuNTk3NCAxLjQ5OTctMi42MDY3LTEuNDk5N1oiLz48L3N2Zz4%3D)](https://developers.openai.com/codex/mcp) [![Install in GitHub Copilot](https://img.shields.io/badge/Install_in-GitHub_Copilot-000000?style=for-the-badge&logo=githubcopilot&logoColor=white)](https://vscode.dev/redirect?url=vscode:mcp/install?%7B%22name%22%3A%22osv-advisory-mcp-server%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22%40cyanheads%2Fosv-advisory-mcp-server%22%5D%7D)

[![Framework](https://img.shields.io/badge/Built%20on-@cyanheads/mcp--ts--core-67E8F9?style=flat-square)](https://www.npmjs.com/package/@cyanheads/mcp-ts-core)

</div>

<div align="center">

**Public Hosted Server:** [https://osv-advisory.caseyjhand.com/mcp](https://osv-advisory.caseyjhand.com/mcp)

</div>

---

## Overview

Check a package version or Git commit against OSV.dev, track advisories across package versions, or audit a dependency list or SBOM. Fetch complete advisory records with CVSS severity, CVE aliases, and affected version ranges. Package and batch lookups also verify 0-advisory exact releases against deps.dev's public index (with RubyGems.org v2 fallback for platform-specific RubyGems) and flag matches in the public-domain (CC0 1.0) CISA Known Exploited Vulnerabilities (KEV) catalog inline — all keyless.

### Tools

| Tool | Description |
|:---|:---|
| `osv_query_package` | Check one version or list advisories across versions by name and ecosystem or Package URL (PURL) |
| `osv_query_batch` | Audit the first 1,000 package versions in a submission of up to 5,000 |
| `osv_query_commit` | Query known vulnerabilities for a full Git commit hash |
| `osv_get_vulnerability` | Fetch the full advisory record for a single OSV vulnerability ID |
| `osv_list_ecosystems` | Return the list of supported ecosystem identifier strings |

## Capability reference

### `osv_query_package` <sub>tool</sub>

- To check an installed version, provide `name`, `ecosystem`, and `version`, or a `purl` such as `pkg:pypi/jinja2@3.1.4`. Give exactly one version, either embedded in the PURL or supplied separately. Use the resolved version from a lockfile
- To track advisories across versions, use `{"name":"lodash","ecosystem":"npm","all_versions":true}` or `{"purl":"pkg:npm/lodash","all_versions":true}`. Omit the version in both forms. Ubuntu, Alpine and Debian require a release in the ecosystem suffix or PURL `distro`. The result has `queryMeta.version: null` and cannot establish whether an installed version is affected. Track changes by `id` and `modified`. If an ID disappears, check `withdrawn` with `osv_get_vulnerability`
- Known ecosystem bases normalize case (`pypi` → `PyPI`). Known release spellings resolve to their OSV keys, for example `Debian:bookworm` to `Debian:12`. Use the exact release or stream when a spelling is ambiguous. A suffix on `npm` or `PyPI` fails as `invalid_ecosystem`
- Alpine needs a release branch, such as `Alpine:v3.17`, `Alpine:3.17.3`, or `distro=alpine-3.17.3` in a PURL. Debian tuples and PURLs accept a release (`12`), a point release (`12.4`), or a codename, with an optional `debian-` prefix (`Debian:bookworm`, `distro=bookworm`). Releases before 7 carry a minor number (`3.1`, `4.0`): a bare `4`, `5`, or `6` selects `4.0`, `5.0`, or `6.0`, and a bare `1`, `2`, or `3` is rejected because it names several releases. Ubuntu PURLs with an explicit `distro` qualifier resolve like tuples: numeric qualifiers such as `distro=ubuntu-22.04.1` or `distro=ubuntu-6.06` select `Ubuntu:22.04` or `Ubuntu:6.06`, while codename, LTS, `Pro`, colon-form variant-stream qualifiers (such as `distro=jammy`, `distro=Pro:22.04`, or `distro=Pro:FIPS-updates:22.04`), and the 10 Canonical slash-form prefixes (`trusty/esm`, `esm-infra/*`, `esm-infra-legacy/*`, `esm-apps/*`, `esm-apps-legacy/*`, `fips/*`, `fips-updates/*`, `fips-preview/*`, `realtime/*`, `bluefield/*`; literal `/` or `%2F`, qualifier-only, LTS codenames only) follow the same Ubuntu normalization, per-release verification, and error rules
- Both package tools resolve Ubuntu binary names to source packages on all release-qualified Ubuntu streams — standard releases (including pre-10 releases such as `Ubuntu:6.06:LTS`), `Pro`, LTS, named variants such as `Ubuntu:Pro:FIPS-updates:22.04:LTS`, and Ubuntu PURLs with any explicit `distro` qualifier (numeric, codename, colon-form variant stream, or Canonical slash-form qualifier) — in both exact and package-wide queries. For example, `libssl3` on `Ubuntu:22.04:LTS` resolves to `openssl`. Only `Ubuntu:<release>` goes to the mapping service. Plain `Ubuntu:Pro:<release>[:LTS]` lookups (tuples and `trusty/esm`, `esm-infra/*`, `esm-infra-legacy/*`, `esm-apps/*`, `esm-apps-legacy/*` PURLs) also query OSV with `Ubuntu:<MM.YY>` so one call returns both Ubuntu Pro and base-release advisories (preserving `Ubuntu:Pro:<MM.YY>[:LTS]` in `queryMeta`/`results[]` and matching both for `fixedVersions` and `severitySource`), while named variants stay on exact variant keys. If the mapping service is unavailable, a fallback lookup covers only the supplied name and marks coverage incomplete. A mapping rate limit or exhausted deadline requires a retry
- For Ubuntu tuples and non-numeric Ubuntu PURL qualifiers, both `Ubuntu:Pro:<release>` (`14.04:LTS`–`26.04:LTS`, `25.10`) and recognized named OSV Ubuntu variants append `:LTS` when the Ubuntu release table marks the release LTS and are verified per release against populated OSV streams (matched case-insensitively): `Pro:FIPS` (`16.04:LTS`, `18.04:LTS`, `20.04:LTS`), `Pro:FIPS-updates` (`16.04:LTS`, `18.04:LTS`, `20.04:LTS`, `22.04:LTS`, `24.04:LTS`), `Pro:FIPS-preview` (`22.04:LTS`), `Pro:Realtime` (`22.04:LTS`, `24.04:LTS`), and `Nvidia-BlueField` (`22.04:LTS`, `24.04:LTS`). Bare `Ubuntu:<release>` (`Ubuntu:16.04`, `Ubuntu:22.04`) keeps its identity without `:LTS`, and non-LTS releases (`Ubuntu:24.10`, `Ubuntu:Pro:25.10`) stay without `:LTS` (appending `:LTS` to a known non-LTS release or codename such as `Ubuntu:oracular:lts` fails as `invalid_ecosystem_suffix`). Multi-segment Ubuntu suffixes must match `^(Pro:)?<variant>:<release>(:LTS)?$` (no empty or trailing segments, no `Ubuntu`, `Pro`, `LTS`, codename, or release in variant position, and no `:LTS` on known non-LTS releases); malformed forms fail as `invalid_ecosystem_suffix` naming a verified canonical same-release form where available. Unpopulated Pro releases (such as `esm-infra/precise` / `Ubuntu:Pro:12.04:LTS` or `Ubuntu:Pro:24.10`), unpopulated variant-release streams on a recognized variant (such as `Ubuntu:Pro:FIPS:22.04`, which completes to `Ubuntu:Pro:FIPS:22.04:LTS`, or `distro=fips/jammy`), and syntactically valid unknown variants (such as `Ubuntu:ESM:16.04`) still query OSV, but set `queryMeta.unverifiedEcosystemSuffix: true` and mark an empty result inconclusive; verified Pro and variant-release streams remain eligible for clean
- `pkg:github/<owner>/<repo>` PURLs query both `GIT` (`https://github.com/<owner>/<repo>`, dual-case on mixed-case paths) and `GitHub Actions` (`<owner>/<repo>`, dual-case on mixed-case names, versionless with local SemVer matching in exact mode), deduplicating by ID and scoping `fixedVersions` and severity across both; plain `GIT` tuples stay `GIT`-only (for a GitHub Action, pass `pkg:github` or `{ name: "<owner>/<repo>", ecosystem: "GitHub Actions" }`). Non-`github.com` `repository_url` qualifiers on `pkg:github` are rejected — pass a `GIT` tuple with the repository URL instead; `pkg:gitlab`, `pkg:bitbucket`, and `pkg:docker` remain unsupported. For `GIT` queries, pass project-page casing on the repository URL: scheme, host, and trailing `.GIT` normalize automatically and mixed-case paths query both preserved and lowercased spellings, whereas a lowercase URL cannot discover mixed-case OSV records. Package-less `GIT` `affected[]` entries whose `GIT` range `repo` matches the normalized repository URL populate `fixedVersions` from `SEMVER`/`ECOSYSTEM` ranges (never `GIT` commit hashes) and feed package-scoped `severitySource`. Full 40-character SHA-1 or 64-character SHA-256 commit hashes are refused on `GIT` and `pkg:github` lookups (`invalid_version` — `osv_query_commit` only matches advisories with `GIT` commit ranges and misses version-range-only `GitHub Actions` advisories; for an Action pinned by commit SHA, pass the resolved `x.y.z` tag or query `GitHub Actions` with `all_versions: true`). Complete, initial, exact 0-advisory `GIT` and `pkg:github` lookups set `queryMeta.unverifiedGitTag: true` (alongside `versionOrderingUnavailable: true` when a non-SemVer Action pin cannot be compared with a range advisory) and are inconclusive rather than clean because OSV returns empty identically for unaffected tags, unknown tags, and unindexed repositories
- Maven needs `groupId:artifactId` (a single `groupId/artifactId` slash normalizes). Composer PURLs map to Packagist; an optional `repository_url` keeps repository scope
- Unsupported ecosystem-specific constraints fail as `invalid_version`; npm/crates.io exact pins with `=` or `==` normalize to the installed version, and recognized RubyGems platform suffixes (such as `-x86_64-linux`, `-arm64-darwin`, `-x64-mingw-ucrt`, or `-java`) are stripped automatically in linear time on both tuples and `pkg:gem/` PURLs while preserving non-`ruby` platforms (including `pkg:gem/?platform=`) for RubyGems.org v2 fallback
- For exact GitHub Actions queries, the server compares the pin with advisory ranges using SemVer 2.0 precedence because OSV cannot order that ecosystem. A major tag, branch, commit or unparseable range bound sets `queryMeta.versionOrderingUnavailable`. An empty result is then inconclusive. Query the exact `x.y.z` release. Package-wide queries skip the comparison
- Each advisory carries CVE `aliases`, optional `upstream` IDs, `sameAs` IDs of the other advisories in the result for the same vulnerability, `severityLabel` with its `severitySource`, an optional RustSec `informational` kind (`unmaintained`, `unsound`, or `notice`), inline CISA KEV matches in `knownExploited` (`[{ cveId, dateAdded }]` across `id`, `aliases`, and `upstream`, never `related`; absence means absent from CISA KEV, not unexploited), the queried package's `fixedVersions`, `affectedRanges`, and `cweIds`. `knownExploitedCatalogUnavailable: true` is set without failing OSV results if the CISA KEV feed cannot be loaded (direct `.../knownExploited` field pages then fail with `ServiceUnavailable`). `queryMeta.vulnCount` counts every advisory; `queryMeta.distinctVulnCount` counts advisories that share an ID or alias once
- `pkg:golang/` `#subpath` PURLs query both the Go module path and the subpath in `Go` (merging by ID and scoping `fixedVersions` and severity across both while echoing the subpath and original `purl`; bare `Go` tuples stay exact single-target lookups). On complete, initial, exact, 0-advisory lookups in bare `npm`, `PyPI`, `Maven`, `Go` (excluding `stdlib`/`toolchain`; `pkg:golang/` `#subpath` PURLs verify the Go module path), `crates.io`, `NuGet`, and `RubyGems`, the tool also checks deps.dev and returns `release` (`status`, `publishedAt`, `deprecated`, `deprecatedReason`). When deps.dev returns `not_found` for a platform-specific RubyGems release (stripped suffix or `pkg:gem/?platform=`), it falls back to RubyGems.org API v2 (`?platform=`; yanked gems return `not_found`). `release.status === "not_found"` means the release is absent from deps.dev's public index (and from RubyGems.org for platform-specific gems: typo, unreleased, yanked, private, or unindexed) and marks the result inconclusive rather than clean; `deprecated: true` surfaces deprecated, yanked, or retracted releases; `unchecked` leaves OSV clean status intact
- `truncated: true` indicates more OSV pages remain. Pass `nextCursor` as `cursor` with the same identifier and version scope to continue. Repeat that input cursor alongside `page` when retrieving fields from a resumed reply. Only a complete initial lookup with an exact version, verified ecosystem suffix, successful source resolution, available version ordering, `release.status !== "not_found"`, and no `unverifiedGitTag` flag can confirm no known matches. An empty terminal resume only confirms exhaustion of the continuation
- When upgrading past Ubuntu cursor format updates (pre-0.7.2 Ubuntu PURL `distro` qualifiers, pre-0.6.0 numeric `distro` qualifiers, or pre-fix plain `Ubuntu:Pro` cursors), restart the query by omitting its old cursor so findings include the release-scoped or combined Pro and base-release stream

---

### `osv_query_batch` <sub>tool</sub>

- Submit 1–5,000 `{name, ecosystem, version}` tuples or `{purl, version?}` entries, each with exactly one version. The call processes the first 1,000. Set `OSV_BATCH_SERVE_OVER_CAP=false` to reject submissions above 1,000. `pkg:github/<owner>/<repo>` PURLs query both `GIT` and versionless `GitHub Actions` (dual-case on mixed-case paths and names, locally SemVer-matched, deduplicated by ID; plain `GIT` tuples stay `GIT`-only), mixed-case `GIT` URLs query both preserved and lowercased spellings, and full 40/64-hex commit hashes fail that row before I/O (`osv_query_commit` matches `GIT` commit ranges only; for GitHub Actions pass the resolved `x.y.z` tag or call `osv_query_package` with `GitHub Actions` and `all_versions: true`)
- `summary.submittedPackages`, `unprocessedCount`, and `nextInputOffset` account for the input. If `nextInputOffset` is set, submit `packages.slice(nextInputOffset)` in a new call and add that offset to its row indices. All outcome counts describe the processed prefix
- Each row carries `vulnerable`, `vulnCount`, `distinctVulnCount`, `vulns`, `truncated`, `error`, and (for complete 0-advisory rows in the 7 bare deps.dev ecosystems) `release`; findings carry `sameAs`, `informational`, and inline CISA KEV `knownExploited` matches where they apply. A failure lands in the affected rows' `error` instead of failing the call
- Each finding pairs `severityLabel` with its package-specific `severitySource`. The source includes the published label, Ubuntu priority or CVSS vector in `score`, plus `computedScore` for CVSS. Both label and source are null when severity is unknown
- Repeat the entire original `packages` array in the same order with a row page such as `{"path":"/results/2"}`. Index 2 refers to the third submitted package, even if earlier rows had no findings. Use `osv_query_package` to look up one package on its own
- `summary` totals the scan (`vulnerableCount`, `cleanCount`, `truncatedCount`, `errorCount`, `totalVulns`, `totalDistinctVulns`, `worstSeverity`). Truncated rows never count as clean, nor do rows with unavailable Ubuntu source resolution, an unverified Ubuntu ecosystem suffix, `unverifiedGitTag`, unavailable version ordering, or `release.status === "not_found"`. The OSV scan has a 50-second deadline (deps.dev release verification and RubyGems.org v2 fallback run post-OSV under a shared 10-second budget)
- `vulnerableRows`, `maliciousRows`, `knownExploitedRows`, `informationalOnlyRows`, `errorRows`, and `truncatedRows` in `summary` retain original zero-based indices even when the preview omits those rows. `maliciousRows` flags rows with `MAL-` malicious-package findings (which carry no severity or fix — remove the package and treat the host as compromised rather than upgrade); it covers `MAL-` records only and does not rule out malware recorded only under `GHSA-` or `PYSEC-` IDs, so still read the advisory summaries of vulnerable rows. `knownExploitedRows` flags rows with inline CISA KEV matches (`summary.knownExploitedCatalogUnavailable` is set without affecting `cleanCount` if the catalog cannot be loaded; absence from CISA KEV does not mean unexploited). Empty `maliciousRows` or `knownExploitedRows` never clears truncated, errored, or inconclusive rows. `informationalOnlyRows` lists vulnerable rows whose every finding carries a RustSec `informational` kind and none starts with `MAL-`, and whose check completed (no truncation, verified ecosystem suffix, and available Ubuntu source resolution and version ordering); they still count in `vulnerableCount`. A row there never appears in `errorRows`, `truncatedRows`, or `maliciousRows`; the other lists can overlap. Retrieve a row with `/results/<index>`
- `summary.sourceResolutionUnavailableRowRanges` identifies rows checked under their supplied Ubuntu names after a mapping failure. For example, `0,3-5` means rows 0, 3, 4, and 5. Those rows are excluded from `cleanCount` and `informationalOnlyRows`
- `summary.unverifiedEcosystemSuffixRowRanges` uses the same format for rows whose Ubuntu ecosystem suffix names an unverified variant or unpopulated Pro or variant-release stream (for example `Ubuntu:ESM:16.04`, `esm-infra/precise`, `Ubuntu:Pro:12.04`, `Ubuntu:Pro:FIPS:22.04`, or `distro=fips/jammy`). Those rows query OSV, set `unverifiedEcosystemSuffix: true`, and are excluded from `cleanCount` and `informationalOnlyRows`
- `summary.unverifiedGitTagRowRanges` uses the same format for complete 0-advisory `GIT` and `pkg:github` rows whose tag or repository could not be verified (`unverifiedGitTag: true`, paired with `versionOrderingUnavailableRowRanges` when a non-SemVer Action pin cannot be compared with a range advisory). Those rows are excluded from `cleanCount` and `informationalOnlyRows`; verify the tag/repo or call `osv_query_commit` (which matches `GIT` commit ranges only)
- `summary.versionOrderingUnavailableRowRanges` uses the same format for rows whose version could not be compared with an advisory range (GitHub Actions major tags, branches, and commits). Those rows are excluded from `cleanCount` and `informationalOnlyRows`; query the exact `x.y.z` release instead
- `summary.releaseNotFoundRowRanges` and `summary.deprecatedReleaseRowRanges` use the same format for 0-advisory rows whose release was absent from deps.dev's public index (or RubyGems.org for platform-specific gems — excluded from `cleanCount`) or marked deprecated, yanked, or retracted. `pkg:golang/` `#subpath` PURLs query both module and subpath in `Go` and verify the Go module path, and the RubyGems.org v2 fallback is capped per batch at ≤ 20 uncached GETs (concurrency ≤ 4, with HTTP 429 degrading remaining unstarted rows to `unchecked`)
- Resume a row through `osv_query_package` with its original identifier and `nextCursor` as `cursor`
- If a row's field page (`/results/<index>/vulns` or any other derived field) returns a timeout or upstream error, retry the same path; the row is unchecked, not clean. You can also retrieve `/results/<index>/error` for the row diagnostic

---

### `osv_query_commit` <sub>tool</sub>

- One full `commit`: 40 hexadecimal characters for SHA-1 or 64 for SHA-256; either letter case is accepted, abbreviations are rejected
- Advisories retain record-wide severity, aliases, upstream IDs, and GIT ranges with repository URLs and ordered events. Readable advisory sections retain complex values in fenced JSON. No package-specific `fixedVersions` are inferred. Matches only advisories with `GIT` commit ranges (missing version-range-only `GitHub Actions` advisories; for Actions, call `osv_query_package` with the resolved `x.y.z` tag or `all_versions: true`)
- Pass `nextCursor` as `cursor` with the same commit to continue a truncated result. An empty terminal resume confirms the continuation is exhausted

---

### `osv_get_vulnerability` <sub>tool</sub>

- One exact advisory ID from any OSV source (`GHSA-`, `PYSEC-`, `RUSTSEC-`, `GO-`, `DSA-`, `USN-`, `CVE-`, …), matched case-sensitively
- Full record: `details`, `aliases`, optional `upstream` and `related` IDs, every affected package with its ranges and source metadata, `severityLabel`, `cweIds`, `references`, `credits`, and the record-level `database_specific` metadata of the source database
- When OSV publishes evidence for a converted range, inspect `/affected/<index>/ranges/<index>/database_specific`. Its source tags and release boundaries accompany OSV's normalized events
- An unknown ID fails as `vulnerability_not_found`. When OSV reports that the vulnerability is indexed under canonical alias IDs, the error includes `data.aliases` and a recovery hint naming those IDs to re-query. `withdrawn` is set only on retracted advisories
- Does not enrich CISA KEV inline (nor does `osv_query_commit`); pass CVE-shaped `aliases` or `upstream` IDs to `nist-nvd-mcp-server` for CVSS base scores and CISA KEV status

---

### `osv_list_ecosystems` <sub>tool</sub>

- No input; returns the `ecosystems` strings the query tools accept, plus a `note` with the date the list was last checked against OSV.dev
- Returns canonical spellings. Query tools normalize known base names case-insensitively and forward unknown names to OSV.dev. Exact release keys retain their spelling. The bare names `cargo` and `crates` resolve to `crates.io`, `composer` to `Packagist`, `python` and `pip` to `PyPI`, and `gem` to `RubyGems` (any case, no suffix), in both `osv_query_package` and `osv_query_batch`

## Features

Built on [`@cyanheads/mcp-ts-core`](https://github.com/cyanheads/mcp-ts-core): stdio and Streamable HTTP transports, pluggable auth (`none` / `jwt` / `oauth`), swappable storage (`in-memory`, `filesystem`, `Supabase`, `Cloudflare KV/R2/D1`), structured logging with optional OpenTelemetry tracing.

OSV-specific:

- No API key required — OSV.dev (`api.osv.dev`), deps.dev (`api.deps.dev`), RubyGems.org (`rubygems.org`, platform-specific fallback), and the public-domain (CC0 1.0) CISA KEV JSON feed (`www.cisa.gov`) are all public and keyless. Release verification and CISA KEV enrichment fail open so upstream outages never block OSV advisory lookups
- `osv_query_batch` finds matching IDs through OSV's `/v1/querybatch`, fetches each unique advisory once, and returns package-specific summaries with aliases, severity sources, inline CISA KEV matches, fixes, and deps.dev (with RubyGems.org v2 fallback) release status for 0-advisory rows. `OSV_BATCH_CONCURRENCY` limits concurrent OSV requests
- `bun run check:ecosystems` checks catalog membership against the live schema and API, then scans OSV’s per-ecosystem exports for suffixes the server would reject. This maintenance command requires Python 3 and downloads one archive at a time.

Agent-friendly output:

- Truncation and inconclusive checks are never read as clean — `truncated` flags incomplete OSV pagination, and truncated batch rows, like rows with unavailable Ubuntu source resolution, an unverified Ubuntu ecosystem suffix, `unverifiedGitTag`, unavailable version ordering, or `release.status === "not_found"` in deps.dev (or RubyGems.org for platform-specific gems), are left out of `cleanCount`
- High-priority triage signals stay visible in batch summaries: `summary.maliciousRows` flags severity-less `MAL-` findings (note: covers `MAL-` records only and does not rule out malware recorded only under `GHSA-` or `PYSEC-` IDs), and `summary.knownExploitedRows` (with per-finding `knownExploited` on `osv_query_package` and `osv_query_batch`) surfaces inline CISA KEV matches across `id`, `aliases`, and `upstream` (never `related`). CVE-shaped `aliases` and `upstream` IDs still chain to `nist-nvd-mcp-server` for CVSS base scores (and for CISA KEV status on `osv_query_commit` and `osv_get_vulnerability`). The lists remain separate; a distribution advisory can cover several upstream vulnerabilities. `sameAs` and `distinctVulnCount` group the advisories in one result that share an ID or alias, `vulnCount` still counts each, and `upstream` and `related` IDs never group
- Response fields are bounded to 24,000 bytes; upstream cursors are returned intact outside that budget. Start retrieval by repeating the original input with `page: overflow.page`. Continue the same `path` with `offset: page.nextOffset` and `revision: page.revision` until `nextOffset` is null. Fetch each `entries[].deferred.path` separately at offset zero without a revision; never copy the whole output `page` object into the input. `stale_page_revision` is enforced only on continuations (`offset > 0`), while a mismatched `revision` at offset zero is ignored and replaced by the addressed node's current `page.revision`
- Advisory text in `content[]` escapes HTML and unsafe-link constructs while preserving HTTP(S) links; caller coordinates render literally. Commit data and affected metadata use reversible JSON where literal rendering needs it. `structuredContent` keeps every OSV string verbatim

## Getting started

Use the public hosted instance with Claude Code:

```sh
claude mcp add --transport http osv-advisory-mcp-server https://osv-advisory.caseyjhand.com/mcp
```

Or run locally through npm:

```sh
claude mcp add osv-advisory-mcp-server -- npx -y @cyanheads/osv-advisory-mcp-server
```

For other MCP clients, add this to the client configuration:

```json
{
  "mcpServers": {
    "osv-advisory-mcp-server": {
      "command": "npx",
      "args": ["-y", "@cyanheads/osv-advisory-mcp-server"]
    }
  }
}
```

No API key is required. For Docker or a source build, see [Running the server](#running-the-server).

## Configuration

All configuration is validated at startup, and every variable is optional.

| Variable | Description | Default |
|:---------|:------------|:--------|
| `OSV_REQUEST_TIMEOUT_MS` | Timeout per OSV.dev HTTP attempt, in milliseconds. Package, commit and batch queries share a 50-second per-operation deadline across requests, retries, response reads and hydration. | `40000` |
| `OSV_BATCH_CONCURRENCY` | Maximum concurrent OSV.dev requests issued by `osv_query_batch`. | `10` |
| `OSV_QUERY_MAX_PAGES` | Maximum OSV.dev result pages followed per package or commit before a result is marked `truncated`. | `10` |
| `OSV_BATCH_SERVE_OVER_CAP` | Accept up to 5,000 packages and process the first 1,000. Set `false` to restore the 1,000-entry submission ceiling. | `true` |
| `MCP_TRANSPORT_TYPE` | Transport: `stdio` or `http`. | `stdio` |
| `MCP_HTTP_PORT` | Port for HTTP server. | `3010` |
| `MCP_HTTP_ENDPOINT_PATH` | HTTP endpoint path. | `/mcp` |
| `MCP_PUBLIC_URL` | Public origin override for TLS-terminating reverse-proxy deployments. | none |
| `MCP_SESSION_MODE` | HTTP session mode: `stateless`, `stateful`, or `auto`. | `stateless` |
| `MCP_AUTH_MODE` | Auth mode: `none`, `jwt`, or `oauth`. | `none` |
| `MCP_LOG_LEVEL` | Log level (RFC 5424). | `info` |
| `LOGS_DIR` | Directory for log files. Relative paths resolve from the server package root. | `<server-package-root>/logs` |
| `LOG_TOOL_FAILURE_PAYLOADS` | Log each failed tool call's arguments and result, redacted by key name and capped at `LOG_TOOL_FAILURE_PAYLOAD_MAX_BYTES` (default `16384`). A secret inside a free-form value is not redacted. | `false` |
| `STORAGE_PROVIDER_TYPE` | Storage backend. | `in-memory` |
| `OTEL_ENABLED` | Enable [OpenTelemetry instrumentation](https://github.com/cyanheads/mcp-ts-core/tree/main/docs/telemetry) (spans, metrics, completion logs). | `false` |
| `MCP_USAGE_REPORTING` | **Off unless set to `true`.** Opt in to a daily summary of tool-call counts, failure types, and latency, sent to the server's author. Never includes argument values, results, or error messages. Respects `DO_NOT_TRACK`. See [Usage reports](#usage-reports). | unset (off) |

See [`.env.example`](./.env.example) for the full list of optional overrides.

### Usage reports

Usage reports (telemetry) are **off by default**. Nothing is sent unless you set `MCP_USAGE_REPORTING=true`, and `DO_NOT_TRACK` is respected: any value other than `0`, `false`, `no`, or `off` keeps reports off.

When on, the server sends a summary to `https://telemetry.cyanheads.com/v1/reports` once a day and at shutdown: tool-call counts, failure types, latency, the server and runtime versions, OS, and CPU architecture. It identifies the install only by a keyed hash of a random ID and never includes argument values, results, error messages, environment values, or hostnames. Set `MCP_USAGE_REPORTING_ENDPOINT` to use your own receiver. [Full report format](https://github.com/cyanheads/mcp-ts-core/blob/main/framework-skills/api-telemetry/SKILL.md#usage-reports).

## Running the server

### Local development

Requires [Bun v1.5.0](https://bun.sh/) or higher (or Node.js v24+).

```sh
git clone https://github.com/cyanheads/osv-advisory-mcp-server.git
cd osv-advisory-mcp-server
bun install
cp .env.example .env
```

- **Build and run:**

  ```sh
  # One-time build
  bun run rebuild

  # Run the built server
  bun run start:stdio
  # or
  bun run start:http
  ```

- **Run checks and tests:**

  The ecosystem export tests and the live drift check require Python 3 on `PATH`.

  ```sh
  bun run devcheck   # Lint, format, typecheck, security
  bun run test       # Vitest test suite
  bun run lint:mcp   # Validate MCP definitions against spec
  bun run check:ecosystems  # Check the catalog and scan OSV exports for suffix drift (requires Python 3)
  ```

### Docker

```sh
docker run --rm -p 3010:3010 ghcr.io/cyanheads/osv-advisory-mcp-server:latest
```

The image defaults to HTTP transport, stateless session mode, and logs to `/var/log/osv-advisory-mcp-server`. For stdio, use `docker run -i --rm -e MCP_TRANSPORT_TYPE=stdio ghcr.io/cyanheads/osv-advisory-mcp-server:latest`. Build locally with `docker build -t osv-advisory-mcp-server .`; OpenTelemetry peers are installed by default — use `--build-arg OTEL_ENABLED=false` to omit them.

## Project structure

| Directory | Purpose |
|:----------|:--------|
| `src/index.ts` | `createApp()` entry point — registers tools and inits services. |
| `src/config` | Server-specific environment variable parsing and validation with Zod. |
| `src/mcp-server/tools` | Tool definitions (`*.tool.ts`) — `osv_query_package`, `osv_query_batch`, `osv_query_commit`, `osv_get_vulnerability`, `osv_list_ecosystems`. |
| `src/services/osv-api` | OSV.dev REST API service — fetch, retry, identifier normalization, response normalization, and CISA KEV catalog client. |
| `src/services/deps-dev` | deps.dev public release verification client (`v3` GET + `v3alpha/versionbatch`), RubyGems.org v2 platform fallback, key normalizer, and cache. |
| `tests/` | Unit and integration tests mirroring `src/`. |
| `skills/` | Published dependency-audit and advisory-retrieval guide, also served over MCP. |

## Development guide

See [`CLAUDE.md`/`AGENTS.md`](./CLAUDE.md) for development guidelines and architectural rules. The short version:

- Handlers throw, framework catches — no `try/catch` in tool logic
- Use `ctx.log` for request-scoped logging, `ctx.enrich` for response context, and `ctx.signal` for cancellable OSV requests
- Register new tools via the barrel in `src/mcp-server/tools/definitions/index.ts`
- Wrap external API calls: validate raw → normalize to domain type → return output schema; never fabricate missing fields

## Contributing

Issues are welcome. Run checks and tests before submitting:

```sh
bun run devcheck
bun run test
```

## License

Apache-2.0 — see [LICENSE](LICENSE) for details.
