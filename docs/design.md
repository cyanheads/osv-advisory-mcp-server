# osv-advisory-mcp-server — Design

## MCP Surface

### Tools

| Name | Description | Key Inputs | Annotations | Errors |
|:-----|:------------|:-----------|:------------|:-------|
| `osv_query_package` | Query one version or list advisories across versions, retaining package-scoped severity, fixes, inline CISA KEV flags, and deps.dev (with RubyGems.org v2 fallback) release checks on 0-advisory exact lookups. | Tuple or PURL with one version, or without a version and with `all_versions: true`. Optional `cursor` and `page: {path, offset?, revision?, advisoryId?}` | `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: true` | Invalid identifiers, cursors and page requests fail validation. `advisory_not_found` is NotFound; `.../knownExploited` fails ServiceUnavailable when KEV is unavailable |
| `osv_query_batch` | Audit mixed tuple/PURL identifiers with positional results, package-scoped severity and fixes, `maliciousRows`, inline CISA KEV flags, and deps.dev (with RubyGems.org v2 fallback) release checks. | `packages` (1–5,000 identifiers, processing the first 1,000); optional `page: {path, offset?, revision?}` | `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: true` | Invalid page requests fail validation; identifier and upstream failures set affected rows' `error`, and a field page under a row whose lookup failed returns that failure; `.../knownExploited` fails ServiceUnavailable when KEV is unavailable; cancellation fails the call |
| `osv_query_commit` | Query a full Git commit with record-wide severity and GIT range details. | `commit` (40/64 hexadecimal characters); optional `cursor` and `page: {path, offset?, revision?}` | `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: true` | `invalid_commit_query`, `invalid_cursor`, `invalid_page_path`, `stale_page_revision` (ValidationError) |
| `osv_get_vulnerability` | Fetch the full record for one exact OSV advisory ID (`GHSA-…`, `PYSEC-…`, `RUSTSEC-…`, `GO-…`, `DSA-…-1`, `USN-…-1`, `RHSA-…`, `CVE-…`). Returns: summary, details, aliases (CVE IDs), severity, affected packages/ranges, fix versions, CWE IDs, references, credits, record-level `database_specific`. | `id` (one complete OSV advisory ID); optional `page: {path, offset?, revision?}` | `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: true` | `vulnerability_not_found` (NotFound, carrying `data.aliases` when OSV suggests canonical IDs); `invalid_page_path`, `stale_page_revision` (ValidationError) |
| `osv_list_ecosystems` | Return canonical ecosystem names. Query tools normalize known base names case-insensitively; verified release aliases resolve before lookup, ambiguous spellings require an exact key, and a suffix on a base that takes none is rejected. | none | `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: false` | — |

### Resources

The published `osv-advisory-guide` is served through the MCP Skills extension and its skill resource. No advisory data resource duplicates the tool surface. The guide carries completion gates, package-scoped remediation decisions, and deferred page retrieval because those cross several calls; tool schemas retain each individual call's contract.

### Prompts

None. Data-oriented server with no recurring message templates warranted.

---

## Overview

osv-advisory-mcp-server wraps the Google OSV.dev REST API v1. It maps package-version tuples to known vulnerabilities across 20+ ecosystems — npm, PyPI, crates.io, Go, Maven, NuGet, Packagist, RubyGems, Debian, Alpine, and more. Where NVD maps vulnerabilities to CPEs (product-level), OSV maps them directly to package-version ranges, eliminating the CPE matching problem for dependency audit workflows.

Primary audience: developers, DevSecOps engineers, and SREs maintaining dependencies. The server is the "fast, direct answer" layer for lockfile scanning. `osv_query_package` and `osv_query_batch` pair OSV lookups with keyless public release verification from deps.dev (on 0-advisory exact lookups in 7 bare ecosystems, with bounded RubyGems.org v2 fallback for platform-specific RubyGems) and inline known-exploited flagging from the public-domain (CC0 1.0) CISA Known Exploited Vulnerabilities (KEV) catalog. CVE-shaped `aliases` and `upstream` IDs still compose with `nist-nvd-mcp-server` for CVSS scoring and full NVD metadata, and for CISA KEV status on `osv_query_commit` and `osv_get_vulnerability`.

---

## Requirements

- Read-only. No authentication. No API key required.
- No published rate limit — API key not supported. Be respectful; `osv_query_batch` exists precisely to reduce call volume.
- All endpoints respond with JSON. Error shape: `{ code: number, message: string }` (Google APIs error model).
- `POST /v1/query` — package lookup with or without a version, PURL or commit lookup. Returns `{ vulns: [...] }` or `{}` when nothing matched. The server queries GitHub Actions without a version in both modes. For an exact pin it matches locally under SemVer 2.0 precedence because OSV only checks explicit `versions` entries in a versioned query for this ecosystem. A package-wide query keeps every match.
- `POST /v1/querybatch` — batch lookup. Returns `{ results: [...] }` where each entry corresponds positionally to the input query. Empty entries are `{}` (no `vulns` key), not `{ vulns: [] }`.
- `GET /v1/vulns/{id}` — full vuln record. Returns 404 with `{ code: 5, message: "Vulnerability not found" }` for unknown IDs, or `{ code: 5, message: "Vulnerability not found, but the following aliases were: <ids>" }` when OSV indexes the vulnerability under canonical alias IDs. A 200 echoes the requested ID byte for byte; a 200 whose `id` is missing or differs fails as `ServiceUnavailable` (`OSV could not retrieve advisory <id>.`). IDs match exactly, including case; Debian, Ubuntu, and SUSE IDs carry a revision suffix (`DSA-5678` is 404, `DSA-5678-1` resolves). There is no list or prefix lookup (`GET /v1/vulns/*` is 404).
- `api.deps.dev` (`GET /v3/systems/{system}/packages/{name}/versions/{version}` and `POST /v3alpha/versionbatch`) — public, keyless release metadata used by `osv_query_package` and `osv_query_batch` to check whether a 0-advisory exact release in 7 bare ecosystems is indexed or deprecated.
- `rubygems.org` (`GET /api/v2/rubygems/{name}/versions/{version}.json?platform={platform}`) — public, keyless fallback used by `DepsDevService` when deps.dev returns `not_found` for a platform-specific RubyGems release.
- CISA KEV JSON feed (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, CC0 1.0) — public, keyless catalog used by `osv_query_package` and `osv_query_batch` for inline `knownExploited` flagging (no CISA or DHS affiliation or endorsement).
- `/v1/vulns POST` (list-by-ecosystem) — **NOT a real endpoint.** Returns `{ code: 404, message: "The current request is not defined by this API." }`. Confirmed by live probe. `osv_list_ecosystems` returns a static list.
- Ecosystem strings are case-sensitive exact matches: `npm`, `PyPI`, `crates.io`, `Go`, `Maven`, `NuGet`, `Packagist`, `Pub`, `RubyGems`, `Hex`, `Debian`, `Alpine`, `Ubuntu`, `Azure Linux`, `Linux`, `OSS-Fuzz`, `GIT`, `GitHub Actions`, `Bitnami`, `Android`, `Rocky Linux`, `AlmaLinux`, `Chainguard`, `Wolfi`, `CRAN`, `Hackage`, `SwiftURL`, and others. The supported set is every member of the `$defs.ecosystemName` enum in the OSV schema `validation/schema.json` that `POST /v1/query` accepts, plus `GIT` — all 53 enum names plus `GIT` (54 identifiers), verified 2026-10-31, including `Raspberry Pi OS` and `Red Hat Lightwell`. `GSD` is a vulnerability-ID prefix, not an ecosystem.
- Invalid ecosystem returns HTTP 400 with body `{ "code": 3, "message": "invalid ecosystem" }`. `POST /v1/querybatch` rejects the submitted group when any entry has an invalid ecosystem; the service isolates a trustworthy indexed rejection and uses bounded per-package recovery for repeated or non-indexed rejections.
- Severity encoding: `severity` field on a vuln record is an array of `{ type: "CVSS_V2" | "CVSS_V3" | "CVSS_V4" | "Ubuntu", score }` — a vector string, or a lowercase Ubuntu priority. When packages carry differing severities it moves to `affected[].severity`, and the record-level array is then absent. `database_specific.severity` holds a human label on some databases (GHSA `MODERATE`, openEuler `Medium`, curl `High`, Bitnami `Critical`).
- Affected ranges: `affected[].ranges[].type` is `"SEMVER"`, `"ECOSYSTEM"`, or `"GIT"`. Events are `{ introduced: "..." }` and `{ fixed: "..." }` or `{ last_affected: "..." }`. `fixed` is the first safe version; `last_affected` means no fixed version exists yet.
- `aliases` field: array of strings on the vuln record — typically CVE IDs (e.g., `["CVE-2020-28500"]`). Some vulns have multiple aliases or none.
- `querybatch` returns abbreviated records in the results array (`{ id, modified }` per vuln) — not full records. `osv_get_vulnerability` is required for full detail on a specific finding.

---

## Services

| Service | Wraps | Used By |
|:--------|:------|:--------|
| `OsvApiService` | OSV.dev REST API v1 (`/v1/query`, `/v1/querybatch`, `/v1/vulns/{id}`, `/v1experimental/ubuntu/binary-to-source`) | `osv_query_package`, `osv_query_batch`, `osv_query_commit`, `osv_get_vulnerability` |
| `CisaKevClient` | CISA KEV JSON feed (`www.cisa.gov/.../known_exploited_vulnerabilities.json`) | `osv_query_package`, `osv_query_batch` (via `OsvApiService`) |
| `DepsDevService` | deps.dev API (`GET /v3/...`, `POST /v3alpha/versionbatch`) + RubyGems.org v2 fallback (`GET /api/v2/rubygems/...`) | `osv_query_package`, `osv_query_batch` |

Each request is anonymous. `osv-http.ts` bounds each attempt across redirects and body reads and retries transient failures with backoff. A query rejection needs the complete HTTP 400 body because a diagnostic excerpt can omit the error message or part of the JSON. The transport validates a nonblank string `message` and an optional integer `code` before handling the rejection. A malformed rejection is an upstream error and the service does not retry it. By default `getJson` cancels HTTP 404 response bodies immediately; `OsvApiService.getVulnerability` passes `{ readNotFoundBody: true }` so `readNotFoundBodyText` reads the 404 body under a strict 16 KiB (`NOT_FOUND_BODY_MAX_BYTES`) and 2-second (`NOT_FOUND_BODY_TIMEOUT_MS`, clamped to `timeoutMs`) cap, cancelling oversized, stalled, or errored streams and degrading to a plain 404 while propagating caller `ctx.signal` aborts. Batch hydration and `page.advisoryId` keep the default cancel-on-404 behavior.

---

## Config

No server-specific env vars are required. OSV.dev, deps.dev, and the CISA KEV catalog are keyless and public. The optional variables below are validated at startup by `src/config/server-config.ts`; an invalid value fails startup instead of falling back to the default.

Framework env vars (`MCP_TRANSPORT_TYPE`, `MCP_HTTP_PORT`, `STORAGE_PROVIDER_TYPE`, etc.) apply as normal.

| Env Var | Required | Description |
|:--------|:---------|:------------|
| `OSV_REQUEST_TIMEOUT_MS` | No | HTTP timeout per attempt in milliseconds. Default: 40000. |
| `OSV_BATCH_CONCURRENCY` | No | Maximum concurrent OSV.dev requests issued by `osv_query_batch`. Default: 10. |
| `OSV_QUERY_MAX_PAGES` | No | Maximum OSV.dev result pages followed per package or commit before marking a result truncated. Default: 10. |
| `OSV_BATCH_SERVE_OVER_CAP` | No | Accept up to 5,000 identifiers and process the first 1,000. Set `false` to advertise and enforce 1,000. Default: `true`. |

---

## Implementation Order

1. Service setup with `OsvApiService` and the OSV HTTP transport
2. `osv_list_ecosystems` — static list, no API call; validates inputs for other tools
3. `osv_query_package` — exact-version and package-wide queries, normalized output
4. `osv_get_vulnerability` — full record fetch by OSV ID
5. `osv_query_batch` — batch query with partial-success output
6. `osv_query_commit` — full Git commit lookup with record-wide normalization

Each step is independently testable. Steps 3 and 4 can be developed in parallel after the service is up.

---

## Domain Mapping

| Noun | Operations | API Endpoint |
|:-----|:-----------|:-------------|
| Vulnerability | query-by-package, query-by-package-version, query-by-commit, get-by-id | `POST /v1/query`, `GET /v1/vulns/{id}` |
| Batch lookup | query-multiple-packages | `POST /v1/querybatch` |
| Release verification | verify-0-advisory-exact-release | `api.deps.dev` `GET /v3/...`, `POST /v3alpha/versionbatch`; `rubygems.org` `GET /api/v2/rubygems/...` (platform fallback) |
| Known exploited catalog | inline-kev-match | `www.cisa.gov` KEV JSON feed (CC0 1.0) |
| Ecosystem | list (static) | — (schema ecosystems OSV.dev accepts, plus `GIT`) |

---

## Design Decisions

### Package identity and commit scope

OSV indexes Ubuntu advisories under source names, while installed-package inventories commonly report binary names. Both package tools resolve names through `POST /v1experimental/ubuntu/binary-to-source` for every release-qualified Ubuntu stream — standard releases (including pre-10 releases such as `Ubuntu:6.06:LTS`), `Pro`, LTS, named variants such as `Ubuntu:Pro:FIPS-updates:22.04:LTS`, and Ubuntu PURLs with any explicit `distro` qualifier (numeric such as `ubuntu-6.06`, codename, LTS, `Pro`, colon-form variant stream, or Canonical slash-form qualifier) — in both exact and package-wide queries. Only `Ubuntu:<release>` goes to the mapping service. For plain `Ubuntu:Pro:<MM.YY>[:LTS]` queries (tuples and `trusty/esm`, `esm-infra/*`, `esm-infra-legacy/*`, `esm-apps/*`, `esm-apps-legacy/*` PURLs), `ubuntuQueryEcosystem` also sends `Ubuntu:<MM.YY>` on the advisory lookup so one call returns both Ubuntu Pro and base-release advisories (preserving `Ubuntu:Pro:<MM.YY>[:LTS]` in `queryMeta`/`results[]` and matching both for `fixedVersions` and `severitySource`), while named variants (`Pro:FIPS*`, `Pro:Realtime`, `Nvidia-BlueField`), unknown passthrough variants, bare `Ubuntu:<MM.YY>`, and non-Pro `Ubuntu:<MM.YY>:LTS` keep their exact wire ecosystems. Plain `Ubuntu:Pro` cursors bind their wire ecosystem (`wireEcosystem`) so pre-fix plain `Ubuntu:Pro` cursors fail before I/O as `invalid_cursor` with restart guidance and cannot cross-resume with `Ubuntu:<MM.YY>`. Existing non-Pro v1 exact cursors resume directly via `continuation?.version !== 1`, while legacy pre-migration Ubuntu PURL cursors (numeric, codename, and variant qualifiers, padded or unpadded) keep their existing restart guidance. A successful empty mapping falls back to the supplied name. Mapping service unavailability leaves coverage incomplete.

`osv_query_package` defaults to an exact version. Requiring `all_versions: true` to omit it keeps an accidental missing pin from silently widening an audit. A package-wide lookup sends the resolved package alone and keeps any distribution scope. Ubuntu, Alpine and Debian require a release in this mode. Exact queries still accept bare Ubuntu and Debian. Cursor identity includes the scope even when the wire requests coincide, as they do for GitHub Actions. Every package-wide reply, including a field page or empty result, warns that it cannot establish installed-version exposure.

Exact queries accept a name/ecosystem/version tuple or a PURL with exactly one embedded or separate version. `packageurl-js` parses the standard syntax. The OSV adapter derives the coordinate for affected-package matching and echoes the original PURL. npm affected-entry matching and the displayed package name use the decoded name and scope of the effective outbound PURL, including its case. Native PURL dispatch preserves qualifiers and subpaths, and sends an unpadded PURL byte for byte. For `pkg:golang/` PURLs with a non-empty `#subpath`, `resolvePackage` sets `releaseName` to the Go module path (without `#subpath`) while `name` retains the full import path (`<module>/<subpath>`) and `wirePurl` stays intact for `packageBody(pkg)` and legacy v1 cursors; `OsvApiService` expands these PURLs via `staticTargets` to `[pkg.releaseName, pkg.name]` in `Go`, merging advisories by ID under one page budget and 50-second deadline, scoping `fixedVersions`/`severityLabel`/`severitySource` across both targets (without exposing `sourceNames`, `sourceResolutionUnavailable`, or `releaseName`), emitting v2 cursors bound to `packageBody(pkg)`, and verifying `releaseName` on deps.dev (skipping `stdlib`/`toolchain`) only when both targets return 0 advisories; bare Go tuples and subpath-less Go PURLs stay single-target. `pkg:github/<owner>/<repo>` PURLs resolve to `{ name: "https://github.com/<owner>/<repo>", ecosystem: "GIT", githubActionsName: "<owner>/<repo>" }` and dispatch as multi-target tuples across both `GIT` (`gitTargetNames`, dual-case on mixed-case paths) and `GitHub Actions` (`githubActionsTargetNames`, dual-case on mixed-case names, sent versionless and matched locally under SemVer 2.0 in exact mode, skipped on `all_versions: true`), deduplicating advisories by ID and scoping `fixedVersions`/`severity` across all `{ name, ecosystem }` targets while keeping plain `GIT` tuples `GIT`-only; `owner` and `repo` must each be a single `[A-Za-z0-9._-]+` segment (never `.` or `..`, else `invalid_purl`), and any `repository_url` qualifier other than a root `http(s)://github.com` URL (no port, credentials, path, query, or fragment) fails as `unsupported_purl` directing callers to a `GIT` tuple with the repository URL (`pkg:gitlab`, `pkg:bitbucket`, and `pkg:docker` remain unsupported). A PURL whose components carry whitespace padding, literal or percent-encoded, is sent as the caller's string with that padding removed and every other byte kept, because OSV.dev does not trim; the echo keeps the caller's original PURL. An embedded npm/crates.io exact pin can require wire normalization, as can a Debian distro qualifier OSV's PURL parser would read as another release (a `debian-` prefix, a point release, a pre-7 codename or bare major), which is rewritten to `distro=<release>`; qualifiers OSV already resolves keep their wire bytes and cursors. Alpine, release-qualified Ubuntu, and `pkg:github` PURLs dispatch as tuples (`wirePurl` omitted) because native PURL lookup loses the release or GitHub target normalization. Batch rows may mix both forms, and malformed or unsupported identifiers fail their own rows without losing the submitted identity. `osv_query_package` also accepts `package` and `package_name` as input-key aliases for `name`, and `osv_query_batch` accepts `queries` for `packages` (OSV's own `querybatch` body names the list `queries`). These are spellings of input keys, not advisory `aliases`; the advertised schemas list only `name` and `packages`, and sending an alias beside its target fails validation.

The shared ecosystem catalog folds known base names to canonical case before version validation, leaving unknown bases unchanged. A tuple's Debian suffix resolves to its release key by the same mappings as the PURL `distro` qualifier below (`Debian:bookworm` is `Debian:12`), and its Alpine suffix to `v<major>.<minor>` (`Alpine:3.17.3` is `Alpine:v3.17`), the only suffix form OSV.dev's Alpine records write. A suffix on a base that takes none (`npm`, `PyPI`, `crates.io`, `Go`, and the rest of the catalog's `NO_SUFFIX_ECOSYSTEMS`) fails before any request as `invalid_ecosystem`, since OSV.dev matches the whole string and answers it with no results, which would read as clean; exact keys and opaque namespaces retain their bytes. Known unambiguous distribution and stream aliases resolve before lookup. For a known family, a spelling that cannot select a single release or variant returns `invalid_ecosystem_suffix` with an example or the exact alternatives. The bare names `cargo` and `crates` map to `crates.io`, `composer` to `Packagist`, `python` and `pip` to `PyPI`, and `gem` to `RubyGems`, in any case, for both package tools and batch rows; a catalog name always wins, and only a bare name maps, so `cargo:foo` stays an unknown base OSV rejects instead of returning a false clean. Alpine requires a tuple release suffix or PURL qualifier naming a major.minor release: `3.17`, `v3.17`, and `alpine-3.17.3` select `Alpine:v3.17`. A Debian PURL with an explicit distro, or a Debian tuple suffix, requires a release, a point release (a numeric component after a release: `12.4`, `6.0.10`), a codename, or a bare major that names one release, with an optional `debian-` prefix. Releases are numbered as distro-info-data numbers them: those before 7 carry a minor (`etch` is `4.0`, `hamm` is `2.0`), so a bare `4`, `5`, or `6` selects `4.0`, `5.0`, or `6.0`, while `1`, `2`, and `3` each name several releases and are rejected as ambiguous. A numeric Ubuntu PURL `distro` qualifier such as `ubuntu-22.04.1` or `ubuntu-6.06` selects `Ubuntu:22.04` or `Ubuntu:6.06` (without appending `:LTS`, preserving existing behavior), while any non-numeric Ubuntu PURL `distro` qualifier (a codename such as `jammy` or `ubuntu-jammy`, explicit `:LTS`, `Pro:<release>`, verified named variant, unverified passthrough variant, or Canonical slash-form qualifier) delegates to `tupleEcosystem('Ubuntu:' + distro, 'qualifier')` so PURLs inherit the same normalization, per-release verification, and binary-to-source mapping as Ubuntu tuples, with `invalid_ecosystem_suffix` errors worded for PURL qualifier forms (plus a tuple alternative) rather than instructing PURL callers to pass `Ubuntu:<...>` inside `?distro=`. On Ubuntu PURL `distro` qualifiers only (`source === 'qualifier'`, never tuples), `tryParseUbuntuSlashQualifier` additionally accepts the 10 Canonical slash-form prefixes (literal `/` or `%2F`, single slash, each segment 1–32 chars, case-insensitive): `trusty/esm` → `Pro:14.04:LTS`, `esm-infra/*`, `esm-infra-legacy/*`, `esm-apps/*`, and `esm-apps-legacy/*` → `Pro:<MM.YY>:LTS`, `fips/*` → `Pro:FIPS:<MM.YY>:LTS`, `fips-updates/*` → `Pro:FIPS-updates:<MM.YY>:LTS`, `fips-preview/*` → `Pro:FIPS-preview:<MM.YY>:LTS`, `realtime/*` → `Pro:Realtime:<MM.YY>:LTS`, and `bluefield/*` → `Nvidia-BlueField:<MM.YY>:LTS`. Only known LTS codenames are accepted after the slash: a non-LTS codename (such as `esm-infra/oracular`) fails as `invalid_ecosystem_suffix` with a non-LTS hint, and both Pro and named-variant prefixes pass through per-release verification so unpopulated LTS pairs (such as `esm-infra/precise` or `fips/jammy`) still query OSV with `unverifiedEcosystemSuffix: true`. For Ubuntu tuples and non-numeric Ubuntu PURL qualifiers, both `Ubuntu:Pro:<release>` and recognized named Ubuntu variants (`Pro:FIPS`, `Pro:FIPS-updates`, `Pro:FIPS-preview`, `Pro:Realtime`, `Nvidia-BlueField`, matched case-insensitively to canonical OSV casing) append `:LTS` when the `distro-info-data` release table marks the release LTS (for example `Ubuntu:Pro:16.04` → `Ubuntu:Pro:16.04:LTS`, `Ubuntu:Pro:FIPS-updates:16.04` → `Ubuntu:Pro:FIPS-updates:16.04:LTS`) and are verified per release against populated OSV streams: `Ubuntu:Pro` (`14.04:LTS`, `16.04:LTS`, `18.04:LTS`, `20.04:LTS`, `22.04:LTS`, `24.04:LTS`, `25.10`, `26.04:LTS`), `Pro:FIPS` (`16.04:LTS`, `18.04:LTS`, `20.04:LTS`), `Pro:FIPS-updates` (`16.04:LTS`, `18.04:LTS`, `20.04:LTS`, `22.04:LTS`, `24.04:LTS`), `Pro:FIPS-preview` (`22.04:LTS`), `Pro:Realtime` (`22.04:LTS`, `24.04:LTS`), and `Nvidia-BlueField` (`22.04:LTS`, `24.04:LTS`). Bare `Ubuntu:<release>` keeps its identity without `:LTS`, and non-LTS releases (`Ubuntu:24.10`, `Ubuntu:Pro:25.10`) stay without `:LTS`; appending `:LTS` to any known non-LTS number or codename (such as `Ubuntu:24.10:LTS`, `Ubuntu:oracular:lts`, or `Ubuntu:Pro:oracular:LTS`) fails as `invalid_ecosystem_suffix` with a verified non-LTS hint (`Use Ubuntu:24.10 for this non-LTS release.` for unpopulated `24.10`, or `Use Ubuntu:Pro:25.10 for this non-LTS release.` for populated `25.10`). Multi-segment Ubuntu suffixes must match `^(Pro:)?<variant>:<release>(:LTS)?$` (no empty or trailing segments, no `Ubuntu`, `Pro`, `LTS`, codename, or release in variant position, and no `:LTS` on known non-LTS releases); malformed forms fail before any request as `invalid_ecosystem_suffix`. When a malformed suffix names a recognized variant alongside a release, `sameReleaseVariantHint` keeps the hint on that release and never recommends an unverified `Ubuntu:Pro:<release>` key — suggesting the verified variant-release key if populated, else populated same-family siblings (for example `Pro:FIPS-updates:22.04:LTS` or `Pro:FIPS-preview:22.04:LTS` for `Pro:FIPS` on `22.04`), else `[release, Pro:<release>:LTS]` when `Pro` is populated on that release (or `[release, <release>:LTS]` / `release` when unpopulated, such as `Ubuntu:44.04` for `Pro:FIPS:44.04:` or `Ubuntu:12.04 or Ubuntu:12.04:LTS` for `Pro:FIPS:precise`), or the non-LTS release hint when the release is non-LTS. Unpopulated plain `Ubuntu:Pro` releases (such as `esm-infra/precise` / `Ubuntu:Pro:12.04:LTS`, `Ubuntu:Pro:10.04:LTS`, `Ubuntu:Pro:24.10`, or `Ubuntu:Pro:44.04`, which keep canonical normalization and query `Ubuntu:<MM.YY>` on the wire), unpopulated variant-release streams on a recognized variant (for example `Ubuntu:Pro:FIPS:22.04`, which still completes `:LTS` to `Ubuntu:Pro:FIPS:22.04:LTS`), and syntactically valid unknown passthrough variants (for example `Ubuntu:ESM:16.04`, which preserves its spelling) still query OSV so newly populated streams can return advisories, but set `unverifiedEcosystemSuffix: true` on `osv_query_package` `queryMeta` and `osv_query_batch` `results[i]` (and `summary.unverifiedEcosystemSuffixRowRanges` on batch replies), render the inconclusive notice on `content[]`, suppress clean notices when empty, and exclude the row from `cleanCount` and `informationalOnlyRows`; verified Pro and variant-release streams remain eligible for clean. Maven requires `groupId:artifactId`, accepts one unambiguous slash as the separator, and retains repository suffixes. Composer PURLs retain native dispatch while deriving `Packagist` vendor/package matching and optional `repository_url` scope. Indexed and fallback batch ecosystem errors use the single-query recovery guidance without expanding the bounded retry policy.

Versions are exact installed versions, validated before upstream work to avoid OSV's fuzzy matching of malformed versions. npm/crates.io accept SemVer-shaped exact versions (including leading `v`, prereleases and build metadata), normalizing one `=` or `==` exact pin in metadata and wire requests. Both preserve legacy leading-zero core and numeric prerelease components, such as npm `04.17.20`/`4.17.20-alpha.01` and crates.io `00.7.0`, because OSV already interprets these unambiguous exact versions correctly. PyPI comparison specifiers, RubyGems requirement operators and Maven interval/union syntax are rejected with `invalid_version`; the package error contract supplies lockfile recovery on both MCP surfaces. Valid digit-starting RubyGems versions split one trailing `Gem::Platform` suffix (1–3 hyphen-separated segments, such as `-x86_64-linux`, `-x86_64-linux-gnu`, `-arm64-darwin`, `-x64-mingw-ucrt`, or `-java`) via `splitRubyGemsPlatform` using bounded right-to-left segment inspection in linear time; the stripped version goes to OSV (rewriting `wirePurl` for embedded `pkg:gem/` PURLs while echoing the original PURL) and the lowercased non-`ruby` platform is preserved in `rubygemsPlatform` (stripped version suffix taking precedence over `pkg:gem/?platform=`, omitting `ruby` and blank) for RubyGems.org v2 fallback on deps.dev misses. Full 40-character SHA-1 and 64-character SHA-256 hex commit hashes passed as `version` on `GIT` lookups (tuples or `pkg:github` PURLs) are refused with `invalid_version` and a recovery hint pointing to `osv_query_commit` while noting that `osv_query_commit` matches `GIT` commit ranges only (missing version-range-only `GitHub Actions` advisories; for a GitHub Action pinned by commit SHA, pass the resolved `x.y.z` release tag or query `{ name: "<owner>/<repo>", ecosystem: "GitHub Actions", all_versions: true }`) — failing that row before I/O in `osv_query_batch` — while GIT release tags pass through unchanged. Other ecosystems retain their native version syntax. GitHub Actions versions are matched here, because OSV answers a versioned query for that ecosystem from explicit `versions` entries alone: the package is queried without a version, and each SEMVER or ECOSYSTEM range of the matching entries is evaluated under SemVer 2.0 precedence, one leading `v` dropped and GIT ranges not evaluated. An explicit `versions` entry matches as OSV's own versioned query matched it: equal once one leading `v` is dropped from each, or equal under OSV's tag normalization, so `V1`, `release-1` and `release/v1` still match a listed `1`. A version that is not full SemVer (a major tag, branch, or commit), or a range bound that does not parse, leaves that range undecided: explicit `versions` matches are kept, `versionOrderingUnavailable` is set, and a result without findings is inconclusive, never clean. Validation stays in the shared identifier resolver rather than narrowing the advertised schemas, so invalid batch versions remain row errors.

`GIT` repository URLs are normalized in linear time by `src/services/osv-api/git-url.ts`: `normalizeGitWireUrl` lowercases the RFC 3986 scheme, authority host (across RFC 3986 `scheme://[userinfo@]host[:port]/path`, SCP-style `[user@]host:path`, and schemeless `[user@]host/path` with a dot in host while leaving bare `Org/Repo` intact), and trailing `.GIT` (including before trailing `/`), while preserving path casing and caller syntax; `canonicalGitRepo` strips scheme, userinfo, query, fragment, trailing `/`, and at most one trailing `.git` (case-insensitive after a non-`/` path char), lowercases the host, preserves `:port` and path casing, and keeps SCP-style forms distinct (`scp:<host>:<path>`) for package-less `GIT` `affected[]` matching. `gitTargetNames` returns `[hostNormalized]` when no ASCII uppercase letters remain, or `[hostNormalized, hostNormalized.toLowerCase()]` for mixed-case paths. `OsvApiService` generalizes multi-target execution (`staticTargets`, `queryMultiTargetPackage`, `getPackageVulnerability`, and `queryBatch` row expansion) across Go `#subpath` PURLs (`[releaseName, name]` in `Go`), `pkg:github` PURLs (`GIT` via `gitTargetNames` plus `GitHub Actions` via `githubActionsTargetNames`), and mixed-case `GIT` tuples (`gitTargetNames`) to query every target under one shared page budget, run per-target `matchLocally` on `GitHub Actions` targets only (never over `GIT` records; skipped in `all_versions: true`, and never setting `versionOrderingUnavailable` for an unstarted target when `GIT` truncates first), deduplicate advisories by ID, scope `fixedVersions`/`severity`/`informational` across all `{ name, ecosystem }` targets, and emit/validate deterministic v2 cursors via `validateTargetContinuation` without populating Ubuntu's `sourceNames` or `sourceResolutionUnavailable`. Callers are advised to pass project-page casing on `GIT` repository URLs because a lowercase URL cannot discover mixed-case OSV records, and plain `GIT` tuples remain `GIT`-only (callers checking a GitHub Action should pass `pkg:github` or `{ name: "<owner>/<repo>", ecosystem: "GitHub Actions" }`). Because OSV returns `{}` identically for unaffected tags, unknown tags, and unindexed repositories (and GIT tag lookups cannot match commit-range-only advisories), any complete, initial (no `cursor`), exact-version, non-errored, non-truncated, 0-advisory `GIT` or `pkg:github` lookup sets `unverifiedGitTag: true` (`queryMeta.unverifiedGitTag` on `osv_query_package`; `results[i].unverifiedGitTag` and `summary.unverifiedGitTagRowRanges` on `osv_query_batch`, paired with `versionOrderingUnavailable: true` when a non-SemVer Action pin cannot be compared with a range advisory), triggers `isInconclusive`, suppresses clean notices, and excludes the row from `cleanCount` and `informationalOnlyRows`.

Commit queries use a dedicated tool because a commit has no package identity. They accept complete SHA-1 or SHA-256 hashes, normalize severity across the record, preserve GIT repositories and ordered range events, and omit package-specific `fixedVersions`. They match only advisories with `GIT` commit ranges (not version-range-only `GitHub Actions` advisories; for Actions, pass the resolved `x.y.z` tag or `all_versions: true` to `osv_query_package`). They share the bounded retrieval model and upstream page cap.

Package, commit and batch queries use a 50-second deadline across requests, retries, body reads and hydration. If the deadline expires after a usable page, the reply returns findings through that checkpoint and a `nextCursor`. Before a usable checkpoint, deadline expiry fails the query or affected batch row. Caller cancellation propagates.

Batch field retrieval shares that deadline across the rows fetched for a single call and keeps it distinct from caller cancellation. A `/results` page retains entries that fit, including the active row's recoverable cursor or row error, and reports the first unread row as `page.nextOffset`. When a lookup failure prevented hydration, every row field except the identifier (`name`, `ecosystem`, `version`, `purl`), the lookup coverage (`sourceNames`, `sourceResolutionUnavailable`, `unverifiedEcosystemSuffix`, `versionOrderingUnavailable`) and `error` returns that failure, including `/vulns`, `/vulnerable`, `/vulnCount`, `/truncated`, `/nextCursor`, `/unverifiedGitTag`, and `/release`, before any revision or KEV-availability check; `unverifiedGitTag` stays excluded from `FAILED_ROW_FIELDS` because 0-advisory status is unknown on failure, and any field added later is withheld by default. The row root and the readable fields stay retrievable, and an undeclared key keeps `invalid_page_path`. A nested lookup that reached a checkpoint preserves its cursor.

### Bounded stateless retrieval

`mcp-server/tools/response-pages.ts` measures ordinary response fields against a 24,000-byte UTF-8 budget across both surfaces, including declared enrichment and its framework trailer. An upstream cursor can be retained intact outside that budget. Replies that fit are returned directly. Transmission overflow replaces the full payload with a measured preview and an addressable outline. The flat output schemas make full fields optional and independently render each present `preview`, `overflow`, or `page` arm. The examples below show the full output fields. Oversized fields remain available through retrieval.

All four advisory tools accept `page: {path, offset?, revision?}`. `osv_query_package` additionally accepts `page.advisoryId`, using one GET and the same package-scoped normalization as its query path. The ID is trimmed of surrounding whitespace before that GET, as `osv_get_vulnerability` trims `id`; its 1,024-character limit applies before trimming. Repeat the original input with `page: overflow.page` for the first page. Continue that path with `offset: page.nextOffset` and `revision: page.revision` until `nextOffset` is null; never send the complete output page object. Fetch each deferred child at its own `entries[].deferred.path`, starting at offset zero without a revision. Own-property RFC 6901 pointers select normalized nodes. Arrays and objects page entries; strings page Unicode code points. A child too large to inline becomes a deferred pointer, consuming its parent entry so recursive traversal terminates. Binary search measures candidate slices against both response surfaces, including rendered escape expansion.

Package previews retain every advisory ID, alias, scoped severity label, RustSec `informational` kind, CISA KEV `knownExploited` matches, and fix when their compact view fits, plus `release` when present, and explicitly identify a complete advisory list. Once one row carries `informational`, every row holds a null-or-string slot for it; once one row carries `knownExploited`, every row holds a null-or-array slot for it right before the trailing `upstream` slot. If it does not fit, `/vulns` remains retrievable and the list is disclosed as incomplete. `knownExploitedCatalogUnavailable` is retained at the top level through full replies, overflow (with or without a surviving preview, listed in `overflow.complete`), `/vulns` pages, and `page.advisoryId` pages. Every affected package, package-less GIT range, ordered event and repeated version remains addressable; normalization is unchanged.

The initial batch computes and retains the complete summary of the processed prefix before omitting rows. Its ascending zero-based `vulnerableRows`, `errorRows`, and `truncatedRows` independently mirror the corresponding count predicates; vulnerable and errored rows can also be truncated. `maliciousRows` lists non-errored rows with at least one `MAL-` finding (OpenSSF Malicious Packages), and `knownExploitedRows` lists non-errored rows with at least one CISA KEV match; both are subsets of `vulnerableRows` that can overlap `truncatedRows` and inconclusive rows, and empty lists never clear truncated, errored, or inconclusive rows. `informationalOnlyRows` lists the vulnerable rows whose every finding carries an `informational` kind and none starts with `MAL-`, and whose check completed (no truncation, verified ecosystem suffix, and Ubuntu source resolution and version ordering available); it has no count and never overlaps `errorRows`, `truncatedRows`, or `maliciousRows`. `sourceResolutionUnavailableRowRanges`, `unverifiedEcosystemSuffixRowRanges`, `unverifiedGitTagRowRanges`, `versionOrderingUnavailableRowRanges`, `releaseNotFoundRowRanges`, and `deprecatedReleaseRowRanges` list matching rows as comma-separated indices and inclusive ranges; `unverifiedGitTag` and `release.status === 'not_found'` exclude rows from `cleanCount`. `summary.knownExploitedCatalogUnavailable` survives overflow inside `summary`, while `/results` and `/results/<index>` field pages carry `knownExploitedCatalogUnavailable` at the top level. Direct field pages addressing `.../knownExploited` (on `osv_query_package` `/vulns/<index>/knownExploited`, `page.advisoryId` `/knownExploited`, or `osv_query_batch` `/results/<index>/vulns/<j>/knownExploited`) fail with `ServiceUnavailable` rather than `invalid_page_path` when the CISA KEV catalog is unavailable for a CVE-bearing advisory. `submittedPackages`, `unprocessedCount`, `nextInputOffset` and the remainder instructions survive overflow with the membership lists. Submit `packages.slice(nextInputOffset)` in a separate call when an offset is present. `/results` pages fetch successive rows from the processed prefix; `/results/17/...` fetches only original row 17. Pointers into the unprocessed suffix fail before upstream work. Array entry keys retain original input indices. When dense 1,000-row index arrays (`vulnerableRows` paired with `maliciousRows`, `knownExploitedRows`, or `truncatedRows`) leave no room for one deferred row beside the complete summary, the preview falls back cleanly to empty (`rows: []`, `nextOffset: 0`) and every row stays retrievable from `/results`.

`overflow.complete` names complete source fields retained either at the top level or unchanged in the surviving preview, using bare field names. Preview-only annotations are excluded. A retained field such as `queryMeta` or `truncated` is not simultaneously omitted; omitted descriptors preserve JSON pointers for retrieval. Reduced advisory previews leave `/vulns` omitted even when every advisory ID is visible, because they omit source advisory fields.

Node revisions hash normalized JSON, whose free-form metadata has its object keys sorted (OSV reorders them per request), so an identical record hashes identically. On continuations (`offset > 0`), a supplied stale revision fails with `stale_page_revision` before any row fetch (`pageRows`) or page slice (`pageValue`); at `offset: 0` (explicit or omitted), a schema-valid mismatched revision is ignored and replaced by the addressed node's current `page.revision` (malformed non-64-hex revisions still fail schema validation at every offset). Unknown pointers fail with `invalid_page_path`, the available fields (every defined key of an object the output schema defines, the record root included; the first twelve of an array or of free-form metadata) and restart guidance. Batch collection revisions hash the original input order because each row is separately re-fetched; row/subnode revisions hash the addressed value. Re-fetching is explicitly fresh lookup, never historical retention. Retrieval itself introduces no database, session state, cross-call OSV cache, extra tool, configurable budget or DataCanvas dependency: traversal does not need a data platform, and neither row spillover nor unbounded section selection segments a huge child or bounds the complete reply.

`truncated` describes incomplete upstream matching. Pass `nextCursor` back as `cursor` with the same effective package or commit query. Malformed or mismatched cursors fail as `invalid_cursor` before I/O, and upstream rejection of a token uses the same reason. Repeat the input cursor when retrieving fields from a resumed query. An empty terminal resume confirms exhaustion of that continuation. The cursor is returned atomically through overflow, even when it exceeds the ordinary field budget. Transmission omission never changes clean counts.

### Native preflight with package-scoped enrichment

`osv_query_batch` sends package tuples and PURLs to `POST /v1/querybatch`, retaining their original positions while following each row's independent `next_page_token` up to `OSV_QUERY_MAX_PAGES`. `GitHub Actions` targets — both direct `GitHub Actions` rows and the `GitHub Actions` targets expanded from `pkg:github` rows — go without a version on `querybatch` and on the `/v1/query` fallback, and are matched locally per target after hydration. A token-only page is incomplete. Successful envelopes must contain exactly one valid result per submitted query; malformed or misaligned results become row errors.

Preflight returns only advisory IDs and modification timestamps. Each unique ID is retrieved once per call through `GET /v1/vulns/{id}`. Every record, from that GET or a fallback `/v1/query` page, is validated before normalization (see Advisory record validation). A `GitHub Actions` target lists every advisory of its package, so when that GET answers 404 for one of them only the `GitHub Actions` target re-reads its package through `/v1/query`, which serves records inline, and answers as `osv_query_package` does. The service hydrates the current pages before requesting the next native batch page, then computes each row's brief using its own package matcher. When the deadline interrupts a row, its cursor points to the end of the last contiguous fully hydrated page. Resume through `osv_query_package` with that row's original identifier. Rows without a usable checkpoint report an error. There is no cross-call OSV advisory cache.

A trustworthy in-range indexed HTTP 400 marks the original row failed and resubmits the remainder once. Another rejection, or a non-indexed validation rejection, switches unresolved rows to bounded `/v1/query` workers, preserving accumulated IDs, the current token and remaining page allowance. Exhausted transient preflight failures become errors for the submitted rows without per-package retry amplification. A detail failure fails every dependent row while unrelated rows succeed.

All outbound work respects `OSV_BATCH_CONCURRENCY` and caller cancellation.

### osv_list_ecosystems is static, not an API call

The `/v1/vulns POST` endpoint (list by ecosystem) does not exist — a live probe returns HTTP 404 `{ code: 404, message: "The current request is not defined by this API." }`. Ecosystem enumeration is not available via the REST API. The catalog is every `$defs.ecosystemName` member in the OSV schema that `POST /v1/query` accepts, plus `GIT`; it changes slowly, so a static list with one verification date (header comment, handler `note`, and tool `description`) is correct here. The tool warns that the list may drift and links to the OSV schema spec for canonical reference.

- **Acceptance, not schema membership** — a schema member is withheld while OSV.dev rejects it. All 53 named ecosystems and `GIT` were accepted on 2026-10-31; discovery remains separate from query validation, so newly accepted ecosystems can be queried before the static catalog catches up.
- **Drift check is a standalone script, not a devcheck step** — `bun run check:ecosystems` (`scripts/check-ecosystems.ts`) probes every enum member, `GIT`, and every catalog entry and prints add / withhold / remove lists. It checks the official export index, then scans each listed no-suffix base’s archive, including withdrawn records, for `affected[].package.ecosystem` keys beginning with the base and a colon. The Python 3 reader processes one archive at a time. Exit 1 indicates drift and exit 2 indicates an incomplete check. `scripts/devcheck.ts` is a framework copy the maintenance sync overwrites, and an upstream-dependent verdict would fail every local gate the day OSV.dev changes. The pinning test in `tests/tools/osv-list-ecosystems.tool.test.ts` stays as the offline guard.

### Handlers throw via ctx.fail, not service factories

Per the requirements: tool handlers declare `errors: [...]` and throw via `ctx.fail('reason', ...)` for domain failures. Service-layer code uses `throw serviceUnavailable(...)` or `throw notFound(...)` for infrastructure/HTTP failures (these auto-classify and don't need contract entries). Contract errors (`invalid_ecosystem`, `vulnerability_not_found`) are thrown in the handler after service response, not in the service.

### Severity normalization

OSV severity is an array of `{ type, score }` entries — CVSS vectors and Ubuntu priorities — not pre-computed labels; some databases add a human label in `database_specific.severity`. The output keeps the raw `severity` array (vectors for chaining to NVD) and derives `severityLabel` (`services/osv-api/severity.ts`) from the first source that yields one:

1. `database_specific.severity` of low, moderate, medium, high, or critical, in any case (`Medium` → `MODERATE`).
2. An `Ubuntu` entry: negligible or low → `LOW`, medium → `MODERATE`, high → `HIGH`, critical → `CRITICAL`; other priorities (`untriaged`) are skipped.
3. The highest score among parseable `CVSS_V3`/`CVSS_V4` vectors, banded 0.1–3.9 `LOW`, 4.0–6.9 `MODERATE`, 7.0–8.9 `HIGH`, 9.0–10.0 `CRITICAL`. A 0.0 score has no band.
4. Otherwise `null` — never fabricated.

Entries come from the record-level `severity[]` or, when it is empty, from `affected[].severity`. The package and batch tools use the same package matcher as `fixedVersions`. Commit and full-record lookups consider every affected entry. Each finding pairs its label with `severitySource` (`{ type, score, computedScore? }`, null without a label). Batch findings reuse that derivation per row, so two packages sharing one advisory can have different sources without another request. Batch summaries omit raw vectors from `severity[]` and rank the labels in `summary.worstSeverity`. Only CVSS sources include `computedScore`. `osv_get_vulnerability` also returns each affected package's own `severity`.

- **Scored as published, not base-only** — `computedScore` includes the temporal (CVSS 3.x) or threat and environmental (CVSS 4.0) metrics a vector carries, matching the score its publisher states: `CVE-2026-34743`'s `…/E:U` vector scores 1.7 (`LOW`), the CNA's figure; stripping `E:U` would give 6.3. CVSS 3.x environmental metrics are not applied.
- **A provider label outranks a higher CVSS score** — `UBUNTU-CVE-2025-31115` is `MODERATE` (Ubuntu `medium`) although its CVSS 4.0 vector scores 8.7; `severitySource` makes the basis visible.
- **`CVSS_V2` sets no label** — no live record relies on it alone, and its scale has no CRITICAL band.
- **`@turingpointde/cvss.js` scores the vectors** — CVSS 4.0 needs the specification's macro-vector tables, so a hand-rolled calculator was rejected; the library throws on a malformed vector, which is then skipped.

### fixedVersions are scoped to the queried package

`fixedVersions` (package and batch tools) lists every `fixed` event from the SEMVER/ECOSYSTEM ranges of the `affected[]` entries that match the queried package (`matchesAffectedEntry` in `services/osv-api/affected-match.ts`), deduplicated in record order. For packaged entries (`matchesQueriedPackage`), an entry matches the way OSV.dev indexes it for `/v1/query`: the queried ecosystem (with plain `Ubuntu:Pro:<MM.YY>[:LTS]` normalized through `ubuntuQueryEcosystem` to `Ubuntu:<MM.YY>` so plain Pro queries match both Pro and base-release entries without matching named variants) equals the entry's ecosystem, its base (text before the first `:`), or for Ubuntu the ecosystem without `:Pro`/`:LTS`. Names use PEP 503 normalization for `PyPI`, `Echo:PyPI` and `Red Hat Lightwell:PyPI`; NuGet base ecosystems fold ASCII letters, and crates.io base ecosystems additionally equate `_` and `-`. Other ecosystems retain exact matching. For strictly package-less entries (no `affected[].package.name`, `ecosystem`, or `purl`), `matchesAffectedEntry` matches `GIT` queries iff any `GIT` range's `canonicalGitRepo(range.repo)` equals `canonicalGitRepo(query.name)` — populating `fixedVersions` from `SEMVER`/`ECOSYSTEM` ranges (never `GIT` commit hashes) and feeding affected-level `severity` into `severityLabel`/`severitySource`, while rejecting packaged non-`GIT` entries (such as `PYSEC-2025-62` or `OSV-2023-104`) and isolating multi-repo advisories. Multi-target lookups (Ubuntu sources, Go `#subpath`, mixed-case `GIT`, `pkg:github` `GIT` + `GitHub Actions`) match across every `{ name, ecosystem }` target. Matching leaves caller name echoes intact. Both query paths call the same package-scoped normalizer; `osv_get_vulnerability` has no query and returns no `fixedVersions`. The same matching scopes `informational`, the RustSec kind (`unmaintained`, `unsound`, `notice`) in the entries' `database_specific.informational`: it is set only when every matching entry carries the same string, read from that record alone and never from an alias, so a GHSA twin of a RustSec notice does not carry it.

- **Exact-string matching rejected** — `Ubuntu:22.04`, bare `Debian`, and non-normalized PyPI names (`Django`, `PyYAML`) match no entry exactly, which reads as "no fix".
- **No fallback to other entries** — falling back to advisory-wide fixes recommends another package's release (gzip's fix for an xz-utils query) — the defect this replaced.
- **Every interval's fix, not the one covering the version** — choosing needs per-ecosystem version ordering (dpkg, PEP 440, Maven). `affectedRanges` stays complete, GIT ranges included, so the interval is recoverable.

### Caller-coordinate rendering

Caller package coordinates are literal data in headings, batch outcome rows, PURL lines, notices, and retrieval JSON. Single-line names and versions use framework-sized code spans; multiline coordinates use `escapeMarkdownInline` to preserve rendered line breaks. Ecosystems and PURLs use the same inline escape, and package notices escape each quoted line through an explicit enrichment renderer. `wireMeasure` receives that renderer so escape expansion counts toward the actual assembled response budget. Commit clean, incomplete and exhausted-continuation notices use declared enrichment, with its serialized cost included in measurement; field retrieval never receives a clean notice. Retrieval maps preview and page entries back to source coordinate fields before escaping only those JSON leaves. Advisory HTTP links retain their existing behavior, and structured caller strings remain unchanged.

### Render-boundary escape for advisory text

OSV strings are upstream-controlled Markdown. `format()` passes every OSV-sourced string through `mcp-server/tools/render-escape.ts`; `structuredContent` stays verbatim. The inline escape (summaries, IDs, versions, URLs, timestamps, error text) turns line breaks into a space and `<` that could start raw HTML or an autolink (before an ASCII letter, `/`, `!`, `?`, or an email local part ending in `@`) into `&lt;`, backslash-escapes a `]` that closes an inline link or image whose destination is not an `http(s)://` URL or that precedes `:`, and backslash-escapes a leading reference-definition `[` or fence run. A `]` an upstream backslash already escapes is left alone: escaping it again would make `\\]`, a literal backslash before a live bracket. The block escape (`details`) applies the same rules line by line, minus the `]:` rule, keeps column-0 fenced code literal except for the frame tags, closes a fence the text leaves open, and stops exempting fences after one opens indented 1–3 spaces.

Commit advisories use literal Markdown for ordinary scalar fields and reversible fenced JSON for nested data or scalar values that need exact escapes. Commit and full-detail field pages use fenced JSON, as do package and batch pages carrying `upstream` IDs. JSON escapes preserve frame-opening characters without exposing them as frame delimiters; parsing a code block recovers the original value. This avoids applying the prose escape to serialized data, where an HTML entity would change the decoded string.

- **Not the framework's `escapeHtml`** — it re-escapes `&` and quotes, which changes rendered prose (`&lt;script&gt;` would show as entity text).
- **Finite frame recognition before Markdown processing** — case-insensitive `advisory_summary` and `advisory_text`, opening or closing, render as `[OSV frame-like text: …]`. Recognition permits ASCII/fullwidth brackets and slash and ignores only U+0009–000D, U+0020, U+200B–200F, U+2028–202E, U+2060, U+2066–2069, and U+FEFF between token characters. It runs before line and fence handling so the same rule applies in prose and code. Other strings are never Unicode-normalized; structured output remains verbatim. This bounds token recognition, not semantic prompt injection or all Unicode confusables.
- **Code spans and indented code are not exempt** — telling them apart safely needs a full CommonMark parse (a code span can end at a list-item boundary), so they take the text rule and show `&lt;` in a rendered view.
- **Indented fences end the exemption** — a fence opened with 1–3 spaces may sit in a list item that CommonMark closes without a closing fence; a scanner tracking it would misread a later column-0 fence line as an opener and leave raw HTML unescaped. Code after such a fence renders `&lt;`.
- **Link destinations are allowlisted, not parsed** — `[x](javascript:…)`, its entity-encoded forms (`javascript&#58;`), `data:`, and a range or reference type ending `x](javascript:…)` (which would close the server's own `[SEMVER]` / `[ADVISORY]` label into a link) all lose their `](`; `http(s)://` links in details keep working. Decoding each destination the way a renderer does would need a CommonMark inline parse. The reference-definition check runs after this escape, because `[a](x]: javascript:…` turns into a definition once its `]` is escaped.
- **An inline value's `]:` is escaped** — `osv_get_vulnerability` renders reference and range types right after a line-leading server `[`, so a type ending `ADVISORY]: javascript:…` would complete a reference definition that relinks every `[ADVISORY]` label. `details` needs no such rule: the server opens no `[` before it, and its own line-leading definitions are caught by the `[` check.
- **Out of scope** — emphasis bleeding into server lines and backticks breaking out of identifier code spans; neither hides text, forges the frame, or makes a link once `<` and link destinations are escaped. A fence opened indented 1–3 spaces and never closed still runs to the end of the response in a rendered view.

### Advisory record validation

Every advisory record is parsed through one schema (`RawOsvVulnerabilitySchema` in `services/osv-api/types.ts`) at the OSV edge, whether it arrives from `GET /v1/vulns/{id}` or a `/v1/query` page; the normalized shapes read only validated data. A record that fails the parse fails as `ServiceUnavailable` (`OSV returned a malformed record for advisory <id>.`), a query page whose envelope is unreadable fails as `OSV API returned a malformed query page.`, and a query-page record with no ID fails as `OSV API returned an advisory without an ID.` (a `GET` body with no ID fails the ID echo below). A record of the wrong shape therefore fails typed, and in a batch it fails only its dependent rows, instead of surfacing as a runtime `TypeError` or passing through unchecked.

- **Every field optional except `id`** — OSV omits fields freely across databases, and a missing field stays absent in the output. `null` is accepted only where normalization already coalesces it.
- **Free-form metadata keeps every key and value** — the record's `database_specific`, an affected entry's `ecosystem_specific` and `database_specific`, and a range's `database_specific` are rebuilt with every object's keys sorted (OSV serves them in a different order per request), arrays in order, own `__proto__` keys included.
- **The record-level `database_specific` is returned whole, and `cwe_ids` and `severity` read as absent when OSV serves another type** — the OSV schema leaves `database_specific` free-form, so a record using those keys differently is not malformed; only the derived `cweIds` and `severityLabel` read them.
- **`credits` entries without a string `name` read as absent, as does a `credits` value that is not a list** — OSV omits an empty `name`, so such an entry is not malformed; a `contact` or `type` of another type reads as absent. `credits` is returned only when an entry remains.
- **A `severity` entry without its `type` or `score` reads as absent**, at record level and on an affected entry — the OSV schema requires both, but OSV serves Ubuntu records whose entry carries only a score (`UBUNTU-CVE-2025-46336` pairs a CVSS vector with `{"score":"medium"}`); failing the record would drop a live advisory from a batch row, while the record's other severity sources can still label it.
- **ID echo on `GET /v1/vulns/{id}`** — a 200 whose `id` differs from the requested one, or has none, fails as `OSV could not retrieve advisory <id>.`, so another advisory is never returned as the one asked for. The same check covers package `page.advisoryId` and batch hydration.

### Advisory relationships and affected metadata

An affected range may carry its own `database_specific` object. Detail retrieval preserves that object, including nested release and tag evidence, separately from the range events used to calculate fixes. A caller can retrieve it at `/affected/<index>/ranges/<index>/database_specific`.

Every advisory surface preserves `aliases` and optional ordered `upstream` IDs independently. On `osv_query_package` and `osv_query_batch`, CVE-shaped `id`, `aliases`, and `upstream` values are matched inline against the CISA KEV catalog, while CVE IDs still chain to `nvd_get_cve` on `nist-nvd-mcp-server` for CVSS scoring and full NVD metadata; `osv_query_commit` and `osv_get_vulnerability` leave KEV lookup to `nist-nvd-mcp-server`. An alias names the same reported vulnerability; a distribution advisory can cover several upstream vulnerabilities. Aliases group advisories: within one package or batch-row result, advisories whose `{id} ∪ aliases` sets share an identifier, directly or through other advisories in the result, form one group, as osv-scanner groups one package's results. `distinctVulnCount` counts groups and `sameAs` on each advisory lists the other IDs in its group, in result order; `vulnCount` still counts every advisory, and batch `summary.totalDistinctVulns` sums the rows' `distinctVulnCount`. Groups cover one returned segment, so counts do not add across `nextCursor` segments, and a `page.advisoryId` retrieval has no result to group and omits `sameAs`. `upstream` and `related` IDs never join advisories and never change severity or fixes.

Full detail also preserves optional `related` IDs, record-level `database_specific` and `credits`, and each affected entry's `ecosystem_specific` and `database_specific` objects, including arbitrary nested JSON keys and values. These objects carry source-specific remediation context such as Go imports and symbols. Missing source fields remain absent. Metadata and credits are rendered as reversible fenced JSON and stay addressable through the existing field-page paths (`/database_specific`, `/credits`); the same byte measurement includes their rendered form.

### 404 alias hints on `osv_get_vulnerability`

When OSV indexes a vulnerability under another canonical ID (for example a CVE held under a `GHSA-` or `PYSEC-` record), `GET /v1/vulns/{id}` answers HTTP 404 with `{ code: 5, message: "Vulnerability not found, but the following aliases were: <ids>" }`. `OsvApiService.getVulnerability` opts into `getJson(..., { readNotFoundBody: true })`; `readNotFoundBodyText` caps the read at 16 KiB and 2 seconds (clamped to `timeoutMs`), cancelling oversized, stalled, or errored streams to degrade to a plain 404 while always rethrowing caller `ctx.signal` aborts. `parseNotFoundAliases` validates `{ code?: 5, message: string }` and the exact prefix, then extracts deduplicated whitespace-delimited alias tokens in upstream order. When aliases are present, `osv_get_vulnerability` still throws `vulnerability_not_found`, attaches `data.aliases` and a dynamic `recovery.hint` naming the canonical ID(s), and passes `{ literals: aliases }` so upstream strings are escaped on `content[]` while staying verbatim in structured error data. Batch hydration and `page.advisoryId` keep `readNotFoundBody: false` so unrelated 404 bodies cancel immediately.

### Public release verification via deps.dev

An empty OSV result cannot distinguish a clean public release from a typo, private package, or unreleased version. On complete, initial (no `cursor`), exact-version, non-errored, non-truncated, 0-advisory lookups in the 7 bare ecosystems indexed by deps.dev (`npm`, `PyPI`, `Maven`, `Go` excluding `stdlib`/`toolchain`, `crates.io`, `NuGet`, `RubyGems`), `osv_query_package` and `osv_query_batch` query `DepsDevService` (`src/services/deps-dev/deps-dev-service.ts`, initialized in `setup()`) after OSV finishes. `pkg:golang/` `#subpath` PURLs pass `releaseName` (the Go module path without `#subpath`) while bare Go tuples pass `name` directly because a bare tuple carries no unambiguous module/subpackage boundary. Suffixed/vendor ecosystems (`Maven:https://...`, `Echo:PyPI`, `Red Hat Lightwell:PyPI`, OS distros, `GitHub Actions`), `all_versions: true`, `page.advisoryId`, resumed cursors, `osv_query_commit`, and `osv_get_vulnerability` make zero deps.dev calls.

- **Key normalization (`deps-dev-normalizer.ts`)** — `normalizeDepsDevTarget` maps the 7 bare ecosystems to uppercase deps.dev system identifiers (`NPM`, `PYPI`, `MAVEN`, `GO`, `CARGO`, `NUGET`, `RUBYGEMS`), canonicalizes equivalent names before batch deduplication and caching (`PYPI`: PEP 503 lowercase + `[-_.]+` → `-`; `CARGO`: ASCII lowercase + `_` → `-`; `NUGET`: ASCII lowercase), strips leading `v`/`V` before a digit on `NPM`/`CARGO`, normalizes `GO` versions to leading `v`, strips PEP 440 local `+...` segments on `PYPI` when a public version precedes `+`, canonicalizes `NUGET` versions (stripping `+build`, trimming leading zeros on 1–4 numeric segments, padding 1–2-part cores to 3 parts, dropping a trailing 4th `.0` while preserving non-zero 4th segments, and ASCII-lowercasing `-prerelease`), and splits RubyGems platform suffixes via `splitRubyGemsPlatform` (retaining a lowercased non-`ruby` `rubygemsPlatform` with stripped version suffix taking precedence over explicit `platform`).
- **Isolated transport, RubyGems.org v2 fallback, and cache** — `DepsDevService` runs outside OSV's HTTP pool and 50-second operation deadline. Its `BoundedCache` (`deps_dev_releases`, 16 MiB, 20,000 entries) uses per-status TTLs (`found`: 1 hour, `not_found`: 5 minutes, `unchecked`: 0 ms so failures are never cached) and singleflight `getOrLoad`, keying platform-agnostic deps.dev entries by `[system, name, version]` and platform-specific RubyGems fallback entries separately by `["RUBYGEMS_PLATFORM", name, version, platform]` (`rubyGemsPlatformCacheKey`). Single lookups check cached `found` platform entries first, then call `GET /v3/systems/{system}/packages/{name}/versions/{version}` (5 s timeout, 2 MiB body cap, max 5 redirects). Batch lookups pre-check cached `found` platform entries, deduplicate remaining normalized keys client-side, chunk uncached keys into ≤ 100-key `POST /v3alpha/versionbatch` requests under an independent 10 s post-OSV budget and concurrency pool of 6, and fall back to per-key `v3` `GET` on HTTP `404`/`405`/`501` (marking `versionbatch` unsupported for the call) or JSON, schema, length, `nextPageToken`, or `versionKey` alignment mismatch. When deps.dev answers `not_found` for a row with a non-`ruby` `rubygemsPlatform`, `DepsDevService` settles against `GET https://rubygems.org/api/v2/rubygems/{name}/versions/{version}.json?platform={platform}` (5 s timeout, 2 MiB cap, max 5 redirects, rejecting `.`/`..` gem names as `not_found`, verifying exact `name`, `version`/`number`, and `platform`, parsing `publishedAt`, and mapping `yanked: true` to `deprecated: true, deprecatedReason: 'yanked'`). In batches, the RubyGems.org pass deduplicates by platform cache key, serves cached entries without consuming the cap, caps uncached GETs at ≤ 20 per batch at concurrency ≤ 4 within the shared 10 s post-OSV budget, and short-circuits immediately on HTTP 429 so remaining unstarted items degrade to `unchecked`.
- **Degradation and semantics** — caller `ctx.signal` aborts always propagate; HTTP errors, timeouts, stream stalls, byte-cap overflows, batch-cap excess, or HTTP 429 rate limits degrade to `{ status: 'unchecked' }`, leaving OSV advisory results and `cleanCount` intact. `status: 'not_found'` marks the lookup inconclusive (`isInconclusive` is true), suppresses clean notices, excludes the row from `cleanCount`, and adds it to `summary.releaseNotFoundRowRanges`, worded as absent from deps.dev's public index (or RubyGems.org for platform-specific gems) rather than claiming non-existence; live RubyGems.org v2 answers HTTP 404 (`not_found`) for yanked gem versions. `deprecated: true` (with trimmed optional `deprecatedReason`, escaped via `escapeAdvisoryInline` on `content[]` and verbatim in `structuredContent`) surfaces in `summary.deprecatedReleaseRowRanges` without removing a found release from `cleanCount`.

### Malicious package highlighting

OpenSSF Malicious Packages (`MAL-`) advisories carry no CVSS vector or severity label and no fixed version, so `summary.worstSeverity` can remain `null` or lower than critical even when a batch contains a malicious package. `osv_query_batch` surfaces ascending zero-based indices of non-errored rows carrying at least one `MAL-` finding in `summary.maliciousRows` (and a conditional `Malicious rows` summary-table row above `Worst severity` when non-empty). `maliciousRows` is a subset of `vulnerableRows`, may overlap `truncatedRows`, `knownExploitedRows`, and inconclusive rows, and is strictly disjoint from `informationalOnlyRows` (even when a row pairs a RustSec informational notice with a `MAL-` advisory). An empty `maliciousRows` never clears truncated, errored, or inconclusive rows, and does not rule out malware: compromised releases recorded only under `GHSA-` or `PYSEC-` IDs (without a `MAL-` record) do not appear in `maliciousRows`, so callers must still read the advisory summaries of vulnerable rows.

### Inline CISA KEV flagging

`osv_query_package` and `osv_query_batch` enrich CVE-bearing advisories inline against the keyless public-domain (CC0 1.0) CISA Known Exploited Vulnerabilities JSON feed (`src/services/osv-api/cisa-kev.ts`) without requiring a second tool call.

- **Client, cache, and request budget** — `CisaKevClient` stores a detached `Map<string, string>` (`structuredClone`d away from the parsed JSON buffer) in a `BoundedCache` named `cisa-kev` (`maxEntries: 1`, `maxBytes: 4 MiB`, `ttlMs: 7 days`). Entries revalidate every 24 hours with `If-Modified-Since` (CISA's edge returns HTTP 304 on `If-Modified-Since` and ignores `If-None-Match` alone). During 24-hour revalidation, the existing cached entry and its `lastModified` header remain untouched in `BoundedCache` while a ref-counted singleflight refresh with per-caller `ctx.signal` abort isolation runs: on 200 or 304 success `cache.set` atomically replaces the entry; on transient failure or caller abort `held` and `lastModified` stay intact so the next call on recovery still sends `If-Modified-Since` and recovers via 304 without losing `If-Modified-Since` state. Cold misses delegate directly to `BoundedCache.getOrLoad`. Each fetch uses an 8-second timeout and a 16 MiB bounded abort-aware stream reader. Zero CISA requests fire when no returned advisory has a `CVE-`-prefixed candidate in `id`, `aliases`, or `upstream` (clean queries, `MAL-`-only rows, or `related`-only CVEs). When OSV's 50-second operation deadline has already expired, `getCatalog(ctx, { skipFetch: true })` serves a fresh cached catalog if present and otherwise degrades without starting a network call. Batch `/results` pages share one `BatchPageOperation.kevCatalog` lookup outcome across all rows read in that call.
- **Matching and failure isolation** — `matchKnownExploited` checks exact case-insensitive `CVE-` IDs across `id` → `aliases` → `upstream` (never `related`), deduplicated in field order as `knownExploited: [{ cveId, dateAdded }]` (escaped via `escapeAdvisoryInline` in `content[]`, verbatim in `structuredContent`). Absence from `knownExploited` means absent from CISA KEV, never unexploited. Caller `ctx.signal` aborts always propagate; HTTP, timeout, network, or parse failures degrade to `{ available: false }` without caching the failure, setting `knownExploitedCatalogUnavailable: true` (top-level on `osv_query_package` and batch field pages; in `summary` on initial batch replies) without invalidating OSV advisory counts or `cleanCount`.
- **Tool isolation** — `osv_query_commit` and `osv_get_vulnerability` carry no KEV output fields and make zero CISA fetches; their CVE aliases and upstream IDs continue to chain to `nist-nvd-mcp-server` for CVSS scoring and CISA KEV status.

---

## API Reference (Confirmed via Live Probing — 2026-05-30)

### Response Envelopes

**`POST /v1/query` — success:**
```json
{
  "vulns": [
    {
      "id": "GHSA-29mw-wpgm-hmr9",
      "summary": "...",
      "details": "...",
      "aliases": ["CVE-2020-28500"],
      "modified": "2025-09-29T21:12:31.102523Z",
      "published": "2022-01-06T20:30:46Z",
      "database_specific": {
        "cwe_ids": ["CWE-1333", "CWE-400"],
        "severity": "MODERATE",
        "github_reviewed": true,
        "nvd_published_at": "...",
        "github_reviewed_at": "..."
      },
      "references": [{"type": "ADVISORY", "url": "..."}],
      "affected": [
        {
          "package": {"name": "lodash", "ecosystem": "npm", "purl": "..."},
          "ranges": [
            {
              "type": "SEMVER",
              "events": [{"introduced": "4.0.0"}, {"fixed": "4.17.21"}]
            }
          ],
          "database_specific": {"source": "..."}
        }
      ],
      "schema_version": "1.7.3",
      "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}]
    }
  ]
}
```

**`POST /v1/query` — no results:** `{}` (empty object, NOT `{ "vulns": [] }`)

**`POST /v1/querybatch` — success:**
```json
{
  "results": [
    { "vulns": [{"id": "GHSA-29mw-wpgm-hmr9", "modified": "..."}, ...] },
    {}
  ]
}
```
Each `results[i]` corresponds positionally to `queries[i]`. Empty entry is `{}` (no `vulns` key).

**`GET /v1/vulns/{id}` — success:** Full vuln record (same shape as single entry in `/v1/query` response).

**`GET /v1/vulns/{id}` — not found:** HTTP 404, `{ "code": 5, "message": "Vulnerability not found" }`

**`POST /v1/query` — invalid ecosystem:** HTTP 400, `{ "code": 3, "message": "invalid ecosystem" }` (live-confirmed — real 4xx, not HTTP 200). For `POST /v1/querybatch`, a single invalid ecosystem rejects the submitted group with HTTP 400 (`"error in query at index N: … invalid ecosystem"`). The service restores positional partial success through bounded rejection recovery; see the Design Decisions.

### Severity Encoding

`severity` is an array; each entry has `type` and `score`:
- `type`: `"CVSS_V3"`, `"CVSS_V4"`, `"CVSS_V2"`, `"Ubuntu"`
- `score`: full CVSS vector string (e.g., `"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"`), or for `Ubuntu` a lowercase priority (`negligible`, `low`, `medium`, `high`, `critical`, `untriaged`)
- `affected[].severity`: same shape, set per package instead of the record-level array when packages have differing severities (e.g. `HSEC-*`, `BIT-*`)
- `database_specific.severity`: human label on some databases, spelled per database — GHSA `LOW`/`MODERATE`/`HIGH`/`CRITICAL`, openEuler `Low`/`Medium`/`High`/`Critical`

### Affected Ranges

`affected[].ranges[].type`: `"SEMVER"` | `"ECOSYSTEM"` | `"GIT"`

Events:
- `{ "introduced": "X.Y.Z" }` — first affected version
- `{ "fixed": "X.Y.Z" }` — first safe version (not affected)
- `{ "last_affected": "X.Y.Z" }` — last affected version (no fix exists)
- `{ "introduced": "0" }` — affected from the beginning

---

## Tool Detail

### `osv_query_package`

**Description** — Check a single version or list advisories across versions. Results include severity, CVE aliases, affected version ranges and the fixes listed for the queried package. Use `osv_list_ecosystems` to find canonical ecosystem identifiers.

**Input** — Use `{name, ecosystem, version}` or a `purl` with one embedded or separate version. For package-wide results, use `{name, ecosystem, all_versions: true}` or `{purl, all_versions: true}` with a versionless PURL. A PURL excludes `name` and `ecosystem`. Preserve the original identifier and scope with `cursor` for upstream continuation and `page` for field retrieval. A cursor from another scope fails as `invalid_cursor` before any OSV request.

Tuple fields and separate versions use `z.string().trim().regex(/\S/, '… must not be blank …')`; batch rows use the same chain. The PURL string is trimmed and parsed by `packageurl-js`; whitespace padding inside its components is removed from the request, as described under Package identity and commit scope.

- **Trim before the request** — OSV.dev does not trim, so `" lodash "` matched nothing and read as clean. No package name, ecosystem, or version carries surrounding whitespace, so trimming changes no valid query; interior whitespace (`Rocky Linux`) is kept. The handler, the request, `queryMeta`, the batch rows, and the enrichment echo all see the trimmed value.
- **One constraint shape, one message** — `.trim()` is a Zod overwrite, not a transform: `tools/list` still advertises a single `pattern: "\\S"` per field (no `minLength`, no `allOf`), and it runs before the blank check, so `""` and whitespace-only values fail `-32602` `invalid_arguments` with one message. A `.min(1)` + `.regex(/\S/)` pair would fire both checks on `""` and repeat the message.

**Output:**
```ts
z.object({
  truncated: z.boolean(),
  nextCursor: z.string().optional(),
  continuationExhausted: z.literal(true).optional(),
  vulns: z.array(z.object({
    id: z.string().describe('OSV vulnerability ID (e.g. "GHSA-29mw-wpgm-hmr9", "PYSEC-2024-1"). Use with osv_get_vulnerability for full details.'),
    summary: z.string().describe('One-line vulnerability description.'),
    aliases: z.array(z.string()).describe('Alternative IDs — typically CVE IDs (e.g. ["CVE-2020-28500"]). CISA KEV matches are surfaced inline in knownExploited; pass CVE IDs to nist-nvd-mcp-server for CVSS scores and full NVD metadata.'),
    sameAs: z.array(z.string()).optional().describe('IDs of the other advisories in this result for the same vulnerability, in result order: they share an ID or alias with this advisory, directly or through other advisories in the result. upstream and related IDs never join. Absent when no other advisory in the result shares one. A result continued with nextCursor groups only its own advisories. Never set on a page.advisoryId retrieval, which has no result to group.'),
    severity: z.array(z.object({
      type: z.string().describe('Severity type: "CVSS_V3", "CVSS_V4", "CVSS_V2", or "Ubuntu".'),
      score: z.string().describe('CVSS vector string (e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"), or the Ubuntu priority for type "Ubuntu".'),
    })).describe('Record-level severity entries. Empty for unscored advisories and for advisories that score each affected package separately.'),
    severityLabel: z.string().nullable().describe('Severity label ("LOW", "MODERATE", "HIGH", "CRITICAL") from the first source that yields one: database_specific.severity, an Ubuntu priority, then the highest CVSS v3/v4 score. Uses the queried package\'s affected-level entries when the record-level list is empty. Null when no source yields a label.'),
    severitySource: z.object({
      type: z.enum(['database_specific', 'Ubuntu', 'CVSS_V3', 'CVSS_V4']),
      score: z.string(),               // the published label, priority, or vector
      computedScore: z.number().optional(), // CVSS sources only — scored as published
    }).nullable().describe('The severity entry severityLabel was derived from. Null exactly when the label is.'),
    informational: z.string().optional().describe('RustSec informational kind ("unmaintained", "unsound" or "notice") when every affected entry for the queried package publishes the same database_specific.informational value. Marks a warning rather than an ordinary vulnerability; an unmaintained crate is replaced rather than upgraded. Absent on ordinary vulnerabilities and on advisories from other databases, including a GHSA advisory for the same notice.'),
    knownExploited: z.array(z.object({ cveId: z.string(), dateAdded: z.string() })).min(1).optional().describe('CISA KEV matches across id, aliases, and upstream (never related), deduplicated in field order. Absent when unmatched or catalog unavailable; absence from CISA KEV does not mean unexploited.'),
    fixedVersions: z.array(z.string()).describe("Every fixed version the advisory lists for the queried package, in record order. A multi-interval range contributes one per interval (typically one per release line); affectedRanges shows which interval each one closes. Excludes other packages' fixes and GIT commits. Empty when the advisory lists no fix for this package."),
    affectedRanges: z.array(z.object({
      packageName: z.string().describe('Affected package name (may differ from queried name for umbrella advisories).'),
      ecosystem: z.string().describe('Affected package ecosystem.'),
      rangeType: z.string().describe('"SEMVER", "ECOSYSTEM", or "GIT".'),
      introduced: z.string().optional().describe('First affected version.'),
      fixed: z.string().optional().describe('The last "fixed" event of this range (convenience view — a multi-interval range carries several; see events[]).'),
      lastAffected: z.string().optional().describe('Last affected version. Present when no fix exists.'),
    })).describe('Version ranges affected by this vulnerability.'),
    cweIds: z.array(z.string()).describe('CWE weakness IDs (e.g. ["CWE-79", "CWE-94"]). From database_specific.cwe_ids on GHSA records; empty otherwise.'),
    published: z.string().describe('ISO 8601 timestamp when the advisory was published.'),
    modified: z.string().describe('ISO 8601 timestamp of last modification.'),
  })).describe('Matching advisories. Only a complete initial exact lookup with verified ecosystem suffix, available source resolution and version ordering, release.status !== "not_found", and no unverifiedGitTag flag can clear a pin. An empty terminal resume confirms exhaustion of the continuation.'),
  knownExploitedCatalogUnavailable: z.literal(true).optional().describe('True when the CISA KEV catalog could not be loaded for CVE-bearing advisories; OSV results are unaffected.'),
  release: z.object({
    status: z.enum(['found', 'not_found', 'unchecked']),
    publishedAt: z.string().optional(),
    deprecated: z.literal(true).optional(),
    deprecatedReason: z.string().optional(),
  }).optional().describe('Public release verification from deps.dev (with RubyGems.org v2 ?platform= fallback for platform-specific RubyGems) on complete initial exact 0-advisory lookups in the 7 bare ecosystems.'),
  queryMeta: z.object({
    package: z.string().describe('Queried package name.'),
    ecosystem: z.string().describe('Queried ecosystem.'),
    version: z.string().nullable().describe('Queried version, or null for all_versions.'),
    purl: z.string().optional().describe('Original PURL when used instead of the package tuple.'),
    sourceNames: z.array(z.string()).optional().describe('Source package targets for a release-qualified Ubuntu input.'),
    sourceResolutionUnavailable: z.literal(true).optional().describe('The Ubuntu mapping was unavailable and only the supplied name was queried.'),
    unverifiedEcosystemSuffix: z.literal(true).optional().describe('The Ubuntu ecosystem suffix uses an unverified variant or variant-release stream not verified as populated in the OSV Ubuntu catalog. OSV was still queried so newly populated streams can return advisories, but an empty result is inconclusive.'),
    unverifiedGitTag: z.literal(true).optional().describe('Complete initial exact GIT lookup returned zero advisories. OSV returns an empty result identically for unaffected tags, unknown tags, and unindexed repositories, and GIT tag lookups cannot match commit-range-only advisories, so GIT tags remain unverified even when pkg:github also checked GitHub Actions — an empty result is inconclusive rather than confirmed clean. Plain GIT tuples check GIT only (for GitHub Actions, use pkg:github or { name: "<owner>/<repo>", ecosystem: "GitHub Actions" }). Verify the tag and repository URL or call osv_query_commit with the resolved commit hash (osv_query_commit matches GIT commit ranges only, missing version-range-only GitHub Actions advisories).'),
    versionOrderingUnavailable: z.literal(true).optional().describe('An advisory range could not be compared with this version: OSV cannot order GitHub Actions versions, and this one is not full SemVer (a major tag, branch or commit) or a range bound did not parse. Explicit version-list matches are kept. Findings may be incomplete; a result without findings is inconclusive.'),
    vulnCount: z.number().describe('Number of advisories found, counting advisories for one vulnerability separately.'),
    distinctVulnCount: z.number().describe('Number of distinct vulnerabilities among vulns: advisories joined through sameAs count once. Covers only the advisories in this reply, so advisories for one vulnerability split across nextCursor segments count once in each, and segment values do not add up.'),
  }).describe('Effective package coordinates after normalization, with the original PURL when supplied.'),
})
```

**Errors** — A malformed, mismatched or upstream-rejected continuation fails as `invalid_cursor`. Malformed or ambiguous suffixes on recognized ecosystem families fail as `invalid_ecosystem_suffix` naming the canonical form or exact alternatives. Package-wide Ubuntu and Debian queries without a release fail with `release_required`. Alpine uses `alpine_release_required` in both modes.
```ts
errors: [
  {
    reason: 'invalid_ecosystem',
    code: JsonRpcErrorCode.ValidationError,
    when: 'The ecosystem identifier is not recognized by OSV, or carries a suffix its base does not take.',
    recovery: 'Call osv_list_ecosystems to see valid ecosystem strings, then retry with the correct value.',
  },
]
```

**Annotations:** `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: true`

---

### `osv_query_batch`

**Description:** Query vulnerabilities for a prefix of up to 1,000 packages per call. Each result corresponds positionally to the input. Findings include CVE `aliases` for lookup with `nist-nvd-mcp-server`.

**Input:** `packages` contains 1–5,000 identifiers using tuple or PURL input shapes. `OSV_BATCH_SERVE_OVER_CAP=false` lowers the submission ceiling to 1,000. The optional `page` selects bounded retrieval. `results[i]` corresponds to `packages[i]` in the processed prefix.

**Output:**
```ts
z.object({
  results: z.array(z.object({
    name: z.string().describe('Effective package name when the identifier resolves.'),
    ecosystem: z.string().describe('Effective ecosystem when the identifier resolves.'),
    version: z.string().describe('Effective version when the identifier resolves.'),
    purl: z.string().optional().describe('Original PURL when supplied, including when the identifier cannot be resolved.'),
    sourceNames: z.array(z.string()).optional().describe('Distinct source or fallback names queried for a release-qualified Ubuntu package.'),
    sourceResolutionUnavailable: z.literal(true).optional().describe('Ubuntu source resolution was unavailable. A result without findings is inconclusive.'),
    unverifiedEcosystemSuffix: z.literal(true).optional().describe('The Ubuntu ecosystem suffix uses an unverified variant or variant-release stream not verified as populated in the OSV Ubuntu catalog. OSV was still queried so newly populated streams can return advisories, but an empty result is inconclusive.'),
    unverifiedGitTag: z.literal(true).optional().describe('Complete initial exact GIT lookup returned zero advisories. OSV returns an empty result identically for unaffected tags, unknown tags, and unindexed repositories, and GIT tag lookups cannot match commit-range-only advisories, so GIT tags remain unverified even when pkg:github also checked GitHub Actions — an empty result is inconclusive rather than confirmed clean. Plain GIT tuples check GIT only (for GitHub Actions, use pkg:github or { name: "<owner>/<repo>", ecosystem: "GitHub Actions" }). Verify the tag and repository URL or call osv_query_commit with the resolved commit hash (osv_query_commit matches GIT commit ranges only, missing version-range-only GitHub Actions advisories).'),
    versionOrderingUnavailable: z.literal(true).optional().describe('An advisory range could not be compared with this version: OSV cannot order GitHub Actions versions, and this one is not full SemVer (a major tag, branch or commit) or a range bound did not parse. Explicit version-list matches are kept. Findings may be incomplete; a result without findings is inconclusive.'),
    vulnerable: z.boolean().describe('True if any vulnerabilities were found. False on error.'),
    truncated: z.boolean().describe('Upstream matching is incomplete.'),
    nextCursor: z.string().optional().describe('Continue the row with osv_query_package.'),
    error: z.string().nullable().describe('Per-package error message (e.g. invalid ecosystem). Null on success.'),
    vulnCount: z.number().describe('Number of findings, counting findings for one vulnerability separately. 0 when not vulnerable or on error.'),
    distinctVulnCount: z.number().describe("Number of distinct vulnerabilities among vulns: findings joined through sameAs count once. 0 when not vulnerable or on error. Covers only this row's findings; findings resumed with nextCursor are grouped separately, so the counts do not add up."),
    vulns: z.array(z.object({
      id: z.string().describe('OSV vulnerability ID.'),
      summary: z.string().describe('One-line advisory description.'),
      aliases: z.array(z.string()).describe('CVE IDs and other aliases. CISA KEV matches are surfaced inline in knownExploited; pass CVE IDs to nist-nvd-mcp-server for CVSS scores and full NVD metadata.'),
      severityLabel: z.string().nullable().describe('Severity label: "LOW", "MODERATE", "HIGH", "CRITICAL", or null. Same derivation as osv_query_package, scoped to this row\'s package.'),
      severitySource: /* same shape as osv_query_package */,
      informational: z.string().optional().describe('RustSec informational kind ("unmaintained", "unsound" or "notice") when every affected entry for this row\'s package publishes the same database_specific.informational value. Marks a warning rather than an ordinary vulnerability; an unmaintained crate is replaced rather than upgraded. Absent on ordinary vulnerabilities and on advisories from other databases, including a GHSA advisory for the same notice.'),
      knownExploited: z.array(z.object({ cveId: z.string(), dateAdded: z.string() })).min(1).optional().describe('CISA KEV matches across id, aliases, and upstream (never related). Absent when unmatched or catalog unavailable; absence does not mean unexploited.'),
      fixedVersions: z.array(z.string()).describe("Every fixed version the advisory lists for this row's package, in record order — one per affected interval, typically one per release line. Excludes other packages' fixes and GIT commits. Empty when the advisory lists no fix for this package."),
      sameAs: z.array(z.string()).optional().describe("IDs of this row's other findings for the same vulnerability, in finding order: they share an ID or alias with this finding, directly or through other findings in the row. upstream and related IDs never join. Absent when no other finding in the row shares one."),
    })).describe('Vulnerabilities found. Empty array when clean or on error.'),
    release: /* same ReleaseVerificationSchema as osv_query_package */.optional(),
  })).describe('Per-package results, positionally matching the input array.'),
  summary: z.object({
    totalPackages: z.number().describe('Total packages queried.'),
    submittedPackages: z.number(),
    unprocessedCount: z.number(),
    nextInputOffset: z.number().nullable(),
    inputRemainder: z.string().optional(),
    vulnerableCount: z.number().describe('Packages with at least one vulnerability.'),
    cleanCount: z.number().describe('Packages checked completely with no vulnerabilities, including Ubuntu source resolution, verified ecosystem suffix, version ordering, deps.dev (with RubyGems.org v2 fallback for platform-specific RubyGems) release verification when applicable, and excluding unverified GIT tag lookups.'),
    truncatedCount: z.number(),
    errorCount: z.number().describe('Packages that returned an error (e.g. invalid ecosystem).'),
    vulnerableRows: z.array(z.number()).describe('Ascending zero-based input indices of vulnerable rows.'),
    maliciousRows: z.array(z.number()).describe('Ascending zero-based input indices of vulnerable rows with at least one MAL- finding; subset of vulnerableRows, may overlap truncatedRows and inconclusive rows. An empty list does not clear truncated, errored, or inconclusive rows, and does not rule out malware: compromised releases recorded only under GHSA or PYSEC IDs do not appear here, so still read the advisory summaries of vulnerable rows.'),
    knownExploitedRows: z.array(z.number()).describe('Ascending zero-based input indices of vulnerable rows with at least one CISA KEV match; subset of vulnerableRows, may overlap truncatedRows and inconclusive rows.'),
    informationalOnlyRows: z.array(z.number()).describe('Ascending indices of vulnerable rows whose every finding carries informational and none starts with MAL-, checked completely: no upstream truncation, and Ubuntu source resolution, verified ecosystem suffix, and version ordering available when applicable. A subset of vulnerableRows; these rows still count in vulnerableCount.'),
    errorRows: z.array(z.number()).describe('Ascending zero-based input indices of errored rows.'),
    truncatedRows: z.array(z.number()).describe('Ascending zero-based input indices of upstream-truncated rows; overlaps findings and errors.'),
    sourceResolutionUnavailableRowRanges: z.string().optional().describe('Zero-based original rows with unavailable Ubuntu source resolution, as comma-separated indices and inclusive ranges (e.g. 0,3-5). Retrieve details at /results/<index>.'),
    unverifiedEcosystemSuffixRowRanges: z.string().optional().describe('Zero-based original rows whose Ubuntu ecosystem suffix uses an unverified variant or variant-release stream (including unpopulated Ubuntu:Pro releases), in the same format. These rows are never counted clean. Retrieve details at /results/<index>.'),
    unverifiedGitTagRowRanges: z.string().optional().describe('Zero-based original rows whose complete 0-advisory GIT lookup could not verify the tag or repository, in the same format. These rows are never counted clean. Retrieve details at /results/<index>.'),
    versionOrderingUnavailableRowRanges: z.string().optional().describe('Zero-based original rows whose version could not be compared with an advisory range, in the same format. These rows are never counted clean. Retrieve details at /results/<index>.'),
    releaseNotFoundRowRanges: z.string().optional().describe("Zero-based original rows whose 0-advisory release was not found in deps.dev's public index (or RubyGems.org for platform-specific gems), in the same format. These rows are never counted clean. Retrieve details at /results/<index>."),
    deprecatedReleaseRowRanges: z.string().optional().describe('Zero-based original rows whose 0-advisory release is marked deprecated, yanked, or retracted in deps.dev (or RubyGems.org for platform-specific gems), in the same format. Retrieve details at /results/<index>.'),
    totalVulns: z.number().describe('Total vulnerability instances across all packages (may double-count shared advisories).'),
    totalDistinctVulns: z.number().describe('Sum of the rows’ distinctVulnCount values; errored rows add 0. Like totalVulns, counts a vulnerability once per row that reports it.'),
    worstSeverity: z.string().nullable().describe('Highest severity label seen across all findings, or null if no severity data available. MAL- records carry no severity, so inspect maliciousRows separately.'),
    knownExploitedCatalogUnavailable: z.literal(true).optional().describe('True when the CISA KEV catalog could not be loaded for CVE-bearing rows; OSV results and cleanCount are unaffected.'),
  }).describe('Submission counts and outcomes for the processed prefix.'),
})
```

**Errors** — A valid row index beyond the submitted array fails with `invalid_page_path` before lookup. The error names the zero-based index and submitted count. Repeat the original array in order or use `osv_query_package` for one package. A row in the unprocessed suffix instead requires a new slice. Malformed pointers and unknown fields also fail with `invalid_page_path`. A changed node or input order fails a continuation revision check (`offset > 0`) with `stale_page_revision`; a schema-valid mismatched revision at `offset: 0` is ignored. A `packages` array outside the advertised size, a blank tuple field, or a blank separate version fails the input schema (`-32602` `invalid_arguments`) before any OSV call. Blank or malformed PURLs become per-row errors.

Ecosystems are not checked against a local allowlist: OSV.dev is the authority. Indexed validation recovery preserves original row positions, while repeated or non-indexed rejection uses per-package workers. `results[i].error` identifies failed rows and `summary.errorCount` counts them. A shared advisory detail failure, including a record that fails validation, affects every dependent row, and its field pages return that failure. Malformed native envelopes and exhausted transient failures affect the submitted group; unrelated completed rows remain successful. Cancellation is a tool error, never a completed scan.

**Annotations:** `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: true`

---

### `osv_query_commit`

**Input:** A full `commit` hash, either 40 hexadecimal characters for SHA-1 or 64 for SHA-256. Either letter case is accepted. Optional `cursor` resumes upstream matching and optional `page` retrieves fields as in package queries.

**Output:** `vulns`, upstream `truncated`, and `queryMeta: {commit, vulnCount}`. Incomplete results carry `nextCursor`. An empty terminal resume carries `continuationExhausted: true`. Advisory summaries omit `fixedVersions`. Severity is record-wide, and `affectedRanges` preserves repository URLs, ordered events, and package-less GIT entries. Commit lookups match only advisories with `GIT` commit ranges (missing version-range-only `GitHub Actions` advisories). Oversized results return the shared overflow and page fields.

**Errors:** `invalid_cursor` for a malformed, mismatched, or upstream-rejected continuation, `invalid_commit_query` for other upstream validation rejections, `invalid_page_path` for an invalid retrieval pointer, and `stale_page_revision` when the selected node changed during a continuation (`offset > 0`; a schema-valid mismatched revision at `offset: 0` is ignored). A malformed upstream record or query page fails as `ServiceUnavailable`, which needs no contract entry.

---

### `osv_get_vulnerability`

**Description:** Fetch the full advisory record for an OSV vulnerability ID. Returns the complete record: summary, full details text, CVE aliases, all affected packages and version ranges, fix versions, CVSS severity vectors, CWE weakness IDs, references, credits, and the record-level database_specific metadata of the source database. Use when a query returns a vuln ID and you need the scope of affected packages or remediation guidance.

**Input:**
```ts
z.object({
  id: z.string()
    .trim()
    .regex(/^[A-Za-z][A-Za-z0-9_]*-\S(.*\S)?$/, 'Vulnerability ID must be one complete OSV advisory ID — … Take IDs from osv_query_package or osv_query_batch results.')
    .describe('One exact, complete OSV advisory ID from any OSV source database, matched case-sensitively. Prefixes include "GHSA-", "PYSEC-", "RUSTSEC-", "GO-", "DSA-"/"DLA-", "USN-", "RHSA-", and "CVE-". No wildcards or partial IDs — take IDs from osv_query_package or osv_query_batch results. Example: "GHSA-29mw-wpgm-hmr9".'),
})
```

`.trim()` first strips surrounding whitespace, as on the query tools' package fields, so `" GHSA-29mw-wpgm-hmr9 "` resolves; it is a Zod overwrite and changes nothing in `tools/list`. The single `.regex()` then reaches `tools/list` as one `pattern` and rejects input that can never be an OSV ID — no `PREFIX-` head, or an empty tail — as `-32602` `invalid_arguments` before any upstream call; the Zod message is the recovery hint the caller receives. It accepts every one of the 1,968,324 distinct IDs in OSV.dev's `modified_id.csv` export (2026-09-24).

- **Underscore and digits in the prefix** — `BIT-apisix_dashboard-…`, `V8-FRESHNESS`, and the schema's `x_` custom prefixes.
- **Internal spaces allowed** — OSV.dev serves `SUSE-SU-403 Forbidden-1`; the tail only has to start and end with a non-space character.
- **No case normalization** — real IDs are mixed-case (`openSUSE-SU-…`, `BIT-gitlab-…`), and OSV.dev matches case-sensitively.
- **Well-formed but unknown IDs stay upstream** — `DSA-5678` (missing its `-1` revision), wrong-case IDs, and nonexistent IDs reach OSV.dev and return `vulnerability_not_found`, whose recovery names both mistakes.
- **Schema, not handler** — a handler check with its own contract reason would advertise nothing in `tools/list`, and `.refine()` emits no JSON Schema.

**Output:**
```ts
z.object({
  id: z.string().describe('OSV vulnerability ID.'),
  summary: z.string().describe('One-line advisory description.'),
  details: z.string().describe('Full advisory text, typically in Markdown. May include proof-of-concept, reproduction steps, or remediation guidance.'),
  aliases: z.array(z.string()).describe('Alternative IDs — usually CVE IDs. Pass to nvd_get_cve on nist-nvd-mcp-server for CVSS base scores and CISA KEV status.'),
  published: z.string().describe('ISO 8601 timestamp when published.'),
  modified: z.string().describe('ISO 8601 timestamp of last modification.'),
  severity: z.array(z.object({
    type: z.string().describe('Severity type: "CVSS_V3", "CVSS_V4", "CVSS_V2", or "Ubuntu".'),
    score: z.string().describe('CVSS vector string, or the Ubuntu priority for type "Ubuntu".'),
  })).describe('Record-level severity entries. Empty for unscored advisories and for advisories that score each affected package separately.'),
  severityLabel: z.string().nullable().describe('Severity label from the first source that yields one: database_specific.severity, an Ubuntu priority, then the highest CVSS v3/v4 score. Uses every affected package severity entry when the record-level list is empty. Null when no source yields a label.'),
  severitySource: /* same shape as osv_query_package */,
  affected: z.array(z.object({
    packageName: z.string().describe('Affected package name.'),
    ecosystem: z.string().describe('Affected package ecosystem.'),
    purl: z.string().optional().describe('Package URL (e.g. "pkg:npm/lodash").'),
    severity: z.array(/* severity entry */).optional().describe('Severity entries scoped to this package. Present only when the advisory scores packages separately.'),
    ranges: z.array(z.object({
      rangeType: z.string().describe('"SEMVER", "ECOSYSTEM", or "GIT".'),
      introduced: z.string().optional().describe('First affected version.'),
      fixed: z.string().optional().describe('The last "fixed" event of this range (convenience view — see events[]).'),
      lastAffected: z.string().optional().describe('Last affected version when no fix exists.'),
    })).describe('Version ranges affected.'),
  })).describe('All affected packages and their version ranges. An advisory may span multiple packages or ecosystems.'),
  cweIds: z.array(z.string()).describe('CWE weakness classifications (e.g. ["CWE-79"]). Present on GitHub Advisory Database records; empty otherwise.'),
  references: z.array(z.object({
    type: z.string().describe('Reference type: "ADVISORY", "WEB", "PACKAGE", "REPORT", "FIX", "GIT", etc.'),
    url: z.string().describe('URL of the reference.'),
  })).describe('Advisory references — NVD links, patches, vendor advisories, PoC reports.'),
  credits: z.array(z.object({
    name: z.string().describe('Credited person or organization.'),
    contact: z.array(z.string()).optional().describe('Contact URLs or email addresses for this party. Absent when OSV lists none.'),
    type: z.string().optional().describe('Credit role as OSV publishes it, e.g. "FINDER", "REPORTER", "COORDINATOR", "REMEDIATION_DEVELOPER". Absent when OSV gives none.'),
  })).optional().describe('People and organizations the advisory credits. Absent when OSV lists none.'),
  database_specific: z.unknown().optional().meta({ type: 'object', additionalProperties: {} }).describe('Record metadata published by the source database, including nested JSON values — e.g. GHSA github_reviewed, Go review_status, RUSTSEC license, CVE unresolved_ranges. cweIds and severityLabel derive from it. Absent when OSV publishes none.'),
  schemaVersion: z.string().describe('OSV schema version this record conforms to (e.g. "1.7.3").'),
})
```

**Errors:**
```ts
errors: [
  {
    reason: 'vulnerability_not_found',
    code: JsonRpcErrorCode.NotFound,
    when: 'OSV returns HTTP 404 with code 5. The ID does not exist in the OSV database.',
    recovery: 'IDs match exactly, including case. Debian, Ubuntu, and SUSE advisories carry a revision suffix ("DSA-5678-1", "USN-6000-1", "SUSE-SU-2015:0011-2"), so add it if it was dropped. Otherwise take the ID from osv_query_package or osv_query_batch results; a CVE ID OSV does not hold may still resolve on nist-nvd-mcp-server.',
  },
]
```

A malformed upstream record, or a 200 for another or no ID, fails as `ServiceUnavailable`, which needs no contract entry. When OSV's HTTP 404 body names canonical alias IDs, `vulnerability_not_found` includes `data.aliases` and overrides the recovery hint to point directly at those ID(s).

**Annotations:** `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: true`

---

### `osv_list_ecosystems`

**Description:** Return the canonical ecosystem base names in the verified catalog and the date they were checked. Query tools accept known bases in any case and resolve recognized release aliases. Bases such as `npm` and `PyPI` take no suffix. Alpine needs a release branch. Unknown base names pass through to OSV.dev. The static list may lag ecosystem additions.

**Input:** none (empty object)

**Output:**
```ts
z.object({
  ecosystems: z.array(z.string()).describe('Canonical ecosystem base names recognized by osv_query_package and osv_query_batch.'),
  note: z.string().describe('Advisory note about list currency and canonical source.'),
})
```

**Errors:** None declared (static response, no upstream call).

**Annotations:** `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: false`

---

## Known Limitations

- **Native batch needs advisory enrichment.** `/v1/querybatch` returns only IDs and modification timestamps. The service retrieves unique raw advisories to preserve aliases and remediation context; a detail failure leaves dependent rows failed rather than apparently clean, except that a `GitHub Actions` target (including one expanded from `pkg:github`) re-reads its package through `/v1/query` when the record answers 404.
- **No ecosystem listing via API.** `POST /v1/vulns` with an ecosystem filter does not exist (live-confirmed: returns `{ code: 404, message: "The current request is not defined by this API." }`). `osv_list_ecosystems` returns a static list that may drift from the live supported set; `bun run check:ecosystems` reports base-name drift and suffixed keys found in the record exports.
- **Severity absent for some records.** Some records (e.g. `PYSEC-2022-190`, many `USN-` notices) carry neither `database_specific.severity` nor any severity entry; `severityLabel` and `severitySource` are null for them. A record whose only entries are `CVSS_V2`, malformed vectors, or unrecognized Ubuntu priorities is null too.
- **No CVSS score field.** OSV carries CVSS as vector strings only (`"CVSS:3.1/AV:N/AC:L/..."`); the service scores them with `@turingpointde/cvss.js` and reports the result as `severitySource.computedScore`.
- **Debian urgency and other `ecosystem_specific` severities are not read.** Only `database_specific.severity`, `Ubuntu` entries, and CVSS v3/v4 vectors produce a label.
- **Pagination on `/v1/query`.** OSV can return a bare `next_page_token` while matching. Queries follow tokens up to `OSV_QUERY_MAX_PAGES` within the operation deadline. A usable unfinished checkpoint is returned as `nextCursor` with `truncated: true`.
- **`fixedVersions` lists every interval's fix.** A multi-interval advisory (Django `PYSEC-2022-190`: `4.0.4, 3.2.13, 2.2.28`) lists one fix per release line; picking the one that covers the queried version needs per-ecosystem version ordering. `affectedRanges[].events` carries the intervals.
- **deps.dev public-index scope.** Release verification covers only the 7 bare ecosystems indexed by deps.dev (`npm`, `PyPI`, `Maven`, `Go` excluding `stdlib`/`toolchain`, `crates.io`, `NuGet`, `RubyGems`). `pkg:golang/` `#subpath` PURLs query both module and subpath in `Go` and verify the Go module path against deps.dev, whereas bare Go tuples have no subpath boundary and verify their supplied name directly. Platform-specific RubyGems releases absent from deps.dev fall back to RubyGems.org v2 (`?platform=`), bounded per batch to ≤ 20 uncached GETs at concurrency ≤ 4 with HTTP 429 degrading remaining unstarted lookups to `unchecked`. Non-Central Maven repositories (such as Confluent) and private registries return `not_found`, and yanked RubyGems versions return HTTP 404 (`not_found`) on RubyGems.org v2 instead of `deprecated: true`.
- **GIT tag lookup ambiguity.** OSV returns `{}` identically for unaffected tags, unknown tags, and unindexed repositories, and GIT tag lookups cannot match commit-range-only advisories, so complete 0-advisory exact `GIT` and `pkg:github` lookups set `unverifiedGitTag: true` (even when `pkg:github` also checked `GitHub Actions`, since `GIT` tags remain unverified) and are inconclusive rather than clean (verify the tag/repo or call `osv_query_commit`, noting that `osv_query_commit` matches `GIT` commit ranges only and misses version-range-only `GitHub Actions` advisories). Plain `GIT` tuples stay `GIT`-only; mixed-case `GIT` URLs query both preserved-path and lowercased spellings, but a lowercase URL cannot discover mixed-case OSV records.
- **CISA KEV scope.** Inline `knownExploited` flagging runs on `osv_query_package` and `osv_query_batch` only (not `osv_query_commit` or `osv_get_vulnerability`), matches only `id`, `aliases`, and `upstream` (never `related`), and reflects membership in CISA's KEV catalog — absence never implies a vulnerability is unexploited.
