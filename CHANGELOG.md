# Changelog

All notable changes to this project. Each entry links to its full per-version file in [changelog/](changelog/).

## [0.7.4](changelog/0.7.x/0.7.4.md) — 2027-01-01

Expand Go #subpath PURLs and pkg:github GitHub Actions lookups, match package-less GIT ranges for fixedVersions and severity, return base advisories with release verification on plain Ubuntu:Pro queries, and ignore mismatched page revisions at offset 0.

## [0.7.3](changelog/0.7.x/0.7.3.md) — 2026-12-29

Map Canonical slash-form Ubuntu PURL qualifiers and pkg:github PURLs, flag unverified 0-advisory GIT tags, normalize and dual-query mixed-case GIT URLs, and fix Go subpath and platform-only RubyGems release verification.

## [0.7.2](changelog/0.7.x/0.7.2.md) — 2026-12-28

Add deps.dev release checks, inline CISA KEV flagging, batch maliciousRows, and 404 alias recovery; fix Ubuntu variant verification, Ubuntu PURL distro scoping, and RubyGems platform stripping.

## [0.7.1](changelog/0.7.x/0.7.1.md) — 2026-12-26

Fix Ubuntu suffix resolution, exact binary-to-source mapping on variants and pre-10 releases, and batch missing-version errors; add vulnerability_id and vulnId aliases.

## [0.7.0](changelog/0.7.x/0.7.0.md) — 2026-12-14 · ⚠️ Breaking

Track advisories across package versions and see the source of each batch severity label. Package-wide queries return null for queryMeta.version.

## [0.6.3](changelog/0.6.x/0.6.3.md) — 2026-12-03

Resolve package coordinates against OSV keys and reuse advisory lookups within a batch results page.

## [0.6.2](changelog/0.6.x/0.6.2.md) — 2026-11-30

GitHub Actions versions are matched against advisory ranges locally instead of reading clean, Debian and Alpine tuple suffixes resolve to their release, padded PURLs are trimmed, and advisories gain RustSec informational labels and sameAs grouping with distinct-vulnerability counts.

## [0.6.1](changelog/0.6.x/0.6.1.md) — 2026-11-27

Debian point releases and pre-7 releases resolve to the right OSV ecosystem, field pages under a failed batch row return the row's failure instead of reading clean, and malformed OSV records fail loudly. Bare ecosystem names and key aliases are accepted.

## [0.6.0](changelog/0.6.x/0.6.0.md) — 2026-11-20 · ⚠️ Breaking

Resolve Ubuntu binary packages before dependency audits

## [0.5.1](changelog/0.5.x/0.5.1.md) — 2026-11-13

Correct package identity and retain advisory metadata and partial findings through retrieval.

## [0.5.0](changelog/0.5.x/0.5.0.md) — 2026-11-11 · ⚠️ Breaking

Resume OSV queries and process the first 1,000 packages in large batch submissions

## [0.4.1](changelog/0.4.x/0.4.1.md) — 2026-10-31

Preserve package query correctness and identify batch findings across oversized results.

## [0.4.0](changelog/0.4.x/0.4.0.md) — 2026-10-30

Publish the OSV advisory guide and align response budgets with mcp-ts-core 0.13.18.

## [0.3.0](changelog/0.3.x/0.3.0.md) — 2026-10-18 · ⚠️ Breaking

Query vulnerabilities by Package URL or full Git commit.

## [0.2.0](changelog/0.2.x/0.2.0.md) — 2026-10-14 · ⚠️ Breaking

Bounded advisory retrieval and native batch scans

## [0.1.16](changelog/0.1.x/0.1.16.md) — 2026-10-08

Framework update to mcp-ts-core 0.13.14 — tool error results carry a request ID, the Docker image installs dependencies on the build platform with musl bindings pruned, and MCP Registry entries launch through npx.

## [0.1.15](changelog/0.1.x/0.1.15.md) — 2026-09-24 · 🛡️ Security

Advisory markup is escaped in content[] text, fixedVersions lists only the queried package's fixes, and severityLabel is derived from Ubuntu priorities and CVSS scores with a new severitySource

## [0.1.14](changelog/0.1.x/0.1.14.md) — 2026-09-20

Framework 0.13.6 adoption — typed argument-rejection errors, discriminated output-schema error shapes, and explicit stateless session mode

## [0.1.13](changelog/0.1.x/0.1.13.md) — 2026-08-24

MCP 2026 protocol support, explicit stateless HTTP deployment, and framework-managed OSV request resilience

## [0.1.12](changelog/0.1.x/0.1.12.md) — 2026-07-11

osv_list_ecosystems now returns the canonical 50-identifier OSV set (was a stale 26-entry list including the invalid GSD prefix); osv_query_package, osv_query_batch, and osv_get_vulnerability reject blank/whitespace-only name, ecosystem, version, and id fields at the schema

## [0.1.11](changelog/0.1.x/0.1.11.md) — 2026-07-11

osv_get_vulnerability and osv_query_package no longer drop package-less GIT ranges or collapse multi-interval events; osv_get_vulnerability exposes withdrawn-advisory status; osv_query_package now follows OSV pagination and discloses truncation instead of returning false-clean results

## [0.1.10](changelog/0.1.x/0.1.10.md) — 2026-07-11 · 🛡️ Security

osv_query_package and osv_query_batch gain enrichment (empty-case notice + effective-query echo); batch error rows include the queried version; advisory summaries are framed behind <advisory_summary> boundaries as untrusted-data hardening; adopts @cyanheads/mcp-ts-core ^0.10.14

## [0.1.9](changelog/0.1.x/0.1.9.md) — 2026-06-30

server.json advertises OSV_BATCH_CONCURRENCY (default 10) in both packages' environmentVariables, matching OSV_REQUEST_TIMEOUT_MS — MCP Registry discovery parity for the batch-concurrency knob added in 0.1.8

## [0.1.8](changelog/0.1.x/0.1.8.md) — 2026-06-30

osv_query_batch drains per-package queries through a bounded worker pool (default 10, configurable via OSV_BATCH_CONCURRENCY) instead of up to 1000 concurrent requests; OSV_REQUEST_TIMEOUT_MS and the new cap are validated at startup; adopts @cyanheads/mcp-ts-core ^0.10.10

## [0.1.7](changelog/0.1.x/0.1.7.md) — 2026-06-30

osv_query_batch no longer rejects valid OSV ecosystems (static preflight removed); declared recovery hints now reach tool errors; content[] renders clean packages and all advisory references; stale osv_query tool-text references corrected

## [0.1.6](changelog/0.1.x/0.1.6.md) — 2026-06-20

Adopt mcp-ts-core ^0.10.9; vendored devcheck scripts gain the dependency-specifier guard and plugin-manifest packaging checks; codex-plugin longDescription filled

## [0.1.5](changelog/0.1.x/0.1.5.md) — 2026-06-12 · ⚠️ Breaking

Adopt mcp-ts-core ^0.10.6; invalid_ecosystem now returns ValidationError (-32007); Docker healthcheck + bundle cleaner

## [0.1.4](changelog/0.1.x/0.1.4.md) — 2026-06-04 · ⚠️ Breaking

BREAKING: rename osv_query → osv_query_package; callers must update tool name

## [0.1.3](changelog/0.1.x/0.1.3.md) — 2026-06-02

Adopt @cyanheads/mcp-ts-core 0.9.21 — HTTP log context fix, secret-stripping, and retry improvements

## [0.1.2](changelog/0.1.x/0.1.2.md) — 2026-05-31

Remove DataCanvas integration from osv_query_batch — canvas_id input/output and services/canvas accessor deleted

## [0.1.1](changelog/0.1.x/0.1.1.md) — 2026-05-30

Public hosted endpoint at https://osv-advisory.caseyjhand.com/mcp.

## [0.1.0](changelog/0.1.x/0.1.0.md) — 2026-05-30

Initial release — keyless OSV.dev vulnerability queries across 26 ecosystems with NVD bridging via CVE aliases.
