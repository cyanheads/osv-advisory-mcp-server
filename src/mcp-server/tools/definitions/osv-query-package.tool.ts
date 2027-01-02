/**
 * @fileoverview Query OSV.dev advisories for one package at a pin or across versions.
 * @module mcp-server/tools/definitions/osv-query-package
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import {
  callerCode,
  escapeAdvisoryInline,
  renderAdvisoryIds,
  renderCallerNotice,
} from '@/mcp-server/tools/render-escape.js';
import { toDepsDevTarget } from '@/services/deps-dev/deps-dev-normalizer.js';
import { getDepsDevService } from '@/services/deps-dev/deps-dev-service.js';
import type { OsvPackageVulnerability } from '@/services/osv-api/osv-api-service.js';
import {
  getOsvApiService,
  INVALID_ECOSYSTEM_RECOVERY,
  invalidEcosystemMessage,
} from '@/services/osv-api/osv-api-service.js';
import { resolvePackage } from '@/services/osv-api/package-identifier.js';
import { aliasGroups } from '../alias-groups.js';
import {
  CONTINUATION_EXHAUSTED_NOTICE,
  ContinuationExhausted,
  CursorInput,
  cursorBlock,
  NextCursor,
} from '../continuation-fields.js';
import {
  formatReleaseDetails,
  isInconclusive,
  RELEASE_NOT_FOUND,
  ReleaseVerificationSchema,
  UNVERIFIED_ECOSYSTEM_SUFFIX,
  UNVERIFIED_GIT_TAG,
  UnverifiedEcosystemSuffixField,
  UnverifiedGitTagField,
  VERSION_ORDERING_UNAVAILABLE,
  VersionOrderingUnavailableField,
} from '../inconclusive-result.js';
import {
  assertAdvisoryKnownExploitedAvailable,
  assertVulnsKnownExploitedAvailable,
  formatKnownExploited,
  KNOWN_EXPLOITED_CATALOG_UNAVAILABLE,
  KnownExploitedCatalogUnavailableField,
  KnownExploitedField,
} from '../known-exploited-fields.js';
import { PackagePurlInput, PackageTupleInput } from '../package-input.js';
import {
  boundResponse,
  PageInput,
  pageNode,
  RetrievalOutput,
  renderRetrieval,
  wireMeasure,
} from '../response-pages.js';
import { UpstreamIds } from '../upstream-ids.js';

/**
 * Project the same package-scoped normalization on query and advisory retrieval paths. Only a
 * query result has the advisory set `sameAs` is computed over.
 */
function projectAdvisory(v: OsvPackageVulnerability, sameAs?: string[]) {
  return {
    id: v.id,
    summary: v.summary,
    aliases: v.aliases,
    ...(v.upstream === undefined ? {} : { upstream: v.upstream }),
    ...(sameAs === undefined ? {} : { sameAs }),
    severity: v.severity,
    severityLabel: v.severityLabel,
    severitySource: v.severitySource,
    ...(v.informational === undefined ? {} : { informational: v.informational }),
    ...(v.knownExploited === undefined ? {} : { knownExploited: v.knownExploited }),
    fixedVersions: v.fixedVersions,
    affectedRanges: v.affectedRanges,
    cweIds: v.cweIds,
    published: v.published,
    modified: v.modified,
  };
}

const RangeEventSchema = z.object({
  type: z
    .string()
    .describe('Event boundary type: "introduced", "fixed", "last_affected", or "limit".'),
  value: z.string().describe('Version string or commit identifier at this boundary.'),
});

const AffectedRangeSchema = z.object({
  packageName: z
    .string()
    .describe(
      'Affected package name (may differ from queried name for umbrella advisories). Empty for source-only advisory ranges.',
    ),
  ecosystem: z
    .string()
    .describe('Affected package ecosystem. Empty for source-only advisory ranges.'),
  rangeType: z.string().describe('"SEMVER", "ECOSYSTEM", or "GIT".'),
  repo: z
    .string()
    .optional()
    .describe('Source repository URL for GIT ranges. Absent on version ranges.'),
  introduced: z
    .string()
    .optional()
    .describe('First affected version (convenience view — see events[]).'),
  fixed: z
    .string()
    .optional()
    .describe(
      'The last "fixed" event of this range (convenience view — a multi-interval range carries several; see events[]).',
    ),
  lastAffected: z
    .string()
    .optional()
    .describe(
      'Last affected version. Present when no fix exists (convenience view — see events[]).',
    ),
  events: z
    .array(RangeEventSchema.describe('One ordered range event.'))
    .optional()
    .describe(
      'Ordered event boundaries for this range — the loss-free view preserving multiple introduced/fixed pairs the scalar fields collapse.',
    ),
  versions: z
    .array(z.string().describe('An explicitly-listed affected version.'))
    .optional()
    .describe(
      'Explicit affected versions listed on this package entry. Absent or empty when affected versions are expressed only as ranges.',
    ),
});

const SeverityEntrySchema = z.object({
  type: z.string().describe('Severity type: "CVSS_V3", "CVSS_V4", "CVSS_V2", or "Ubuntu".'),
  score: z
    .string()
    .describe(
      'CVSS vector string (e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"), or the Ubuntu priority (e.g. "medium") for type "Ubuntu".',
    ),
});

const SeveritySourceSchema = z
  .object({
    type: z
      .enum(['database_specific', 'Ubuntu', 'CVSS_V3', 'CVSS_V4'])
      .describe(
        'Source kind: the database_specific.severity label, an Ubuntu priority, or a CVSS vector.',
      ),
    score: z
      .string()
      .describe(
        'The published value the label came from: the database_specific.severity text, the Ubuntu priority, or the CVSS vector.',
      ),
    computedScore: z
      .number()
      .optional()
      .describe(
        'CVSS score computed from the vector as published: a CVSS 4.0 vector over every metric group it carries (threat and environmental included), a CVSS 3.x vector with its temporal metrics. Present only for CVSS sources.',
      ),
  })
  .nullable()
  .describe('The severity entry severityLabel was derived from. Null exactly when the label is.');

/** Advisory summary fields shared by package and commit query projections. */
export const VulnOutputSchema = z.object({
  id: z
    .string()
    .describe(
      'OSV vulnerability ID (e.g. "GHSA-29mw-wpgm-hmr9", "PYSEC-2024-1"). Pass to osv_get_vulnerability to retrieve the full advisory record.',
    ),
  summary: z.string().describe('One-line vulnerability description.'),
  aliases: z
    .array(z.string().describe('A CVE ID or other alias.'))
    .describe(
      'Alternative IDs — typically CVE IDs (e.g. ["CVE-2020-28500"]). Accepted by nist-nvd-mcp-server for CVSS scores and CISA KEV status.',
    ),
  upstream: UpstreamIds,
  severity: z
    .array(SeverityEntrySchema.describe('One record-level severity entry.'))
    .describe(
      'Record-level severity entries (CVSS vectors, Ubuntu priorities). Empty for advisories not yet scored and for advisories that score each affected package separately — severitySource then carries the queried package entry used.',
    ),
  severityLabel: z
    .string()
    .nullable()
    .describe(
      'Severity label ("LOW", "MODERATE", "HIGH", "CRITICAL") from the first source that yields one: database_specific.severity, an Ubuntu priority, then the highest CVSS v3/v4 score (0.1–3.9 LOW, 4.0–6.9 MODERATE, 7.0–8.9 HIGH, 9.0–10.0 CRITICAL). Uses the queried package\'s affected-level severity entries when the record-level list is empty. Null when no source yields a label.',
    ),
  severitySource: SeveritySourceSchema,
  fixedVersions: z
    .array(z.string().describe('A version that fixes the vulnerability for the queried package.'))
    .describe(
      "Every fixed version the advisory lists for the queried package, in record order. A multi-interval range contributes one per interval (typically one per release line); affectedRanges shows which interval each one closes. Excludes other packages' fixes and GIT commits. Empty when the advisory lists no fix for this package.",
    ),
  affectedRanges: z
    .array(AffectedRangeSchema.describe('One affected version range.'))
    .describe('Version ranges affected by this vulnerability.'),
  cweIds: z
    .array(z.string().describe('A CWE ID string.'))
    .describe(
      'CWE weakness IDs (e.g. ["CWE-79", "CWE-94"]). Populated on GHSA-sourced records; empty otherwise.',
    ),
  published: z.string().describe('ISO 8601 timestamp when the advisory was published.'),
  modified: z.string().describe('ISO 8601 timestamp of last modification.'),
});

const PackageAdvisorySchema = VulnOutputSchema.extend({
  aliases: VulnOutputSchema.shape.aliases.describe(
    'Alternative IDs — typically CVE IDs (e.g. ["CVE-2020-28500"]). CISA KEV matches are surfaced inline in knownExploited; pass CVE IDs to nist-nvd-mcp-server for CVSS scores and full NVD metadata.',
  ),
  informational: z
    .string()
    .optional()
    .describe(
      'RustSec informational kind ("unmaintained", "unsound" or "notice") when every affected entry for the queried package publishes the same database_specific.informational value. Marks a warning rather than an ordinary vulnerability; an unmaintained crate is replaced rather than upgraded. Absent on ordinary vulnerabilities and on advisories from other databases, including a GHSA advisory for the same notice.',
    ),
  knownExploited: KnownExploitedField,
  sameAs: z
    .array(z.string().describe('ID of an advisory for the same vulnerability.'))
    .optional()
    .describe(
      'IDs of the other advisories in this result for the same vulnerability, in result order: they share an ID or alias with this advisory, directly or through other advisories in the result. upstream and related IDs never join. Absent when no other advisory in the result shares one. A result continued with nextCursor groups only its own advisories. Never set on a page.advisoryId retrieval, which has no result to group.',
    ),
});

const PackageFullOutput = z.object({
  nextCursor: NextCursor,
  continuationExhausted: ContinuationExhausted,
  vulns: z
    .array(PackageAdvisorySchema.describe('One vulnerability record.'))
    .describe(
      'Matching advisories. Only a complete initial exact lookup with verified ecosystem suffix, available source resolution and version ordering, release.status !== "not_found", and no unverifiedGitTag flag can clear a pin. An empty terminal resume confirms exhaustion of the continuation.',
    ),
  truncated: z
    .boolean()
    .describe(
      'True when the page cap or operation deadline interrupted OSV matching. Use nextCursor to continue.',
    ),
  knownExploitedCatalogUnavailable: KnownExploitedCatalogUnavailableField,
  release: ReleaseVerificationSchema.optional(),
  queryMeta: z
    .object({
      package: z.string().describe('Queried package name.'),
      ecosystem: z.string().describe('Queried ecosystem.'),
      version: z.string().nullable().describe('Queried version, or null for all_versions: true.'),
      purl: z.string().optional().describe('Original PURL when used instead of the package tuple.'),
      sourceNames: z
        .array(z.string())
        .optional()
        .describe('Source package targets for a release-qualified Ubuntu input.'),
      sourceResolutionUnavailable: z
        .literal(true)
        .optional()
        .describe('The Ubuntu mapping was unavailable and only the supplied name was queried.'),
      unverifiedEcosystemSuffix: UnverifiedEcosystemSuffixField,
      unverifiedGitTag: UnverifiedGitTagField,
      versionOrderingUnavailable: VersionOrderingUnavailableField,
      vulnCount: z
        .number()
        .describe(
          'Number of advisories found, counting advisories for one vulnerability separately.',
        ),
      distinctVulnCount: z
        .number()
        .describe(
          'Number of distinct vulnerabilities among vulns: advisories joined through sameAs count once. Covers only the advisories in this reply, so advisories for one vulnerability split across nextCursor segments count once in each, and segment values do not add up.',
        ),
    })
    .describe(
      'Effective package coordinates after normalization, with the original PURL when supplied.',
    ),
});
const PackageOutput = PackageFullOutput.partial().extend(RetrievalOutput.shape);
const PackageCoordinates = PackageTupleInput.omit({ version: true });
const ALL_VERSIONS_NOTICE =
  'Advisories across versions cannot establish whether an installed version is affected. Query an exact version to check exposure. A missing ID does not establish withdrawal. Check withdrawn with osv_get_vulnerability.';
const SOURCE_RESOLUTION_UNAVAILABLE =
  'Ubuntu source resolution was unavailable. Only the supplied name was checked, so an empty result is inconclusive.';

function renderPackage(
  result: z.infer<typeof PackageOutput>,
): Array<{ type: 'text'; text: string }> {
  const retrieval = renderRetrieval(result, (path) =>
    /^(?:\/queryMeta\/(?:package|ecosystem|version|purl)|\/(?:notice|effectiveQuery))$/.test(path),
  );
  if (result.nextCursor !== undefined) retrieval.unshift(cursorBlock(result.nextCursor));
  if (result.truncated && result.vulns === undefined)
    retrieval.unshift({ type: 'text', text: 'truncated: true' });
  if (result.continuationExhausted)
    retrieval.unshift({ type: 'text', text: CONTINUATION_EXHAUSTED_NOTICE });
  if (result.vulns === undefined || result.queryMeta === undefined) {
    if (result.knownExploitedCatalogUnavailable)
      retrieval.unshift({ type: 'text', text: KNOWN_EXPLOITED_CATALOG_UNAVAILABLE });
    return retrieval;
  }
  const lines: string[] = [];
  const { queryMeta } = result;
  const version = queryMeta.version === null ? 'all versions' : callerCode(queryMeta.version);
  lines.push(
    `**Package:** ${callerCode(queryMeta.package)} @ ${version} (${escapeMarkdownInline(queryMeta.ecosystem)}) — ${queryMeta.vulnCount} vuln(s)\n`,
  );
  lines.push(`**Distinct vulnerabilities:** ${queryMeta.distinctVulnCount}`);
  if (queryMeta.purl !== undefined) lines.push(`**PURL:** ${escapeMarkdownInline(queryMeta.purl)}`);
  if (queryMeta.sourceNames !== undefined) {
    lines.push(
      `**Ubuntu source names:** ${queryMeta.sourceNames.map(escapeAdvisoryInline).join(', ')}`,
    );
  }
  if (queryMeta.sourceResolutionUnavailable) lines.push(SOURCE_RESOLUTION_UNAVAILABLE);
  if (queryMeta.unverifiedEcosystemSuffix) lines.push(UNVERIFIED_ECOSYSTEM_SUFFIX);
  if (queryMeta.unverifiedGitTag) lines.push(UNVERIFIED_GIT_TAG);
  if (queryMeta.versionOrderingUnavailable) lines.push(VERSION_ORDERING_UNAVAILABLE);
  if (result.knownExploitedCatalogUnavailable) lines.push(KNOWN_EXPLOITED_CATALOG_UNAVAILABLE);
  if (result.release !== undefined) {
    lines.push(`**Release:** ${formatReleaseDetails(result.release)}`);
    if (result.release.status === 'not_found') lines.push(RELEASE_NOT_FOUND);
  }

  if (result.vulns.length === 0) {
    if (
      !result.continuationExhausted &&
      (result.truncated ||
        (queryMeta.version !== null && !isInconclusive({ ...queryMeta, release: result.release })))
    )
      lines.push(
        result.truncated
          ? '⚠️ **Results truncated** — additional OSV pages remain. Continue with nextCursor.'
          : '✅ No known vulnerabilities found.',
      );
    return [{ type: 'text', text: lines.join('\n') }, ...retrieval];
  }

  lines.push(`**Vulnerabilities found: ${result.vulns.length}**\n`);
  if (result.truncated) {
    lines.push('⚠️ **Results truncated** — more OSV pages remain. Continue with nextCursor.\n');
  }

  // Every OSV-sourced string passes through the render escape; queryMeta echoes caller input.
  const esc = escapeAdvisoryInline;
  const list = (values: string[]) => values.map(esc).join(', ');
  for (const vuln of result.vulns) {
    lines.push(`## ${esc(vuln.id)}`);
    if (vuln.aliases.length > 0) {
      lines.push(`**Aliases:** ${vuln.aliases.map((a) => `\`${esc(a)}\``).join(', ')}`);
    }
    if (vuln.upstream !== undefined) {
      lines.push(renderAdvisoryIds('Upstream', vuln.upstream));
    }
    if (vuln.sameAs !== undefined) lines.push(renderAdvisoryIds('Same as', vuln.sameAs));
    if (vuln.informational !== undefined)
      lines.push(`**Informational:** ${esc(vuln.informational)}`);
    if (vuln.knownExploited !== undefined)
      lines.push(`**Known exploited (CISA KEV):** ${formatKnownExploited(vuln.knownExploited)}`);
    const source = vuln.severitySource;
    const basis = source
      ? ` (from ${esc(source.type)} \`${esc(source.score)}\`${source.computedScore !== undefined ? `, computed score ${source.computedScore}` : ''})`
      : '';
    lines.push(`**Severity:** ${esc(vuln.severityLabel ?? 'N/A')}${basis}`);
    for (const s of vuln.severity) {
      lines.push(`- ${esc(s.type)}: \`${esc(s.score)}\``);
    }
    if (vuln.summary) {
      lines.push(`**Summary:**\n<advisory_summary>\n${esc(vuln.summary)}\n</advisory_summary>`);
    }
    lines.push(
      vuln.fixedVersions.length > 0
        ? `**Fix:** Fixed in ${list(vuln.fixedVersions)}`
        : '**Fix:** No fixed version listed for this package — see affected ranges.',
    );
    if (vuln.affectedRanges.length > 0) {
      lines.push('**Affected ranges:**');
      for (const r of vuln.affectedRanges) {
        const intro = r.introduced !== undefined ? `introduced: ${esc(r.introduced)}` : '';
        const fix = r.fixed !== undefined ? `fixed: ${esc(r.fixed)}` : '';
        const last = r.lastAffected !== undefined ? `last_affected: ${esc(r.lastAffected)}` : '';
        const scalar = [intro, fix, last].filter(Boolean).join(', ');
        const repoStr = r.repo ? ` repo: ${esc(r.repo)}` : '';
        const pkgLabel = r.packageName
          ? `\`${esc(r.packageName)}\` (${esc(r.ecosystem)})`
          : '_source range_';
        lines.push(`- ${pkgLabel} [${esc(r.rangeType)}]${repoStr}: ${scalar || 'no events'}`);
        if (r.events && r.events.length > 0) {
          lines.push(
            `  - events: ${r.events.map((e) => `${esc(e.type)}=${esc(e.value)}`).join(' → ')}`,
          );
        }
        if (r.versions && r.versions.length > 0) {
          lines.push(`  - versions: ${list(r.versions)}`);
        }
      }
    }
    if (vuln.cweIds.length > 0) {
      lines.push(`**CWE:** ${list(vuln.cweIds)}`);
    }
    lines.push(`**Published:** ${esc(vuln.published)} | **Modified:** ${esc(vuln.modified)}`);
    lines.push('');
  }

  return [{ type: 'text', text: lines.join('\n') }, ...retrieval];
}

const PackagePageInput = PageInput.extend({
  advisoryId: z
    .string()
    .max(1024)
    .trim()
    .optional()
    .describe(
      'ID from this query’s advisory list. Retain this ID when continuing its fields with fixes and severity for the original package.',
    ),
})
  .strict()
  .optional()
  .describe(
    'Repeat the original input with page: overflow.page first; later select path, offset: page.nextOffset and revision: page.revision. Retain advisoryId when set.',
  );

export const osvQueryPackage = tool('osv_query_package', {
  description:
    'Query an exact version by {name, ecosystem, version} or {purl, version?} with one embedded or separate version. To monitor advisories across versions, set all_versions: true and omit both versions. Ubuntu, Debian and Alpine then require a release in the ecosystem suffix or PURL distro. Package-wide results cannot establish installed-version exposure. Check withdrawn on missing IDs with osv_get_vulnerability. pkg:github/<owner>/<repo> PURLs query both GIT (https://github.com/<owner>/<repo>, dual-case on mixed-case paths) and GitHub Actions (<owner>/<repo>, dual-case on mixed-case names, versionless with local SemVer matching in exact mode), deduplicating by ID and scoping fixes and severity across both; plain GIT tuples stay GIT-only (for a GitHub Action, pass pkg:github or ecosystem "GitHub Actions"). Mixed-case GIT URLs query both preserved-path and lowercased spellings (scheme, host, and trailing .GIT normalize automatically), and full 40/64-hex Git commit hashes are refused on GIT and pkg:github lookups (osv_query_commit matches GIT commit ranges only, missing version-range-only GitHub Actions advisories; for Actions, pass the resolved x.y.z tag or GitHub Actions with all_versions: true). Ubuntu binary names resolve to source packages for release-qualified Ubuntu ecosystems (tuples and Ubuntu PURLs with a numeric, codename, or variant-stream distro qualifier, including Canonical slash-form qualifiers such as esm-infra/xenial or fips-updates/jammy with literal / or %2F), including early releases such as Ubuntu:6.06:LTS, Pro, LTS, and named variants such as Ubuntu:Pro:FIPS-updates:22.04:LTS. Plain Ubuntu:Pro:<release>[:LTS] lookups (including trusty/esm, esm-infra/*, esm-infra-legacy/*, esm-apps/*, and esm-apps-legacy/* PURLs) query OSV with Ubuntu:<MM.YY> so one lookup returns both Pro and base-release advisories (preserving Ubuntu:Pro in queryMeta and scoping fixes and severity across both), while named variants stay on exact variant keys. Both Ubuntu:Pro and recognized named variant suffixes complete :LTS for LTS releases and are verified per release against populated OSV streams; syntactically valid unverified variants or unpopulated Pro or variant-release streams still query OSV but mark coverage inconclusive. pkg:golang/ #subpath PURLs query both the Go module path and the subpath in Go (merging by ID and scoping fixes and severity across both while echoing the subpath and original purl; bare Go tuples stay exact single-target lookups). Returns all matching OSV advisories with severity (CVSS vectors), CVE aliases, inline CISA Known Exploited Vulnerabilities matches (knownExploited across id, aliases, and upstream; absence from CISA KEV does not mean unexploited; knownExploitedCatalogUnavailable is set without failing OSV results if the catalog could not be loaded), affected version ranges, and the fixed versions listed for the queried package. On complete initial exact lookups with zero advisories in bare npm, PyPI, Maven, Go (excluding stdlib/toolchain; pkg:golang/ #subpath PURLs verify the Go module path), crates.io, NuGet, or RubyGems (platform-specific RubyGems absent from deps.dev fall back to RubyGems.org v2 ?platform=), also checks deps.dev and returns release (status, publishedAt, deprecated, deprecatedReason); release.status "not_found" marks the lookup inconclusive rather than clean. On complete initial exact GIT and pkg:github lookups with zero advisories, sets queryMeta.unverifiedGitTag (and queryMeta.versionOrderingUnavailable when a non-SemVer Action pin cannot be compared with a range advisory) because OSV returns empty identically for unaffected tags, unknown tags, and unindexed repos, marking coverage inconclusive rather than clean. Find canonical ecosystem names and the Alpine release format in osv_list_ecosystems. Known base names are case-insensitive. Recognized tuple suffix aliases resolve to their release or variant, such as Ubuntu:jammy to Ubuntu:22.04:LTS. Bases such as npm, PyPI, and crates.io take no suffix. For overflow, repeat the original input with page: overflow.page. Continue the same path with offset: page.nextOffset and revision: page.revision until nextOffset is null. Retrieve each entries[].deferred.path separately at offset zero without a revision. Do not pass the output page object as input. Set page.advisoryId to an announced ID to fetch its fields with fixes and severity for the queried package; retain advisoryId on subsequent pages. Pages are fresh lookups; restart a changed node without a revision. Transmission overflow and upstream truncated are separate; neither confirms clean.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },

  input: z
    .object({
      ...PackageTupleInput.partial().shape,
      purl: PackagePurlInput.shape.purl
        .optional()
        .describe(
          'PURL alternative to name and ecosystem. Supply one embedded or separate version unless all_versions is true.',
        ),
      all_versions: z
        .boolean()
        .optional()
        .describe(
          'Set true to monitor advisories across versions. Omit embedded and separate versions. Defaults to false for exact checks.',
        ),
      page: PackagePageInput,
      cursor: CursorInput,
    })
    .superRefine((input, ctx) => {
      if (input.all_versions && input.version !== undefined)
        ctx.addIssue({
          code: 'custom',
          path: ['version'],
          message: 'Omit version with all_versions: true, or omit all_versions to check a pin.',
        });
      if (input.purl !== undefined) {
        if (input.name !== undefined || input.ecosystem !== undefined)
          ctx.addIssue({
            code: 'custom',
            path: ['purl'],
            message: 'Provide purl or name/ecosystem, never both.',
          });
      } else {
        for (const field of ['name', 'ecosystem'] as const)
          if (input[field] === undefined)
            ctx.addIssue({
              code: 'custom',
              path: [field],
              message: `Provide ${field} for a tuple query, or use purl.`,
            });
        if (!input.all_versions && input.version === undefined)
          ctx.addIssue({
            code: 'custom',
            path: ['version'],
            message:
              'Provide version for a tuple query, use purl, or set all_versions: true to monitor the package.',
          });
      }
    }),
  inputAliases: { package: 'name', package_name: 'name' },

  output: PackageOutput,

  enrichment: {
    notice: z
      .string()
      .optional()
      .describe(
        'Scope of package-wide results, an Ubuntu coverage warning, or the status of an empty exact query.',
      ),
    effectiveQuery: z
      .string()
      .optional()
      .describe(
        'The package@version (ecosystem) tuple as queried, echoed for content-only clients.',
      ),
  },

  errors: [
    {
      reason: 'invalid_cursor',
      code: JsonRpcErrorCode.ValidationError,
      when: 'The cursor is malformed, belongs to another query, or was rejected by OSV.',
      recovery:
        'Use the unchanged nextCursor with the same effective package query, or omit cursor to start over.',
      thrownBy: 'service',
    },
    {
      reason: 'invalid_version',
      code: JsonRpcErrorCode.ValidationError,
      when: 'The version is a constraint, a full Git commit hash on a GIT lookup, or is not a valid exact version for its ecosystem.',
      recovery:
        'Pass the exact resolved version from the lockfile, such as 4.17.20, not a range or constraint.',
      thrownBy: 'service',
    },
    {
      reason: 'invalid_purl',
      code: JsonRpcErrorCode.ValidationError,
      when: 'The PURL is malformed.',
      recovery:
        'Provide a valid pkg:type/name URL. Include one embedded or separate version unless all_versions is true.',
      thrownBy: 'service',
    },
    {
      reason: 'unsupported_purl',
      code: JsonRpcErrorCode.ValidationError,
      when: 'OSV does not support this PURL type or namespace.',
      recovery:
        'Use a supported PURL or provide name and ecosystem. Include a version unless all_versions is true.',
      thrownBy: 'service',
    },
    {
      reason: 'invalid_purl_version',
      code: JsonRpcErrorCode.ValidationError,
      when: 'An exact PURL query lacks a single pin, or a package-wide PURL embeds one.',
      recovery:
        'Supply exactly one version, embedded in the PURL or as the separate version field. For all_versions: true, omit both.',
      thrownBy: 'service',
    },
    {
      reason: 'release_required',
      code: JsonRpcErrorCode.ValidationError,
      when: 'An all_versions query names Ubuntu or Debian without a release.',
      recovery:
        'Specify a release in the tuple ecosystem (Ubuntu:22.04 or Debian:12) or PURL distro qualifier.',
      thrownBy: 'service',
    },
    {
      reason: 'invalid_purl_query',
      code: JsonRpcErrorCode.ValidationError,
      when: 'OSV rejected the PURL query.',
      recovery: 'Check the PURL and its version against OSV supported identifiers, or use a tuple.',
    },
    {
      reason: 'invalid_page_path',
      code: JsonRpcErrorCode.ValidationError,
      when: 'The pointer is unknown or cannot fit a bounded page.',
      recovery: 'Use an announced pointer or an available parent field and retry.',
      thrownBy: 'service',
    },
    {
      reason: 'stale_page_revision',
      code: JsonRpcErrorCode.ValidationError,
      when: 'The re-fetched node changed during a continuation (offset > 0) after its revision was announced; a mismatched revision at offset 0 is ignored.',
      recovery: 'Restart this node at offset zero without a revision.',
      thrownBy: 'service',
    },
    {
      reason: 'advisory_not_found',
      code: JsonRpcErrorCode.NotFound,
      when: 'The selected advisory no longer exists.',
      recovery: 'Refresh the original package query and select an announced advisory ID.',
    },
    {
      reason: 'invalid_ecosystem',
      code: JsonRpcErrorCode.ValidationError,
      when: 'The ecosystem identifier is not recognized by OSV, or carries a suffix its base does not take.',
      recovery: INVALID_ECOSYSTEM_RECOVERY,
    },
    {
      reason: 'invalid_ecosystem_suffix',
      code: JsonRpcErrorCode.ValidationError,
      when: 'A recognized tuple suffix or explicit Ubuntu PURL distro qualifier does not name a single release or variant.',
      recovery: 'Use one of the exact release or variant spellings named in the error.',
      thrownBy: 'service',
    },
    {
      reason: 'alpine_release_required',
      code: JsonRpcErrorCode.ValidationError,
      when: 'An Alpine tuple or PURL names no release branch: the tuple ecosystem is bare Alpine, or its suffix or the PURL distro qualifier names no major.minor release.',
      recovery: 'Retry with a release-qualified ecosystem such as Alpine:v3.17.',
      thrownBy: 'service',
    },
    {
      reason: 'invalid_debian_distro',
      code: JsonRpcErrorCode.ValidationError,
      when: 'A Debian PURL distro qualifier or tuple suffix names no single Debian release, point release, or codename.',
      recovery:
        'Use a Debian release, point release, or codename such as 12, 12.4, or bookworm, or a tuple with an ecosystem such as Debian:12.',
      thrownBy: 'service',
    },
    {
      reason: 'invalid_maven_name',
      code: JsonRpcErrorCode.ValidationError,
      when: 'A Maven or Gradle package coordinate is missing its group or artifact, or is ambiguous.',
      recovery: 'Use a tuple name formatted as groupId:artifactId.',
      thrownBy: 'service',
    },
  ],

  async handler(request, ctx) {
    const input = resolvePackage(
      request.purl !== undefined
        ? { purl: request.purl, version: request.all_versions ? null : request.version }
        : request.all_versions
          ? { ...PackageCoordinates.parse(request), version: null }
          : PackageTupleInput.parse(request),
    );
    ctx.log.info('OSV query', {
      name: input.name,
      ecosystem: input.ecosystem,
      version: input.version,
    });
    const service = getOsvApiService();
    if (request.page?.advisoryId) {
      const { advisory, sourceResolutionUnavailable, knownExploitedCatalogUnavailable } =
        await service.getPackageVulnerability(request.page.advisoryId, input, ctx, request.cursor);
      if (!advisory) throw ctx.fail('advisory_not_found');
      assertAdvisoryKnownExploitedAvailable(request.page.path, knownExploitedCatalogUnavailable);
      const notice = scopeNotice(
        input.version,
        sourceResolutionUnavailable,
        input.unverifiedEcosystemSuffix,
      );
      if (notice) ctx.enrich.notice(notice);
      return pageNode(
        projectAdvisory(advisory),
        request.page,
        measurePackage(notice ? { notice } : {}),
        knownExploitedCatalogUnavailable ? { knownExploitedCatalogUnavailable: true as const } : {},
      );
    }
    const result = await service.queryPackage(
      input.name,
      input.ecosystem,
      input.version,
      ctx,
      input,
      request.cursor,
    );

    if (result.invalid) {
      if (input.purl !== undefined) {
        if (input.version === null) {
          throw ctx.fail('invalid_purl_query', result.message, {
            recovery: {
              hint: 'Check the versionless PURL or use a name and ecosystem tuple. Keep all_versions: true.',
            },
          });
        }
        throw ctx.fail('invalid_purl_query', result.message);
      }
      throw ctx.fail('invalid_ecosystem', invalidEcosystemMessage(input.ecosystem));
    }

    ctx.log.info('OSV query complete', {
      vulnCount: result.vulns.length,
      truncated: result.truncated,
    });

    const completeInitialEmpty =
      request.cursor === undefined && !result.truncated && result.vulns.length === 0;
    const release =
      completeInitialEmpty && input.version !== null
        ? await getDepsDevService().verifyRelease(
            toDepsDevTarget({ ...input, version: input.version }),
            ctx,
          )
        : undefined;

    const enrichment: { notice?: string; effectiveQuery?: string } = {};
    const exhausted =
      request.cursor !== undefined && !result.truncated && result.vulns.length === 0;
    const unverifiedGitTag =
      completeInitialEmpty && input.version !== null && input.ecosystem === 'GIT'
        ? (true as const)
        : undefined;
    const coverage = {
      ...result,
      ...(release === undefined ? {} : { release }),
      ...(unverifiedGitTag === undefined ? {} : { unverifiedGitTag }),
    };
    if (input.version === null) {
      enrichment.notice = scopeNotice(
        null,
        result.sourceResolutionUnavailable,
        result.unverifiedEcosystemSuffix,
      );
      ctx.enrich.notice(enrichment.notice);
    } else if (result.vulns.length === 0 && !exhausted && !isInconclusive(coverage)) {
      // A truncated or inconclusive empty page is NOT a clean result — never emit the false-clean notice.
      const query = `${input.name}@${input.version} (${input.ecosystem})`;
      enrichment.notice = result.truncated
        ? `Results for ${query} are INCOMPLETE. More OSV pages remain. Continue with nextCursor.`
        : `No known vulnerabilities for ${query}.`;
      enrichment.effectiveQuery = query;
    }

    // Grouped over the whole result, so a /vulns field page carries the same sameAs values.
    const groups = aliasGroups(result.vulns);
    const full = {
      vulns: result.vulns.map((v, index) => projectAdvisory(v, groups.sameAs[index])),
      truncated: result.truncated,
      ...(result.nextCursor === undefined ? {} : { nextCursor: result.nextCursor }),
      ...(exhausted ? { continuationExhausted: true as const } : {}),
      ...(result.knownExploitedCatalogUnavailable
        ? { knownExploitedCatalogUnavailable: true as const }
        : {}),
      ...(release === undefined ? {} : { release }),
      queryMeta: {
        package: input.name,
        ecosystem: input.ecosystem,
        version: input.version,
        ...(input.purl === undefined ? {} : { purl: input.purl }),
        ...(result.sourceNames === undefined ? {} : { sourceNames: result.sourceNames }),
        ...(result.sourceResolutionUnavailable
          ? { sourceResolutionUnavailable: true as const }
          : {}),
        ...(result.unverifiedEcosystemSuffix ? { unverifiedEcosystemSuffix: true as const } : {}),
        ...(unverifiedGitTag ? { unverifiedGitTag } : {}),
        ...(result.versionOrderingUnavailable ? { versionOrderingUnavailable: true as const } : {}),
        vulnCount: result.vulns.length,
        distinctVulnCount: groups.distinctCount,
      },
    };
    const retained = {
      ...(result.nextCursor === undefined
        ? exhausted
          ? { continuationExhausted: true as const }
          : {}
        : { nextCursor: result.nextCursor, truncated: true }),
      ...(result.knownExploitedCatalogUnavailable
        ? { knownExploitedCatalogUnavailable: true as const }
        : {}),
    };
    const source = input.version === null ? full : { ...full, ...enrichment };
    if (request.page) {
      assertVulnsKnownExploitedAvailable(
        request.page.path,
        full.vulns,
        result.knownExploitedCatalogUnavailable,
      );
      return pageNode(
        source,
        request.page,
        measurePackage(input.version === null ? enrichment : {}),
        retained,
      );
    }
    const shaped = boundResponse(
      full,
      measurePackage(enrichment),
      {
        vulns: full.vulns.map((v) => ({
          id: v.id,
          aliases: v.aliases,
          severityLabel: v.severityLabel,
          fixedVersions: v.fixedVersions,
          ...(v.informational === undefined ? {} : { informational: v.informational }),
          ...(v.knownExploited === undefined ? {} : { knownExploited: v.knownExploited }),
          ...(v.upstream === undefined ? {} : { upstream: v.upstream }),
        })),
        advisoryListComplete: true,
        truncated: full.truncated,
        ...(full.release === undefined ? {} : { release: full.release }),
        queryMeta: full.queryMeta,
      },
      retained,
      source,
    );
    if (input.version !== null && !('overflow' in shaped)) {
      if (enrichment.notice !== undefined) ctx.enrich.notice(enrichment.notice);
      if (enrichment.effectiveQuery !== undefined) ctx.enrich.echo(enrichment.effectiveQuery);
    }
    return shaped;
  },

  format: renderPackage,
  enrichmentTrailer: { notice: { render: renderCallerNotice } },
});

function scopeNotice(
  version: string | null,
  sourceResolutionUnavailable?: true,
  unverifiedEcosystemSuffix?: true,
) {
  const parts: string[] = [];
  if (version === null) parts.push(ALL_VERSIONS_NOTICE);
  if (sourceResolutionUnavailable) parts.push(SOURCE_RESOLUTION_UNAVAILABLE);
  if (unverifiedEcosystemSuffix) parts.push(UNVERIFIED_ECOSYSTEM_SUFFIX);
  return parts.join(' ');
}

function measurePackage(enrichment: { notice?: string; effectiveQuery?: string }) {
  return wireMeasure((v) => renderPackage(PackageOutput.parse(v)), enrichment, renderCallerNotice);
}
