/**
 * @fileoverview Tool for batch vulnerability queries across multiple packages via OSV.dev.
 * Uses native positional batch preflight and deduplicated advisory enrichment for CVE aliases.
 * @module mcp-server/tools/definitions/osv-query-batch
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import {
  JsonRpcErrorCode,
  McpError,
  serviceUnavailable,
  validationError,
} from '@cyanheads/mcp-ts-core/errors';
import { createCounter, escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import {
  callerCode,
  escapeAdvisoryInline,
  renderAdvisoryIds,
} from '@/mcp-server/tools/render-escape.js';
import { toDepsDevTarget } from '@/services/deps-dev/deps-dev-normalizer.js';
import { getDepsDevService } from '@/services/deps-dev/deps-dev-service.js';
import {
  type BatchPageOperation,
  getOsvApiService,
  startQueryDeadline,
} from '@/services/osv-api/osv-api-service.js';
import type { PackageIdentifier } from '@/services/osv-api/package-identifier.js';
import { type AliasIdentity, aliasGroups } from '../alias-groups.js';
import { cursorBlock, NextCursor } from '../continuation-fields.js';
import {
  formatReleaseDetails,
  isInconclusive,
  RELEASE_NOT_FOUND,
  type ReleaseVerification,
  ReleaseVerificationSchema,
  UNVERIFIED_ECOSYSTEM_SUFFIX,
  UNVERIFIED_GIT_TAG,
  UnverifiedEcosystemSuffixField,
  UnverifiedGitTagField,
  VERSION_ORDERING_UNAVAILABLE,
  VersionOrderingUnavailableField,
} from '../inconclusive-result.js';
import {
  assertVulnsKnownExploitedAvailable,
  formatKnownExploited,
  KNOWN_EXPLOITED_CATALOG_UNAVAILABLE,
  KnownExploitedCatalogUnavailableField,
  KnownExploitedField,
} from '../known-exploited-fields.js';
import { PackagePurlInput, PackageTupleInput } from '../package-input.js';
import {
  boundResponse,
  nodeRevision,
  PageInput,
  pageRows,
  pageValue,
  type Retrieval,
  RetrievalOutput,
  renderRetrieval,
  resolvePointer,
  wireMeasure,
} from '../response-pages.js';
import { UpstreamIds } from '../upstream-ids.js';
import { VulnOutputSchema } from './osv-query-package.tool.js';

/** Severity ordering for worstSeverity derivation. */
const SEVERITY_RANK: Record<string, number> = {
  LOW: 1,
  MODERATE: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function worstSeverity(labels: Array<string | null | undefined>): string | null {
  let best: string | null = null;
  let bestRank = 0;
  for (const label of labels) {
    if (!label) continue;
    const rank = SEVERITY_RANK[label.toUpperCase()] ?? 0;
    if (rank > bestRank) {
      bestRank = rank;
      best = label;
    }
  }
  return best;
}

/** One row's distinct count, and its findings with their alias-equivalent findings in the row. */
function groupRowFindings<T extends AliasIdentity>(vulns: T[]) {
  const groups = aliasGroups(vulns);
  return {
    distinctVulnCount: groups.distinctCount,
    vulns: vulns.map((vuln, index) => {
      const sameAs = groups.sameAs[index];
      return sameAs === undefined ? vuln : { ...vuln, sameAs };
    }),
  };
}

const KNOWN_ROW_KEYS: ReadonlySet<string> = new Set(['name', 'ecosystem', 'version', 'purl']);

const PackageInputSchema = z
  .looseObject({
    ...PackageTupleInput.partial().shape,
    purl: PackagePurlInput.shape.purl
      .optional()
      .describe(
        'PURL alternative to name and ecosystem. Supply its version either here or separately, exactly once.',
      ),
  })
  .describe(
    'One package to audit: either a {name, ecosystem, version} tuple (release-qualified Ubuntu streams, including early releases, Pro, LTS, and named variants, resolve binary names to source packages) or a {purl, version?} identifier with exactly one version source.',
  );

/** Compress sorted ascending zero-based row indices into comma-separated indices and inclusive ranges. */
function formatIndexRanges(indices: readonly number[], separator: string): string {
  const ranges: string[] = [];
  for (let i = 0; i < indices.length; i++) {
    const start = indices[i];
    if (start === undefined) continue;
    let end = start;
    while (indices[i + 1] === end + 1) {
      end++;
      i++;
    }
    ranges.push(start === end ? String(start) : `${start}-${end}`);
  }
  return ranges.join(separator);
}

/**
 * Validate flattened batch rows so versionless tuples and `all_versions` never surface PURL
 * unrecognized-key errors, and range-compress affected rows at the `packages` root so recovery
 * text survives the framework's 1,024-character per-issue line cap.
 */
function validateBatchRows(
  rows: Array<z.infer<typeof PackageInputSchema>>,
  ctx: z.RefinementCtx,
): void {
  const missingVersionRows: number[] = [];
  const allVersionsRows: number[] = [];

  for (const [index, row] of rows.entries()) {
    const hasName = row.name !== undefined;
    const hasEcosystem = row.ecosystem !== undefined;
    const hasPurl = row.purl !== undefined;
    const hasVersion = row.version !== undefined;
    const hasAllVersions = Object.hasOwn(row, 'all_versions') && row.all_versions !== undefined;
    const wantsAllVersions = hasAllVersions && row.all_versions !== false;

    if (hasPurl) {
      if (hasName || hasEcosystem) {
        ctx.addIssue({
          code: 'custom',
          path: [index, 'purl'],
          message: 'Provide purl or name/ecosystem, never both.',
        });
      }
      if (hasAllVersions) allVersionsRows.push(index);
      const unknownKeys = Object.keys(row).filter(
        (key) => !KNOWN_ROW_KEYS.has(key) && key !== 'all_versions',
      );
      if (unknownKeys.length > 0) {
        ctx.addIssue({
          code: 'unrecognized_keys',
          keys: unknownKeys,
          path: [index],
          message:
            unknownKeys.length === 1
              ? `Unrecognized key: "${unknownKeys[0]}"`
              : `Unrecognized keys: ${unknownKeys.map((key) => `"${key}"`).join(', ')}`,
        });
      }
      continue;
    }

    if (hasName || hasEcosystem) {
      if (!hasName) {
        ctx.addIssue({
          code: 'custom',
          path: [index, 'name'],
          message: 'Provide name for a tuple query, or use purl.',
        });
      }
      if (!hasEcosystem) {
        ctx.addIssue({
          code: 'custom',
          path: [index, 'ecosystem'],
          message: 'Provide ecosystem for a tuple query, or use purl.',
        });
      }
      if (!hasVersion) {
        missingVersionRows.push(index);
      } else if (wantsAllVersions) {
        allVersionsRows.push(index);
      }
      continue;
    }

    ctx.addIssue({
      code: 'custom',
      path: [index],
      message: 'Provide a {name, ecosystem, version} tuple or a {purl, version?} identifier.',
    });
    if (wantsAllVersions) allVersionsRows.push(index);
  }

  if (missingVersionRows.length > 0) {
    const label = missingVersionRows.length === 1 ? 'row' : 'rows';
    ctx.addIssue({
      code: 'custom',
      path: [],
      message: `Provide the installed version, or use purl. osv_query_batch checks exact versions only; call osv_query_package with all_versions: true to list a package's advisories across versions. Missing version at ${label} ${formatIndexRanges(missingVersionRows, ', ')}.`,
    });
  }

  if (allVersionsRows.length > 0) {
    const label = allVersionsRows.length === 1 ? 'row' : 'rows';
    ctx.addIssue({
      code: 'custom',
      path: [],
      message: `osv_query_batch does not support all_versions; omit all_versions to check an exact version, or call osv_query_package with all_versions: true to list a package's advisories across versions. Unsupported all_versions at ${label} ${formatIndexRanges(allVersionsRows, ', ')}.`,
    });
  }
}

/** Strip legacy extra properties from validated tuple rows so parsed inputs and revisions match. */
function stripBatchRowExtras(rows: Array<z.infer<typeof PackageInputSchema>>) {
  return rows.map((row) =>
    row.purl !== undefined
      ? { purl: row.purl, ...(row.version === undefined ? {} : { version: row.version }) }
      : {
          ...(row.name === undefined ? {} : { name: row.name }),
          ...(row.ecosystem === undefined ? {} : { ecosystem: row.ecosystem }),
          ...(row.version === undefined ? {} : { version: row.version }),
        },
  );
}

const BATCH_PROCESS_LIMIT = 1000;
const BATCH_SUBMISSION_LIMIT = 5000;
const overCapBatches = createCounter(
  'osv.batch.over_cap',
  'Batch scans that processed only the supported prefix.',
);
const RowNextCursor = NextCursor.describe(
  'Resume this row through osv_query_package with its original identifier and this value as cursor.',
);

const BatchVulnSchema = z.object({
  id: z.string().describe('OSV vulnerability ID.'),
  summary: z.string().describe('One-line advisory description.'),
  aliases: z
    .array(z.string().describe('A CVE ID or other alias.'))
    .describe(
      'CVE IDs and other aliases. CISA KEV matches are surfaced inline in knownExploited; pass CVE IDs to nist-nvd-mcp-server for CVSS scores and full NVD metadata.',
    ),
  upstream: UpstreamIds,
  severityLabel: z
    .string()
    .nullable()
    .describe(
      'Severity label: "LOW", "MODERATE", "HIGH", "CRITICAL", or null. Same derivation as osv_query_package: database_specific.severity, then an Ubuntu priority, then the highest CVSS v3/v4 score, using this row\'s package-level severity entries when the record has none.',
    ),
  severitySource: VulnOutputSchema.shape.severitySource,
  informational: z
    .string()
    .optional()
    .describe(
      'RustSec informational kind ("unmaintained", "unsound" or "notice") when every affected entry for this row\'s package publishes the same database_specific.informational value. Marks a warning rather than an ordinary vulnerability; an unmaintained crate is replaced rather than upgraded. Absent on ordinary vulnerabilities and on advisories from other databases, including a GHSA advisory for the same notice.',
    ),
  knownExploited: KnownExploitedField,
  fixedVersions: z
    .array(z.string().describe('A version that fixes the vulnerability for this package.'))
    .describe(
      "Every fixed version the advisory lists for this row's package, in record order — one per affected interval, typically one per release line. Excludes other packages' fixes and GIT commits. Empty when the advisory lists no fix for this package.",
    ),
  sameAs: z
    .array(z.string().describe('ID of a finding for the same vulnerability.'))
    .optional()
    .describe(
      "IDs of this row's other findings for the same vulnerability, in finding order: they share an ID or alias with this finding, directly or through other findings in the row. upstream and related IDs never join. Absent when no other finding in the row shares one.",
    ),
});

const PerPackageResultSchema = z.object({
  name: z.string().describe('Effective package name when the identifier resolves.'),
  ecosystem: z.string().describe('Effective ecosystem when the identifier resolves.'),
  version: z.string().describe('Effective version when the identifier resolves.'),
  purl: z
    .string()
    .optional()
    .describe('Original PURL when supplied, including when the identifier cannot be resolved.'),
  sourceNames: z
    .array(z.string().describe('A name queried against the Ubuntu advisory index.'))
    .optional()
    .describe('Distinct source or fallback names queried for a release-qualified Ubuntu package.'),
  sourceResolutionUnavailable: z
    .literal(true)
    .optional()
    .describe(
      'Ubuntu source resolution was unavailable. A result without findings is inconclusive.',
    ),
  unverifiedEcosystemSuffix: UnverifiedEcosystemSuffixField,
  unverifiedGitTag: UnverifiedGitTagField,
  versionOrderingUnavailable: VersionOrderingUnavailableField,
  vulnerable: z.boolean().describe('True if any vulnerabilities were found. False on error.'),
  nextCursor: RowNextCursor,
  truncated: z
    .boolean()
    .describe(
      'True when upstream matching did not finish within the page cap or deadline. A truncated row with no vulnerabilities is not confirmed clean.',
    ),
  error: z
    .string()
    .nullable()
    .describe('Per-package error message (e.g. invalid ecosystem). Null on success.'),
  vulnCount: z
    .number()
    .describe(
      'Number of findings, counting findings for one vulnerability separately. 0 when not vulnerable or on error.',
    ),
  distinctVulnCount: z
    .number()
    .describe(
      "Number of distinct vulnerabilities among vulns: findings joined through sameAs count once. 0 when not vulnerable or on error. Covers only this row's findings; findings resumed with nextCursor are grouped separately, so the counts do not add up.",
    ),
  vulns: z
    .array(BatchVulnSchema.describe('One vulnerability found for this package.'))
    .describe('Vulnerabilities found. Empty array when clean or on error.'),
  release: ReleaseVerificationSchema.optional(),
});

/**
 * Row fields a failed lookup still answers: the caller's identifier, the Ubuntu source
 * resolution that ran before the advisory lookup, whether an Ubuntu variant suffix is unverified,
 * whether the version can be ordered, and the failure itself.
 */
const FAILED_ROW_FIELDS: ReadonlySet<string> = new Set([
  'name',
  'ecosystem',
  'version',
  'purl',
  'sourceNames',
  'sourceResolutionUnavailable',
  'unverifiedEcosystemSuffix',
  'versionOrderingUnavailable',
  'error',
] satisfies Array<keyof z.infer<typeof PerPackageResultSchema>>);

/**
 * True when a row page path selects a field a failed lookup left unknown. Every other declared
 * row field is withheld, so a field added later defaults to the failure; an undeclared key keeps
 * its invalid_page_path. Field names carry no `~` or `/`, so the raw first token suffices.
 */
function withheldByFailure(path: string): boolean {
  if (path === '') return false;
  const end = path.indexOf('/', 1);
  const field = path.slice(1, end === -1 ? undefined : end);
  return Object.hasOwn(PerPackageResultSchema.shape, field) && !FAILED_ROW_FIELDS.has(field);
}

const BatchFullOutput = z.object({
  results: z
    .array(PerPackageResultSchema.describe('Result for one package.'))
    .describe('Per-package results, positionally matching the input array.'),
  summary: z
    .object({
      totalPackages: z.number().describe('Total packages queried.'),
      submittedPackages: z.number().describe('Number of packages in the original submission.'),
      unprocessedCount: z.number().describe('Submitted packages outside the processed prefix.'),
      nextInputOffset: z
        .number()
        .nullable()
        .describe(
          'Zero-based start of the unprocessed input, or null when all input was processed.',
        ),
      inputRemainder: z
        .string()
        .optional()
        .describe('Instructions to submit the unprocessed input separately.'),
      vulnerableCount: z.number().describe('Packages with at least one vulnerability.'),
      cleanCount: z
        .number()
        .describe(
          'Packages checked completely with no vulnerabilities, including Ubuntu source resolution, verified ecosystem suffix, version ordering, deps.dev (with RubyGems.org v2 fallback for platform-specific RubyGems) release verification when applicable, and excluding unverified GIT tag lookups.',
        ),
      truncatedCount: z
        .number()
        .describe(
          'Packages whose OSV results were truncated (may be incomplete). A truncated package with no findings is NOT counted as clean.',
        ),
      errorCount: z.number().describe('Packages that returned an error (e.g. invalid ecosystem).'),
      vulnerableRows: z
        .array(z.number().int().describe('Zero-based original input index.'))
        .describe('Ascending indices of vulnerable rows; may overlap truncatedRows.'),
      maliciousRows: z
        .array(z.number().int().describe('Zero-based original input index.'))
        .describe(
          'Ascending indices of vulnerable rows with at least one MAL- malicious-package finding (OpenSSF Malicious Packages); a subset of vulnerableRows, may overlap truncatedRows and inconclusive rows. An empty list does not clear truncated, errored, or inconclusive rows, and does not rule out malware: compromised releases recorded only under GHSA or PYSEC IDs do not appear here, so still read the advisory summaries of vulnerable rows.',
        ),
      knownExploitedRows: z
        .array(z.number().int().describe('Zero-based original input index.'))
        .describe(
          'Ascending indices of vulnerable rows with at least one finding matching the CISA Known Exploited Vulnerabilities catalog; a subset of vulnerableRows, may overlap truncatedRows and inconclusive rows. An empty list does not clear truncated, errored, or inconclusive rows, and absence from CISA KEV does not mean a vulnerability is unexploited.',
        ),
      informationalOnlyRows: z
        .array(z.number().int().describe('Zero-based original input index.'))
        .describe(
          'Ascending indices of vulnerable rows whose every finding carries informational and none starts with MAL-, checked completely: no upstream truncation, and Ubuntu source resolution, verified ecosystem suffix, and version ordering available when applicable. A subset of vulnerableRows; these rows still count in vulnerableCount.',
        ),
      errorRows: z
        .array(z.number().int().describe('Zero-based original input index.'))
        .describe('Ascending indices of errored rows; may overlap truncatedRows.'),
      truncatedRows: z
        .array(z.number().int().describe('Zero-based original input index.'))
        .describe(
          'Ascending indices of upstream-truncated rows, including vulnerable and errored rows.',
        ),
      sourceResolutionUnavailableRowRanges: z
        .string()
        .optional()
        .describe(
          'Zero-based original rows with unavailable Ubuntu source resolution, as comma-separated indices and inclusive ranges (e.g. 0,3-5). Retrieve details at /results/<index>.',
        ),
      unverifiedEcosystemSuffixRowRanges: z
        .string()
        .optional()
        .describe(
          'Zero-based original rows whose Ubuntu ecosystem suffix uses an unverified variant or variant-release stream (including unpopulated Ubuntu:Pro releases), in the same format. These rows are never counted clean. Retrieve details at /results/<index>.',
        ),
      unverifiedGitTagRowRanges: z
        .string()
        .optional()
        .describe(
          'Zero-based original rows whose complete 0-advisory GIT lookup could not verify the tag or repository, in the same format. These rows are never counted clean. Retrieve details at /results/<index>.',
        ),
      versionOrderingUnavailableRowRanges: z
        .string()
        .optional()
        .describe(
          'Zero-based original rows whose version could not be compared with an advisory range, in the same format. These rows are never counted clean. Retrieve details at /results/<index>.',
        ),
      releaseNotFoundRowRanges: z
        .string()
        .optional()
        .describe(
          "Zero-based original rows whose 0-advisory release was not found in deps.dev's public index (or RubyGems.org for platform-specific gems), in the same format. These rows are never counted clean. Retrieve details at /results/<index>.",
        ),
      deprecatedReleaseRowRanges: z
        .string()
        .optional()
        .describe(
          'Zero-based original rows whose 0-advisory release is marked deprecated, yanked, or retracted in deps.dev (or RubyGems.org for platform-specific gems), in the same format. Retrieve details at /results/<index>.',
        ),
      totalVulns: z
        .number()
        .describe(
          'Total vulnerability instances across all packages (may double-count shared advisories).',
        ),
      totalDistinctVulns: z
        .number()
        .describe(
          'Sum of the rows’ distinctVulnCount values; errored rows add 0. Like totalVulns, counts a vulnerability once per row that reports it.',
        ),
      worstSeverity: z
        .string()
        .nullable()
        .describe(
          'Highest severity label seen across all findings, or null if no severity data available. MAL- malicious-package records carry no severity, so inspect maliciousRows separately.',
        ),
      knownExploitedCatalogUnavailable: KnownExploitedCatalogUnavailableField,
    })
    .describe('Aggregate statistics across the full batch.'),
});
const BatchOutput = BatchFullOutput.partial().extend({
  ...RetrievalOutput.shape,
  nextCursor: RowNextCursor,
  knownExploitedCatalogUnavailable: KnownExploitedCatalogUnavailableField,
});

function isConfirmedClean(row: z.infer<typeof PerPackageResultSchema>): boolean {
  return !row.vulnerable && row.error === null && !row.truncated && !isInconclusive(row);
}

/** A processed row with at least one OpenSSF Malicious Packages (`MAL-`) finding. */
function isMaliciousRow(row: z.infer<typeof PerPackageResultSchema>): boolean {
  return row.error === null && row.vulns.some((vuln) => vuln.id.startsWith('MAL-'));
}

/** A processed row with at least one CISA KEV finding. */
function isKnownExploitedRow(row: z.infer<typeof PerPackageResultSchema>): boolean {
  return (
    row.error === null &&
    row.vulns.some((vuln) => vuln.knownExploited !== undefined && vuln.knownExploited.length > 0)
  );
}

/** A complete vulnerable row whose every finding is a RustSec informational advisory. */
function isInformationalOnly(row: z.infer<typeof PerPackageResultSchema>): boolean {
  return (
    row.vulnerable &&
    row.error === null &&
    !row.truncated &&
    !isInconclusive(row) &&
    row.vulns.every((vuln) => vuln.informational !== undefined && !vuln.id.startsWith('MAL-'))
  );
}

/** Zero-based rows matching `predicate`, as comma-separated indices and inclusive ranges. */
function rowRanges(
  rows: Array<z.infer<typeof PerPackageResultSchema>>,
  predicate: (row: z.infer<typeof PerPackageResultSchema>) => boolean,
): string | undefined {
  const indices: number[] = [];
  for (const [index, row] of rows.entries()) {
    if (predicate(row)) indices.push(index);
  }
  return indices.length === 0 ? undefined : formatIndexRanges(indices, ',');
}

function renderBatch(result: z.infer<typeof BatchOutput>): Array<{ type: 'text'; text: string }> {
  const retrieval = renderRetrieval(result, (path) =>
    /^\/results\/\d+\/(name|ecosystem|version|purl)$/.test(path),
  );
  if (result.nextCursor !== undefined) retrieval.unshift(cursorBlock(result.nextCursor));
  if (result.knownExploitedCatalogUnavailable)
    retrieval.unshift({ type: 'text', text: KNOWN_EXPLOITED_CATALOG_UNAVAILABLE });
  if (result.results === undefined) {
    if (result.summary) {
      const summaryText = result.summary.knownExploitedCatalogUnavailable
        ? `## OSV Batch Scan Summary\n${JSON.stringify(result.summary)}\n\n${KNOWN_EXPLOITED_CATALOG_UNAVAILABLE}`
        : `## OSV Batch Scan Summary\n${JSON.stringify(result.summary)}`;
      retrieval.unshift({
        type: 'text',
        text: summaryText,
      });
    }
    return retrieval;
  }
  const lines: string[] = [];
  const { summary } = BatchFullOutput.parse(result);
  // OSV-sourced strings pass through the render escape; name/ecosystem/version echo caller input.
  const esc = escapeAdvisoryInline;
  for (const pkg of result.results)
    if (pkg.purl !== undefined)
      lines.push(
        `**PURL:** ${escapeMarkdownInline(pkg.purl)}${pkg.error === null ? ` → ${escapeMarkdownInline(pkg.name)}@${escapeMarkdownInline(pkg.version)} (${escapeMarkdownInline(pkg.ecosystem)})` : ''}`,
      );

  lines.push('## OSV Batch Scan Summary\n');
  lines.push(`| Metric | Value |`);
  lines.push(`|:-------|:------|`);
  lines.push(`| Total packages | ${summary.totalPackages} |`);
  lines.push(`| Submitted packages | ${summary.submittedPackages} |`);
  lines.push(`| Unprocessed packages | ${summary.unprocessedCount} |`);
  lines.push(`| Next input offset | ${summary.nextInputOffset} |`);
  lines.push(`| Vulnerable | ${summary.vulnerableCount} |`);
  lines.push(`| Clean | ${summary.cleanCount} |`);
  lines.push(`| Truncated | ${summary.truncatedCount} |`);
  lines.push(`| Errors | ${summary.errorCount} |`);
  lines.push(`| Total vulns | ${summary.totalVulns} |`);
  lines.push(`| Total distinct vulns | ${summary.totalDistinctVulns} |`);
  if (summary.maliciousRows.length > 0) {
    lines.push(`| Malicious rows | ${JSON.stringify(summary.maliciousRows)} |`);
  }
  if (summary.knownExploitedRows.length > 0) {
    lines.push(`| Known exploited rows | ${JSON.stringify(summary.knownExploitedRows)} |`);
  }
  lines.push(`| Worst severity | ${summary.worstSeverity ?? 'N/A'} |`);
  if (summary.inputRemainder !== undefined) lines.push('', summary.inputRemainder, '');
  for (const key of [
    'vulnerableRows',
    'maliciousRows',
    'knownExploitedRows',
    'informationalOnlyRows',
    'errorRows',
    'truncatedRows',
  ] as const)
    lines.push(`${key}: ${JSON.stringify(summary[key])}`);
  for (const key of [
    'sourceResolutionUnavailableRowRanges',
    'unverifiedEcosystemSuffixRowRanges',
    'unverifiedGitTagRowRanges',
    'versionOrderingUnavailableRowRanges',
    'releaseNotFoundRowRanges',
    'deprecatedReleaseRowRanges',
  ] as const) {
    if (summary[key] !== undefined) lines.push(`${key}: ${summary[key]}`);
  }
  if (summary.knownExploitedCatalogUnavailable) lines.push(KNOWN_EXPLOITED_CATALOG_UNAVAILABLE);

  const vulnerable = result.results.filter((r) => r.vulnerable);
  if (vulnerable.length > 0) {
    lines.push(`\n## Vulnerable Packages\n`);
    for (const pkg of vulnerable) {
      const trunc = pkg.truncated
        ? ' — ⚠️ truncated (more pages exist; list may be incomplete)'
        : '';
      lines.push(
        `### ${callerCode(pkg.name)} @ ${callerCode(pkg.version)} (${escapeMarkdownInline(pkg.ecosystem)})${trunc}`,
      );
      lines.push(`**Vulnerabilities: ${pkg.vulnCount}** (${pkg.distinctVulnCount} distinct)`);
      for (const vuln of pkg.vulns) {
        const aliases =
          vuln.aliases.length > 0
            ? ` — **${vuln.aliases.map((a) => `\`${esc(a)}\``).join(', ')}**`
            : '';
        const sev = vuln.severityLabel ? ` [${esc(vuln.severityLabel)}]` : '';
        const kind =
          vuln.informational === undefined ? '' : ` (informational: ${esc(vuln.informational)})`;
        const fix =
          vuln.fixedVersions.length > 0 ? ` → fix: ${vuln.fixedVersions.map(esc).join(', ')}` : '';
        lines.push(`- \`${esc(vuln.id)}\`${sev}${kind}${aliases}${fix}`);
        if (vuln.upstream !== undefined) {
          lines.push(`  ${renderAdvisoryIds('Upstream', vuln.upstream).replaceAll('\n', '\n  ')}`);
        }
        if (vuln.sameAs !== undefined) {
          lines.push(`  ${renderAdvisoryIds('Same as', vuln.sameAs).replaceAll('\n', '\n  ')}`);
        }
        if (vuln.knownExploited !== undefined) {
          lines.push(`  Known exploited (CISA KEV): ${formatKnownExploited(vuln.knownExploited)}`);
        }
        const source = vuln.severitySource;
        lines.push(
          source
            ? `  Severity source: ${source.type} \`${esc(source.score)}\`${source.computedScore === undefined ? '' : `, computed score ${source.computedScore}`}`
            : '  Severity source: null',
        );
        if (vuln.summary) {
          lines.push(`  <advisory_summary>${esc(vuln.summary)}</advisory_summary>`);
        }
      }
      lines.push('');
    }
  }

  const incomplete = result.results.filter((r) => !r.vulnerable && r.error === null && r.truncated);
  if (incomplete.length > 0) {
    lines.push('\n## Incomplete (truncated) Packages\n');
    lines.push(
      'No vulnerabilities were retrieved before matching paused. More OSV pages remain — NOT confirmed clean.\n',
    );
    for (const pkg of incomplete) {
      lines.push(
        `- ${callerCode(pkg.name)} @ ${callerCode(pkg.version)} (${escapeMarkdownInline(pkg.ecosystem)}) — ⚠️ truncated, results incomplete`,
      );
    }
  }

  const clean = result.results.filter(isConfirmedClean);
  if (clean.length > 0) {
    lines.push(`\n## Clean Packages\n`);
    for (const pkg of clean) {
      const depTag = pkg.release?.deprecated ? ' (deprecated)' : '';
      lines.push(
        `- ${callerCode(pkg.name)} @ ${callerCode(pkg.version)} (${escapeMarkdownInline(pkg.ecosystem)}) — clean${depTag}`,
      );
    }
  }

  const errors = result.results.filter((r): r is typeof r & { error: string } => r.error !== null);
  if (errors.length > 0) {
    lines.push('\n## Errors\n');
    for (const pkg of errors) {
      lines.push(
        pkg.purl === undefined
          ? `- ${callerCode(pkg.name)} @ ${callerCode(pkg.version)} (${escapeMarkdownInline(pkg.ecosystem)}): ${esc(pkg.error)}`
          : `- ${escapeMarkdownInline(pkg.purl)}: ${esc(pkg.error)}`,
      );
    }
  }
  result.results.forEach((row, index) => {
    if (row.sourceNames !== undefined)
      lines.push(`Row ${index} queried Ubuntu names: ${row.sourceNames.map(esc).join(', ')}`);
    if (row.release !== undefined) {
      lines.push(`Row ${index} release: ${formatReleaseDetails(row.release)}`);
    }
    if (isInconclusive(row)) {
      const outcome =
        !row.vulnerable && row.error === null && !row.truncated ? ' No findings.' : '';
      const prefix = `Row ${index}: ${callerCode(row.name)} @ ${callerCode(row.version)} (${escapeMarkdownInline(row.ecosystem)}) —`;
      if (row.sourceResolutionUnavailable) {
        lines.push(
          `${prefix} Ubuntu source resolution unavailable.${outcome} An empty result is inconclusive.`,
        );
      }
      if (row.unverifiedEcosystemSuffix) {
        lines.push(`${prefix}${outcome} ${UNVERIFIED_ECOSYSTEM_SUFFIX}`);
      }
      if (row.unverifiedGitTag) {
        lines.push(`${prefix}${outcome} ${UNVERIFIED_GIT_TAG}`);
      }
      if (row.versionOrderingUnavailable) {
        lines.push(`${prefix}${outcome} ${VERSION_ORDERING_UNAVAILABLE}`);
      }
      if (row.release?.status === 'not_found') {
        lines.push(`${prefix}${outcome} ${RELEASE_NOT_FOUND}`);
      }
    }
    if (row.nextCursor !== undefined)
      lines.push(`Row ${index} → osv_query_package: ${cursorBlock(row.nextCursor).text}`);
  });

  return [{ type: 'text', text: lines.join('\n') }, ...retrieval];
}

/** Build the batch tool with the operator-configured advertised input maximum. */
export function createOsvQueryBatch(serveOverCap: boolean) {
  const maxSubmitted = serveOverCap ? BATCH_SUBMISSION_LIMIT : BATCH_PROCESS_LIMIT;
  return tool('osv_query_batch', {
    description: `Query vulnerabilities for multiple packages in one call — the primary tool for dependency audits, SBOM scanning, and lockfile triage. Submit up to ${maxSubmitted} mixed {name, ecosystem, version} tuples and {purl, version?} identifiers, with exactly one embedded or separate version per PURL. pkg:github/<owner>/<repo> PURLs query both GIT (https://github.com/<owner>/<repo>, dual-case on mixed-case paths) and GitHub Actions (<owner>/<repo>, dual-case on mixed-case names, versionless with local SemVer matching), deduplicating by ID and scoping fixes and severity across both; plain GIT tuples stay GIT-only (for a GitHub Action, pass pkg:github or ecosystem "GitHub Actions"). Mixed-case GIT URLs query both preserved-path and lowercased spellings (scheme, host, and trailing .GIT normalize automatically), and full 40/64-hex Git commit hashes fail that row before I/O (osv_query_commit matches GIT commit ranges only, missing version-range-only GitHub Actions advisories; for Actions, pass the resolved x.y.z tag or call osv_query_package with GitHub Actions and all_versions: true). Release-qualified Ubuntu tuples (including early releases, Pro, LTS, and named variants) and Ubuntu PURLs with a distro qualifier (numeric, codename, or variant stream, including Canonical slash-form qualifiers such as esm-infra/xenial or fips-updates/jammy with literal / or %2F) resolve binary names to source packages; plain Ubuntu:Pro:<release>[:LTS] rows query OSV with Ubuntu:<MM.YY> to return both Pro and base-release advisories (preserving Ubuntu:Pro on the row and scoping fixes and severity across both) while named variants stay on exact variant keys, and both Ubuntu:Pro and named variants are verified per release so syntactically valid unverified variants or unpopulated Pro or variant-release streams still query OSV but mark coverage inconclusive. pkg:golang/ #subpath PURLs query both the Go module path and the subpath in Go (merging by ID and scoping fixes and severity across both while echoing the subpath and original purl; bare Go tuples stay exact single-target lookups). Complete 0-advisory non-errored rows in bare npm, PyPI, Maven, Go (excluding stdlib/toolchain; pkg:golang/ #subpath PURLs verify the Go module path), crates.io, NuGet, or RubyGems (platform-specific RubyGems absent from deps.dev fall back to RubyGems.org v2 ?platform=, bounded per batch to <=20 uncached GETs at concurrency <=4 with HTTP 429 degrading to unchecked) also include deps.dev release verification (release, summary.releaseNotFoundRowRanges, summary.deprecatedReleaseRowRanges); release.status "not_found" excludes a row from cleanCount. Complete 0-advisory non-errored GIT and pkg:github rows set unverifiedGitTag (summary.unverifiedGitTagRowRanges, alongside versionOrderingUnavailableRowRanges when a non-SemVer Action pin cannot be compared with a range advisory) and are excluded from cleanCount because OSV returns empty identically for unaffected tags, unknown tags, and unindexed repos. The first ${BATCH_PROCESS_LIMIT} entries are processed. Follow summary.nextInputOffset to submit the remaining slice. Pass a row's nextCursor as cursor to osv_query_package with that row's identifier. Each entry in the response corresponds positionally to the input. Summary highlights rows with MAL- malicious-package findings in summary.maliciousRows (MAL- records carry no severity — remove the package and treat the host as compromised rather than upgrade; compromised releases recorded only under GHSA or PYSEC IDs do not appear in summary.maliciousRows, so an empty list does not rule out malware and vulnerable rows' advisory summaries must still be read) and rows with CISA Known Exploited Vulnerabilities matches in summary.knownExploitedRows (per-finding knownExploited across id, aliases, and upstream; absence from CISA KEV does not mean unexploited; knownExploitedCatalogUnavailable is set without failing OSV results if the catalog could not be loaded). Each finding also includes CVE aliases for chaining to nist-nvd-mcp-server for CVSS scoring and full NVD metadata. Large replies retain the complete summary. For overflow, repeat the original packages array with page: overflow.page. Continue the same path with offset: page.nextOffset and revision: page.revision until nextOffset is null. Retrieve each entries[].deferred.path separately at offset zero without a revision. Do not pass the output page object as input. /results/17 selects original input row 17, even when earlier rows failed. Pages are fresh lookups and do not recompute the initial summary; restart a changed node without a revision. Transmission overflow and upstream truncated are separate; neither confirms clean.`,
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },

    input: z.object({
      page: PageInput.optional().describe(
        'Repeat the original packages array with page: overflow.page first. Continue using path, offset: page.nextOffset and revision: page.revision. /results/17/... keeps original row index 17; start deferred children without a revision.',
      ),
      packages: z
        .array(PackageInputSchema)
        .min(1)
        .max(maxSubmitted)
        .superRefine(validateBatchRows)
        .overwrite(stripBatchRowExtras)
        .describe(
          'Packages to audit. Release-qualified Ubuntu tuples (including early releases, Pro, LTS, and named variants) and Ubuntu PURLs with a distro qualifier (numeric, codename, or variant stream, including Canonical slash-form qualifiers such as esm-infra/xenial or fips-updates/jammy with literal / or %2F) resolve binaries to source packages. One entry per dependency. Positional: result[i] corresponds to packages[i].',
        ),
    }),
    // OSV's own querybatch body names this list `queries`.
    inputAliases: { queries: 'packages' },

    output: BatchOutput,

    errors: [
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
        when: 'The re-fetched node or input order changed during a continuation (offset > 0) after its revision was announced; a mismatched revision at offset 0 is ignored.',
        recovery: 'Restart this node at offset zero without a revision.',
        thrownBy: 'service',
      },
    ],

    enrichment: {
      notice: z
        .string()
        .optional()
        .describe(
          'Present on all-clean or all-errors batches — the aggregate outcome for content-only clients.',
        ),
      effectiveQuery: z
        .string()
        .optional()
        .describe(
          'Compact scan summary (package and outcome counts), echoed on edge-case batches for content-only clients.',
        ),
    },

    async handler(input, ctx) {
      ctx.log.info('OSV batch query', { packageCount: input.packages.length });
      const submittedPackages = input.packages.length;
      const packages: PackageIdentifier[] = input.packages
        .slice(0, BATCH_PROCESS_LIMIT)
        .map((pkg) =>
          pkg.purl !== undefined
            ? { purl: pkg.purl, ...(pkg.version === undefined ? {} : { version: pkg.version }) }
            : PackageTupleInput.parse(pkg),
        );
      const unprocessedCount = submittedPackages - packages.length;
      const nextInputOffset = unprocessedCount > 0 ? packages.length : null;
      const inputRemainder =
        nextInputOffset === null
          ? undefined
          : `Submit packages.slice(${nextInputOffset}) in a new call and add ${nextInputOffset} to its row indices.`;

      const service = getOsvApiService();
      const depsDev = getDepsDevService();
      type RawBatchRow = Awaited<ReturnType<typeof service.queryBatch>>[number];
      const isReleaseEligible = (r: RawBatchRow) =>
        r.error === null && !r.truncated && r.vulns.length === 0;
      const isUnverifiedGitTag = (r: RawBatchRow) => r.ecosystem === 'GIT' && isReleaseEligible(r);
      const project = (r: RawBatchRow, release?: ReleaseVerification) => ({
        name: r.name,
        ecosystem: r.ecosystem,
        version: r.version,
        ...(r.purl === undefined ? {} : { purl: r.purl }),
        ...(r.sourceNames === undefined ? {} : { sourceNames: r.sourceNames }),
        ...(r.sourceResolutionUnavailable === undefined
          ? {}
          : { sourceResolutionUnavailable: r.sourceResolutionUnavailable }),
        ...(r.unverifiedEcosystemSuffix === undefined
          ? {}
          : { unverifiedEcosystemSuffix: r.unverifiedEcosystemSuffix }),
        ...(isUnverifiedGitTag(r) ? { unverifiedGitTag: true as const } : {}),
        ...(r.versionOrderingUnavailable === undefined
          ? {}
          : { versionOrderingUnavailable: r.versionOrderingUnavailable }),
        vulnerable: r.vulns.length > 0,
        truncated: r.truncated,
        ...(r.nextCursor === undefined ? {} : { nextCursor: r.nextCursor }),
        error: r.error,
        vulnCount: r.vulns.length,
        ...groupRowFindings(r.vulns),
        ...(release === undefined ? {} : { release }),
      });
      const fetchRow = async (index: number, operation?: BatchPageOperation) => {
        const pkg = packages[index];
        if (!pkg)
          throw validationError('Unknown original batch row index.', {
            reason: 'invalid_page_path',
          });
        const [row] = await service.queryBatch([pkg], ctx, operation);
        if (!row) throw serviceUnavailable('OSV batch service omitted its requested row.');
        return row;
      };
      const verifyRowRelease = (row: RawBatchRow) =>
        isReleaseEligible(row) ? depsDev.verifyRelease(toDepsDevTarget(row), ctx) : undefined;
      if (input.page?.path === '/results') {
        const operation: BatchPageOperation = {
          deadline: startQueryDeadline(ctx),
          advisoryLookups: new Map(),
        };
        const rowUnavailable: boolean[] = [];
        try {
          return await pageRows(
            packages.length,
            input.page,
            nodeRevision(input.packages),
            async (index) => {
              const rawRow = await fetchRow(index, operation);
              rowUnavailable.push(rawRow.knownExploitedCatalogUnavailable === true);
              const release = await verifyRowRelease(rawRow);
              return project(rawRow, release);
            },
            measureBatch,
            operation.deadline.expired,
            (includedCount) =>
              rowUnavailable.slice(0, includedCount).some(Boolean)
                ? { knownExploitedCatalogUnavailable: true as const }
                : {},
          );
        } finally {
          operation.deadline.stop();
        }
      }
      if (input.page?.path.startsWith('/results/')) {
        const match = /^\/results\/(0|[1-9]\d*)(\/.*)?$/.exec(input.page.path);
        if (!match)
          throw validationError('Unknown original batch row index.', {
            reason: 'invalid_page_path',
          });
        const index = Number(match[1]);
        if (index >= submittedPackages)
          throw validationError(
            `Zero-based row index ${match[1]} is outside the submitted packages array (length ${submittedPackages}).`,
            {
              reason: 'invalid_page_path',
              recovery: {
                hint: 'Repeat the original packages array unchanged and in the same order with this page, or use osv_query_package for one package.',
              },
            },
          );
        if (index >= packages.length)
          throw validationError(`This batch row was not processed. ${inputRemainder}`, {
            reason: 'invalid_page_path',
            recovery: { hint: inputRemainder },
          });
        const result = await fetchRow(index);
        const path = match[2] ?? '';
        if (result.lookupFailure && withheldByFailure(path)) throw result.lookupFailure;
        assertVulnsKnownExploitedAvailable(
          path,
          result.vulns,
          result.knownExploitedCatalogUnavailable,
        );
        const release = await verifyRowRelease(result);
        const row = project(result, release);
        const node = resolvePointer(row, path);
        const retained = {
          ...(row.nextCursor === undefined ? {} : { nextCursor: row.nextCursor }),
          ...(result.knownExploitedCatalogUnavailable
            ? { knownExploitedCatalogUnavailable: true as const }
            : {}),
        };
        return pageValue(node, input.page, measureBatch, retained);
      }
      if (input.page)
        throw validationError(
          'Batch pages select /results or /results/<index>/... only. Make a fresh initial call for aggregate summary.',
          { reason: 'invalid_page_path' },
        );
      if (unprocessedCount > 0) {
        overCapBatches.add(1);
        ctx.log.info('OSV batch processing a prefix', { submittedPackages, unprocessedCount });
      }
      const rawResults = await service.queryBatch(packages, ctx);
      const eligible = rawResults.flatMap((row, index) =>
        isReleaseEligible(row) ? [{ index, row }] : [],
      );
      const releases = new Map<number, ReleaseVerification>();
      if (eligible.length > 0) {
        const verified = await depsDev.verifyBatch(
          eligible.map(({ row }) => toDepsDevTarget(row)),
          ctx,
        );
        for (const [position, { index }] of eligible.entries()) {
          const release = verified[position];
          if (release !== undefined) releases.set(index, release);
        }
      }

      // Build typed result rows
      const results = rawResults.map((row, index) => project(row, releases.get(index)));

      const vulnerableRows = results.flatMap((row, index) => (row.vulnerable ? [index] : []));
      const maliciousRows = results.flatMap((row, index) => (isMaliciousRow(row) ? [index] : []));
      const knownExploitedRows = results.flatMap((row, index) =>
        isKnownExploitedRow(row) ? [index] : [],
      );
      const knownExploitedCatalogUnavailable = rawResults.some(
        (row) => row.knownExploitedCatalogUnavailable === true,
      );
      const errorRows = results.flatMap((row, index) => (row.error !== null ? [index] : []));
      const truncatedRows = results.flatMap((row, index) => (row.truncated ? [index] : []));
      const unresolvedRanges = rowRanges(
        results,
        (row) => row.sourceResolutionUnavailable === true,
      );
      const unverifiedRanges = rowRanges(results, (row) => row.unverifiedEcosystemSuffix === true);
      const unverifiedGitTagRanges = rowRanges(results, (row) => row.unverifiedGitTag === true);
      const unorderedRanges = rowRanges(results, (row) => row.versionOrderingUnavailable === true);
      const releaseNotFoundRanges = rowRanges(
        results,
        (row) => row.release?.status === 'not_found',
      );
      const deprecatedReleaseRanges = rowRanges(results, (row) => row.release?.deprecated === true);
      const vulnerableCount = vulnerableRows.length;
      const errorCount = errorRows.length;
      const truncatedCount = truncatedRows.length;
      const cleanCount = results.filter(isConfirmedClean).length;
      const totalVulns = results.reduce((sum, r) => sum + r.vulnCount, 0);
      const totalDistinctVulns = results.reduce((sum, r) => sum + r.distinctVulnCount, 0);
      const allSeverities = results.flatMap((r) => r.vulns.map((v) => v.severityLabel));
      const worst = worstSeverity(allSeverities);

      const summary = {
        totalPackages: results.length,
        submittedPackages,
        unprocessedCount,
        nextInputOffset,
        ...(inputRemainder === undefined ? {} : { inputRemainder }),
        vulnerableCount,
        cleanCount,
        truncatedCount,
        errorCount,
        vulnerableRows,
        maliciousRows,
        knownExploitedRows,
        informationalOnlyRows: results.flatMap((row, index) =>
          isInformationalOnly(row) ? [index] : [],
        ),
        errorRows,
        truncatedRows,
        ...(unresolvedRanges === undefined
          ? {}
          : { sourceResolutionUnavailableRowRanges: unresolvedRanges }),
        ...(unverifiedRanges === undefined
          ? {}
          : { unverifiedEcosystemSuffixRowRanges: unverifiedRanges }),
        ...(unverifiedGitTagRanges === undefined
          ? {}
          : { unverifiedGitTagRowRanges: unverifiedGitTagRanges }),
        ...(unorderedRanges === undefined
          ? {}
          : { versionOrderingUnavailableRowRanges: unorderedRanges }),
        ...(releaseNotFoundRanges === undefined
          ? {}
          : { releaseNotFoundRowRanges: releaseNotFoundRanges }),
        ...(deprecatedReleaseRanges === undefined
          ? {}
          : { deprecatedReleaseRowRanges: deprecatedReleaseRanges }),
        totalVulns,
        totalDistinctVulns,
        worstSeverity: worst,
        ...(knownExploitedCatalogUnavailable
          ? { knownExploitedCatalogUnavailable: true as const }
          : {}),
      };

      ctx.log.info('OSV batch complete', {
        totalPackages: results.length,
        vulnerableCount,
        truncatedCount,
        totalVulns,
      });

      const allClean = unprocessedCount === 0 && cleanCount === results.length;
      const allErrors = errorCount === results.length;
      const enrichment: { notice?: string; effectiveQuery?: string } = {};
      if ((allClean || allErrors) && !input.page) {
        enrichment.notice = allClean
          ? `All ${results.length} package(s) clean — no known vulnerabilities.`
          : `All ${results.length} package(s) errored — none could be checked.`;
        enrichment.effectiveQuery = `${summary.totalPackages} package(s): ${vulnerableCount} vulnerable, ${cleanCount} clean, ${errorCount} error(s)`;
      }

      const full = { results, summary };
      const shaped = boundResponse(full, (value) => measureBatch(value, enrichment), undefined, {
        summary,
      });
      if ('overflow' in shaped && shaped.overflow) {
        shaped.overflow.page.path = '/results';
        type PreviewRows = Pick<NonNullable<Retrieval['page']>, 'entries' | 'total' | 'nextOffset'>;
        const preview = ({ entries, total, nextOffset }: PreviewRows) => ({
          rows: entries,
          totalRows: total,
          nextOffset,
          notice:
            'Initial-scan preview; row keys are original input indices. Remaining rows and deferred values are omitted, never confirmed clean. Retrieve /results for fresh row pages.',
        });
        let firstRows: PreviewRows;
        try {
          const previewPage = pageValue(
            results,
            { path: '/results', offset: 0 },
            (value) =>
              measureBatch({
                ...shaped,
                preview: preview(RetrievalOutput.shape.page.unwrap().parse(value.page)),
              }),
            {},
            nodeRevision(input.packages),
          );
          firstRows = RetrievalOutput.shape.page.unwrap().parse(previewPage.page);
        } catch (error) {
          /**
           * Paging an array from offset zero fails this way only when not even one deferred row
           * fits beside the complete summary. The preview then starts empty; every row stays
           * retrievable from /results.
           */
          if (!(error instanceof McpError) || error.data?.reason !== 'invalid_page_path')
            throw error;
          firstRows = { entries: [], total: results.length, nextOffset: 0 };
        }
        shaped.preview = preview(firstRows);
      }
      if (!('overflow' in shaped)) {
        if (enrichment.notice !== undefined) ctx.enrich.notice(enrichment.notice);
        if (enrichment.effectiveQuery !== undefined) ctx.enrich.echo(enrichment.effectiveQuery);
      }
      return shaped;
    },

    format: renderBatch,
  });
}

/** Batch tool with the default submission ceiling. */
export const osvQueryBatch = createOsvQueryBatch(true);

const measureBatch: (
  value: Retrieval & Record<string, unknown>,
  enrichment?: { notice?: string; effectiveQuery?: string },
) => number = (value, enrichment) =>
  wireMeasure((v) => renderBatch(BatchOutput.parse(v)), enrichment)(value);
