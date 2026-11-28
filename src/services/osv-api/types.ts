/**
 * @fileoverview Domain types for the OSV.dev API v1 service.
 * Covers raw API schemas and the types derived from them, and normalized output shapes.
 * @module services/osv-api/types
 */

import { z } from '@cyanheads/mcp-ts-core';

// ---------------------------------------------------------------------------
// Raw API response schemas
// ---------------------------------------------------------------------------

/**
 * Raw severity entry. The OSV schema defines `CVSS_V2`, `CVSS_V3`, `CVSS_V4` (score is a vector)
 * and `Ubuntu` (score is an Ubuntu priority); other types pass through untouched.
 */
const RawOsvSeveritySchema = z.object({ type: z.string(), score: z.string() });

/**
 * Severity entries normalization can read. The OSV schema requires `type` and `score`, but OSV
 * serves entries missing one (`UBUNTU-CVE-2025-46336` carries `{"score":"medium"}` beside a
 * CVSS entry), so such an entry reads as absent instead of failing the record.
 */
const RawOsvSeverityListSchema = z
  .array(RawOsvSeveritySchema.optional().catch(undefined))
  .transform((entries) => entries.filter((entry): entry is RawOsvSeverity => entry !== undefined));

/** Raw event in an affected range. Each event object carries exactly one boundary key. */
const RawOsvEventSchema = z.object({
  introduced: z.string().optional(),
  fixed: z.string().optional(),
  last_affected: z.string().optional(),
  /** OSV's fourth event type — an upper bound on a fuzzed range (rare). */
  limit: z.string().optional(),
});

/** Raw version range in an affected entry: `SEMVER`, `ECOSYSTEM`, or `GIT`. */
const RawOsvRangeSchema = z.object({
  type: z.string().nullish(),
  /** Source repository URL — populated on GIT ranges, absent on version ranges. */
  repo: z.string().optional(),
  events: z.array(RawOsvEventSchema).nullish(),
  database_specific: z.unknown().optional(),
});

/** Raw package descriptor. */
const RawOsvPackageSchema = z.object({
  name: z.string().nullish(),
  ecosystem: z.string().nullish(),
  purl: z.string().nullish(),
});

/** Raw affected entry. */
const RawOsvAffectedSchema = z.object({
  package: RawOsvPackageSchema.optional(),
  /** Package-level severity — set only when the record-level `severity` is not. */
  severity: RawOsvSeverityListSchema.nullish(),
  /** Explicitly enumerated affected versions, when the advisory lists them. */
  versions: z.array(z.string()).nullish(),
  ranges: z.array(RawOsvRangeSchema).nullish(),
  ecosystem_specific: z.unknown().optional(),
  database_specific: z.unknown().optional(),
});

/**
 * A full vulnerability record, as `GET /v1/vulns/{id}` and `POST /v1/query` pages return it,
 * narrowed to the fields normalization reads; other keys are dropped. OSV omits whatever a
 * source database lacks, so every field but `id` is optional. `null` is admitted only where
 * normalization reads it as absent (`?? ''`, `?? []`, a truthiness test); a field forwarded
 * as-is must be absent or well typed. Free-form metadata stays `unknown` and passes by
 * reference, keeping own keys such as `"__proto__"`.
 */
export const RawOsvVulnerabilitySchema = z.object({
  id: z.string().min(1),
  summary: z.string().nullish(),
  details: z.string().nullish(),
  aliases: z.array(z.string()).nullish(),
  upstream: z.array(z.string()).optional(),
  related: z.array(z.string()).optional(),
  published: z.string().nullish(),
  modified: z.string().nullish(),
  schema_version: z.string().nullish(),
  /** ISO 8601 timestamp present only on withdrawn advisories. */
  withdrawn: z.string().nullish(),
  severity: RawOsvSeverityListSchema.nullish(),
  affected: z.array(RawOsvAffectedSchema).optional(),
  references: z
    .array(z.object({ type: z.string().nullish(), url: z.string().nullish() }))
    .nullish(),
  /**
   * Database-specific fields normalization reads: GHSA's CWE IDs and severity label. The OSV
   * schema leaves `database_specific` free-form, so a value of another type reads as absent
   * instead of failing the record.
   */
  database_specific: z
    .object({
      cwe_ids: z.array(z.string()).nullish().catch(undefined),
      severity: z.string().nullish().catch(undefined),
    })
    .nullish(),
});

/** A `POST /v1/query` page; each record is validated on its own so a failure can name its ID. */
export const RawOsvQueryPageSchema = z.object({
  vulns: z.array(z.unknown()).optional(),
  /** Opaque continuation token — present when more result pages remain. */
  next_page_token: z.string().optional(),
});

export type RawOsvSeverity = z.infer<typeof RawOsvSeveritySchema>;
export type RawOsvEvent = z.infer<typeof RawOsvEventSchema>;
export type RawOsvPackage = z.infer<typeof RawOsvPackageSchema>;
export type RawOsvAffected = z.infer<typeof RawOsvAffectedSchema>;
export type RawOsvVulnerability = z.infer<typeof RawOsvVulnerabilitySchema>;

/** Google API error body. */
export interface OsvApiError {
  code: number;
  message: string;
}

// ---------------------------------------------------------------------------
// Normalized output shapes
// ---------------------------------------------------------------------------

/** Normalized severity entry. */
export interface OsvSeverityEntry {
  score: string;
  type: string;
}

/** Where a `severityLabel` came from. */
export type OsvSeveritySourceType = 'database_specific' | 'Ubuntu' | 'CVSS_V3' | 'CVSS_V4';

/** The severity entry a `severityLabel` was derived from. */
export interface OsvSeveritySource {
  /** Score computed from a CVSS vector as published: every CVSS 4.0 metric group it carries, CVSS 3.x temporal metrics. */
  computedScore?: number;
  /** The published value: `database_specific.severity`, an Ubuntu priority, or a CVSS vector. */
  score: string;
  type: OsvSeveritySourceType;
}

/**
 * Ordered event within an affected range. Preserves interval boundaries the
 * collapsed scalar fields (`introduced`/`fixed`/`lastAffected`) cannot express
 * when a range carries multiple introduced/fixed pairs.
 */
export interface OsvRangeEvent {
  /** Boundary type: 'introduced', 'fixed', 'last_affected', or 'limit'. */
  type: string;
  /** Version string or commit identifier at this boundary. */
  value: string;
}

/** Normalized affected version range for output. */
export interface OsvAffectedRange {
  ecosystem: string;
  /** Ordered event boundaries — the loss-free view of the range's intervals. */
  events?: OsvRangeEvent[];
  fixed?: string;
  introduced?: string;
  lastAffected?: string;
  packageName: string;
  rangeType: string;
  /** Source repository URL for GIT ranges (absent for version ranges). */
  repo?: string;
  /** Explicit affected versions listed on the parent affected entry. */
  versions?: string[];
}

/** Normalized vulnerability record (full). Metadata is the JSON OSV published, unparsed. */
export interface OsvVulnerability {
  affected: Array<{
    database_specific?: unknown;
    ecosystem_specific?: unknown;
    packageName: string;
    ecosystem: string;
    purl?: string;
    /** Package-level severity entries — present only when the record carries them here. */
    severity?: OsvSeverityEntry[];
    /** Explicitly enumerated affected versions, when the advisory lists them. */
    versions?: string[];
    ranges: Array<{
      /** Source database context for this range, separate from its ordered events. */
      database_specific?: unknown;
      rangeType: string;
      introduced?: string;
      fixed?: string;
      lastAffected?: string;
      /** Source repository URL for GIT ranges (absent for version ranges). */
      repo?: string;
      /** Ordered event boundaries — the loss-free interval view. */
      events?: OsvRangeEvent[];
    }>;
  }>;
  /** Flat ranges extracted for query output. */
  affectedRanges: OsvAffectedRange[];
  aliases: string[];
  cweIds: string[];
  details: string;
  id: string;
  modified: string;
  published: string;
  references: Array<{ type: string; url: string }>;
  related?: string[];
  schemaVersion: string;
  severity: OsvSeverityEntry[];
  severityLabel: string | null;
  /** The entry `severityLabel` was derived from; null exactly when the label is. */
  severitySource: OsvSeveritySource | null;
  summary: string;
  upstream?: string[];
  /** ISO 8601 timestamp present only on withdrawn advisories. */
  withdrawn?: string;
}

/** A vulnerability returned for a package query, with fields scoped to that package. */
export interface OsvPackageVulnerability extends OsvVulnerability {
  /**
   * Every `fixed` event of the SEMVER/ECOSYSTEM ranges on the `affected[]` entries matching
   * the queried package, deduplicated in record order. Other packages' fixes and GIT commits
   * are excluded; empty when no matching entry lists a fix.
   */
  fixedVersions: string[];
}

/** Brief per-package vuln entry for batch output. */
export interface BatchVulnBrief {
  aliases: string[];
  /** The queried package's fixed versions — see {@link OsvPackageVulnerability.fixedVersions}. */
  fixedVersions: string[];
  id: string;
  severityLabel: string | null;
  summary: string;
  upstream?: string[];
}
