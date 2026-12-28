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

/** Raw credit entry; a `contact` or `type` of another type reads as absent. */
const RawOsvCreditSchema = z.object({
  name: z.string(),
  contact: z.array(z.string()).optional().catch(undefined),
  type: z.string().optional().catch(undefined),
});

/**
 * Credit entries normalization can read. OSV omits an empty `name` (proto3), so an entry without
 * a string `name`, or a `credits` value that is not a list, reads as absent instead of failing the
 * record.
 */
const RawOsvCreditsSchema = z
  .array(RawOsvCreditSchema.optional().catch(undefined))
  .transform((entries) => entries.filter((entry): entry is RawOsvCredit => entry !== undefined))
  .optional()
  .catch(undefined);

/**
 * A full vulnerability record, as `GET /v1/vulns/{id}` and `POST /v1/query` pages return it,
 * narrowed to the fields normalization reads; other keys are dropped. OSV omits whatever a
 * source database lacks, so every field but `id` is optional. `null` is admitted only where
 * normalization reads it as absent (`?? ''`, `?? []`, a truthiness test); a field forwarded
 * as-is must be absent or well typed. Free-form metadata stays `unknown` here; normalization
 * rebuilds it with sorted keys, keeping every key and value, own keys such as `"__proto__"`
 * included.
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
  credits: RawOsvCreditsSchema,
  /**
   * Free-form record metadata. `cweIds` and the severity label read it through
   * {@link RawOsvDatabaseFieldsSchema}.
   */
  database_specific: z.unknown().optional(),
});

/**
 * The record-level `database_specific` fields normalization derives from: GHSA's CWE IDs and
 * severity label. The object is free-form, so a value of another shape, or either field of
 * another type, reads as absent instead of failing the record.
 */
export const RawOsvDatabaseFieldsSchema = z
  .object({
    cwe_ids: z.array(z.string()).nullish().catch(undefined),
    severity: z.string().nullish().catch(undefined),
  })
  .nullish()
  .catch(undefined);

/**
 * The affected-entry `database_specific` field normalization derives from: RustSec's
 * `informational` kind (`"unmaintained"`, `"unsound"`, `"notice"`; `null` on an ordinary
 * vulnerability). The object is free-form, so a value of another shape, or a kind of another
 * type, reads as absent.
 */
export const RawOsvAffectedDatabaseFieldsSchema = z
  .object({ informational: z.string().nullish().catch(undefined) })
  .nullish()
  .catch(undefined);

/** A `POST /v1/query` page; each record is validated on its own so a failure can name its ID. */
export const RawOsvQueryPageSchema = z.object({
  vulns: z.array(z.unknown()).optional(),
  /** Opaque continuation token — present when more result pages remain. */
  next_page_token: z.string().optional(),
});

export type RawOsvSeverity = z.infer<typeof RawOsvSeveritySchema>;
type RawOsvCredit = z.infer<typeof RawOsvCreditSchema>;
export type RawOsvEvent = z.infer<typeof RawOsvEventSchema>;
export type RawOsvPackage = z.infer<typeof RawOsvPackageSchema>;
export type RawOsvAffected = z.infer<typeof RawOsvAffectedSchema>;
export type RawOsvVulnerability = z.infer<typeof RawOsvVulnerabilitySchema>;

// ---------------------------------------------------------------------------
// Normalized output shapes
// ---------------------------------------------------------------------------

/** Normalized credit entry. */
export interface OsvCredit {
  contact?: string[];
  name: string;
  type?: string;
}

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

/**
 * Normalized vulnerability record (full). Metadata is the JSON OSV published, unparsed, with every
 * object's keys sorted: OSV serves them in a different order per request.
 */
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
  /** Credited parties, `name` then `contact` and `type` when OSV supplies them; absent when it lists none. */
  credits?: OsvCredit[];
  cweIds: string[];
  /** Record-level metadata published by the source database; absent when OSV omits it. */
  database_specific?: unknown;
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

/** One CISA Known Exploited Vulnerabilities catalog match for an advisory CVE. */
export interface KnownExploitedMatch {
  /** Canonical uppercase CVE identifier matched in the CISA KEV catalog. */
  cveId: string;
  /** ISO date (`YYYY-MM-DD`) the CVE was added to the CISA KEV catalog. */
  dateAdded: string;
}

/** A vulnerability returned for a package query, with fields scoped to that package. */
export interface OsvPackageVulnerability extends OsvVulnerability {
  /**
   * Every `fixed` event of the SEMVER/ECOSYSTEM ranges on the `affected[]` entries matching
   * the queried package, deduplicated in record order. Other packages' fixes and GIT commits
   * are excluded; empty when no matching entry lists a fix.
   */
  fixedVersions: string[];
  /**
   * The `database_specific.informational` string every `affected[]` entry matching the queried
   * package carries; absent when no entry matches, or any matching entry carries none, `null`, a
   * non-string, or a different string. Read from this record only, never from an alias.
   */
  informational?: string;
  /**
   * CISA Known Exploited Vulnerabilities catalog matches across `id`, `aliases`, and `upstream`
   * (never `related`), deduplicated in field order. Absent when unmatched or when the catalog was
   * unavailable.
   */
  knownExploited?: KnownExploitedMatch[];
}

/** Brief per-package vuln entry for batch output. */
export interface BatchVulnBrief {
  aliases: string[];
  /** The queried package's fixed versions — see {@link OsvPackageVulnerability.fixedVersions}. */
  fixedVersions: string[];
  id: string;
  /** See {@link OsvPackageVulnerability.informational}. */
  informational?: string;
  /** See {@link OsvPackageVulnerability.knownExploited}. */
  knownExploited?: KnownExploitedMatch[];
  severityLabel: string | null;
  severitySource: OsvSeveritySource | null;
  summary: string;
  upstream?: string[];
}
