/**
 * @fileoverview Service wrapping the OSV.dev REST API v1.
 * Coordinates OSV queries and normalizes API records to typed domain objects.
 * @module services/osv-api/osv-api-service
 */

import { type Context, z } from '@cyanheads/mcp-ts-core';
import { McpError, serviceUnavailable, timeout } from '@cyanheads/mcp-ts-core/errors';
import { DEFAULT_REQUEST_TIMEOUT_MS } from '@/config/server-config.js';
import { matchesAffectedEntry, type PackageQuery } from './affected-match.js';
import {
  CisaKevClient,
  hasCveCandidates,
  type KevCatalogResult,
  matchKnownExploited,
} from './cisa-kev.js';
import { gitTargetNames, normalizeGitWireUrl } from './git-url.js';
import {
  type LocalVersionMatch,
  matchVersionLocally,
  needsLocalVersionMatch,
} from './local-version-match.js';
import { getJson, postJson } from './osv-http.js';
import {
  legacyWirePurl,
  type PackageIdentifier,
  type PackageLookup,
  packageBody,
  type ResolvedPackage,
  resolvePackage,
} from './package-identifier.js';
import {
  decodePackageCursor,
  decodeQueryCursor,
  encodeQueryCursor,
  encodeSourceCursor,
  invalidCursor,
  type PackageContinuation,
  type SourceCheckpoint,
} from './query-cursor.js';
import { deriveSeverity } from './severity.js';
import {
  type BatchVulnBrief,
  type KnownExploitedMatch,
  type OsvAffectedRange,
  type OsvPackageVulnerability,
  type OsvRangeEvent,
  type OsvSeverityEntry,
  type OsvVulnerability,
  type RawOsvAffected,
  RawOsvAffectedDatabaseFieldsSchema,
  RawOsvDatabaseFieldsSchema,
  type RawOsvEvent,
  RawOsvQueryPageSchema,
  type RawOsvSeverity,
  type RawOsvVulnerability,
  RawOsvVulnerabilitySchema,
} from './types.js';
import {
  resolveUbuntuSources,
  type UbuntuSourceResolution,
  ubuntuMappingRelease,
  ubuntuQueryEcosystem,
} from './ubuntu-source-resolution.js';

function ubuntuWireEcosystem(ecosystem: string): string | undefined {
  const wire = ubuntuQueryEcosystem(ecosystem);
  return wire === ecosystem ? undefined : wire;
}

function decodePackageContinuation(pkg: PackageLookup, cursor: string): PackageContinuation {
  const legacyUbuntuBody =
    pkg.purl !== undefined && pkg.wirePurl === undefined && ubuntuMappingRelease(pkg)
      ? packageBody({ ...pkg, wirePurl: legacyWirePurl(pkg.purl, pkg.version === null) })
      : undefined;
  return decodePackageCursor(
    packageBody(pkg),
    cursor,
    legacyUbuntuBody,
    ubuntuWireEcosystem(pkg.ecosystem),
  );
}

/**
 * The package query OSV receives: without a version where versions are matched locally, and
 * with GIT scheme, host, and trailing `.GIT` lowercased.
 */
function wireQueryBody(pkg: PackageLookup) {
  if (needsLocalVersionMatch(pkg.ecosystem)) {
    return { package: { name: pkg.name, ecosystem: pkg.ecosystem } };
  }
  if (pkg.ecosystem === 'GIT') {
    const wireName = normalizeGitWireUrl(pkg.name);
    if (wireName !== pkg.name) return packageBody({ ...pkg, name: wireName });
  }
  return packageBody(pkg);
}

function hasAsciiUpper(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 65 && code <= 90) return true;
  }
  return false;
}

function githubActionsTargetNames(name: string): [string] | [string, string] {
  return hasAsciiUpper(name) ? [name, name.toLowerCase()] : [name];
}

/**
 * Deterministic multi-target OSV queries for non-Ubuntu lookups that expand beyond one query:
 * Go `#subpath` PURLs (`[module, subpath]`), `pkg:github` PURLs (`GIT` + case-sensitive
 * `GitHub Actions`), and mixed-case `GIT` tuples (`[host-normalized, lowercased]`). Returns
 * undefined for single-target lookups (bare `Go` tuples, subpath-less Go PURLs, and single-target
 * `GIT` tuples).
 */
function staticTargets(pkg: PackageLookup): readonly PackageQuery[] | undefined {
  if (pkg.ecosystem === 'Go' && pkg.releaseName !== undefined) {
    return [
      { name: pkg.releaseName, ecosystem: 'Go' },
      { name: pkg.name, ecosystem: 'Go' },
    ];
  }
  if (pkg.ecosystem === 'GIT') {
    const gitTargets: PackageQuery[] = gitTargetNames(pkg.name).map((name) => ({
      name,
      ecosystem: 'GIT',
    }));
    if (pkg.githubActionsName !== undefined) {
      const ghaTargets: PackageQuery[] = githubActionsTargetNames(pkg.githubActionsName).map(
        (name) => ({ name, ecosystem: 'GitHub Actions' }),
      );
      return [...gitTargets, ...ghaTargets];
    }
    return gitTargets.length > 1 ? gitTargets : undefined;
  }
  return undefined;
}

function singleMatchTargets(pkg: PackageQuery): readonly PackageQuery[] {
  return pkg.ecosystem === 'GIT'
    ? [{ name: normalizeGitWireUrl(pkg.name), ecosystem: 'GIT' }]
    : [pkg];
}

/** Validate a v2 cursor's target checkpoints against deterministic multi-target queries. */
function validateTargetContinuation(
  targets: readonly PackageQuery[],
  continuation: Extract<PackageContinuation, { version: 2 }>,
): void {
  if (
    continuation.sourceResolutionUnavailable ||
    continuation.sources.length !== targets.length ||
    continuation.sources.some(({ name }, index) => name !== targets[index]?.name)
  ) {
    throw invalidCursor();
  }
}

/**
 * The records a version-less query returned that cover the queried version, for an ecosystem
 * whose versions are matched locally; undefined where OSV matched the version itself. `complete`
 * is false when the lookup stopped before the last page or failed.
 */
function matchLocally(pkg: PackageLookup, records: RawOsvVulnerability[], complete: boolean) {
  return pkg.version !== null && needsLocalVersionMatch(pkg.ecosystem)
    ? matchVersionLocally(records, pkg, pkg.version, complete)
    : undefined;
}

/** The result flag for a local match that left an advisory undecided. */
function orderingUnavailable(match: LocalVersionMatch | undefined) {
  return match?.versionOrderingUnavailable ? { versionOrderingUnavailable: true as const } : {};
}

/** Result of looking up a single advisory by ID via {@link OsvApiService.getVulnerability}. */
export type VulnerabilityLookupResult =
  { found: true; vulnerability: OsvVulnerability } | { found: false; aliases: string[] };

/** Exact prefix emitted by OSV's `GetVulnById` when an unknown ID maps to aliases. */
export const NOT_FOUND_ALIAS_PREFIX = 'Vulnerability not found, but the following aliases were: ';

const NotFoundBodySchema = z.object({
  code: z.literal(5).optional(),
  message: z.string(),
});

function isAsciiWhitespace(code: number): boolean {
  return code === 0x20 || (code >= 0x09 && code <= 0x0d);
}

/**
 * Extract deduplicated, non-empty alias IDs in upstream order from OSV's HTTP 404 body.
 * Returns `[]` for plain 404s, non-5 gRPC status codes, unrecognized messages, or empty tails.
 */
export function parseNotFoundAliases(data: unknown): string[] {
  const parsed = NotFoundBodySchema.safeParse(data);
  if (!parsed.success) return [];
  const { message } = parsed.data;
  if (!message.startsWith(NOT_FOUND_ALIAS_PREFIX)) return [];
  const aliases = new Set<string>();
  let i = NOT_FOUND_ALIAS_PREFIX.length;
  const len = message.length;
  while (i < len) {
    while (i < len && isAsciiWhitespace(message.charCodeAt(i))) i++;
    const start = i;
    while (i < len && !isAsciiWhitespace(message.charCodeAt(i))) i++;
    if (i > start) aliases.add(message.slice(start, i));
  }
  return [...aliases];
}

/** Recovery for a package query whose ecosystem OSV does not recognize. */
export const INVALID_ECOSYSTEM_RECOVERY =
  'Call osv_list_ecosystems to see valid ecosystem strings, then retry with the correct value.';

/** Match the package tool's error message before the framework attaches recovery. */
export function invalidEcosystemMessage(ecosystem: string): string {
  return `Ecosystem "${ecosystem}" is not recognized by OSV.`;
}

function batchQueryRejection(ecosystem: string, detail: string, original = detail): string {
  if (
    detail === 'invalid ecosystem' ||
    detail === 'rpc error: code = InvalidArgument desc = invalid ecosystem'
  ) {
    return `${invalidEcosystemMessage(ecosystem)} ${INVALID_ECOSYSTEM_RECOVERY}`;
  }
  return original;
}

/** Default maximum concurrent outbound requests in {@link OsvApiService.queryBatch}. */
const DEFAULT_BATCH_CONCURRENCY = 10;

/**
 * Default cap on OSV result pages {@link OsvApiService.queryPackage} will follow
 * before marking a result truncated. OSV can time-slice a query and return a
 * bare `next_page_token` with no vulns.
 */
const DEFAULT_MAX_QUERY_PAGES = 10;

/** Bound all query stages below the SDK's default 60-second request deadline. */
const QUERY_DEADLINE_MS = 50_000;

interface QueryDeadline {
  ctx: Context;
  expired: () => boolean;
  reason: DOMException;
  stop: () => void;
}

type AdvisoryLookup =
  { record: RawOsvVulnerability } | { error: McpError | string; absent: boolean };

/** State shared by the sequential row reads within one batch results page. */
export interface BatchPageOperation {
  advisoryLookups: Map<string, AdvisoryLookup>;
  deadline: QueryDeadline;
  kevCatalog?: KevCatalogResult;
}

/** Start the total query budget separately from caller cancellation. The owner stops its timer. */
export function startQueryDeadline(ctx: Context): QueryDeadline {
  const deadline = new AbortController();
  const reason = new DOMException('OSV query exceeded its 50-second deadline.', 'TimeoutError');
  const timer = setTimeout(() => deadline.abort(reason), QUERY_DEADLINE_MS);
  return {
    ctx: { ...ctx, signal: AbortSignal.any([ctx.signal, deadline.signal]) },
    expired: () => deadline.signal.aborted,
    reason,
    stop: () => clearTimeout(timer),
  };
}

interface QueryFindings<T> {
  nextCursor?: string;
  truncated: boolean;
  vulns: T[];
}

interface BatchTarget {
  error: McpError | string | null;
  pageBudget: { remaining: number };
  pages: Array<{ ids: string[]; nextToken: string | undefined }>;
  pkg: ResolvedPackage;
}

const MAX_OSV_BATCH_QUERIES = 1000;

/** Validate positional preflight records before missing fields can be interpreted as clean. */
const BatchResponseSchema = z.object({
  results: z.array(
    z.object({
      vulns: z
        .array(z.object({ id: z.string().min(1), modified: z.string().optional() }))
        .optional(),
      next_page_token: z.string().optional(),
    }),
  ),
});

// ---------------------------------------------------------------------------
// Normalization helpers
// ---------------------------------------------------------------------------

/**
 * Convert a raw OSV event array into ordered {@link OsvRangeEvent} tuples. Each
 * raw event object carries exactly one boundary key; iteration order is preserved
 * so multiple introduced/fixed intervals survive instead of collapsing to one.
 */
function extractEvents(events: RawOsvEvent[]): OsvRangeEvent[] {
  const out: OsvRangeEvent[] = [];
  for (const evt of events) {
    if (evt.introduced !== undefined) out.push({ type: 'introduced', value: evt.introduced });
    else if (evt.fixed !== undefined) out.push({ type: 'fixed', value: evt.fixed });
    else if (evt.last_affected !== undefined)
      out.push({ type: 'last_affected', value: evt.last_affected });
    else if (evt.limit !== undefined) out.push({ type: 'limit', value: evt.limit });
  }
  return out;
}

/**
 * Extract all flat affected ranges from an affected array. Package-less entries
 * (e.g. GIT-range-only CVE records) are surfaced with empty packageName/ecosystem
 * rather than dropped, so no affected source range is silently lost. Each range
 * carries the ordered `events` array, the GIT `repo`, and the parent entry's
 * explicit `versions` alongside the collapsed introduced/fixed/lastAffected view.
 */
function extractAffectedRanges(affected: RawOsvAffected[] | undefined): OsvAffectedRange[] {
  const out: OsvAffectedRange[] = [];
  for (const entry of affected ?? []) {
    const pkgName = entry.package?.name ?? '';
    const ecosystem = entry.package?.ecosystem ?? '';
    const versions = entry.versions ?? [];
    for (const range of entry.ranges ?? []) {
      const rangeType = range.type ?? '';
      const events = range.events ?? [];
      let introduced: string | undefined;
      let fixed: string | undefined;
      let lastAffected: string | undefined;
      for (const evt of events) {
        if (evt.introduced !== undefined) introduced = evt.introduced;
        if (evt.fixed !== undefined) fixed = evt.fixed;
        if (evt.last_affected !== undefined) lastAffected = evt.last_affected;
      }
      const rangeEntry: OsvAffectedRange = {
        packageName: pkgName,
        ecosystem,
        rangeType,
        events: extractEvents(events),
        versions,
      };
      if (introduced !== undefined) rangeEntry.introduced = introduced;
      if (fixed !== undefined) rangeEntry.fixed = fixed;
      if (lastAffected !== undefined) rangeEntry.lastAffected = lastAffected;
      if (range.repo !== undefined) rangeEntry.repo = range.repo;
      out.push(rangeEntry);
    }
  }
  return out;
}

/**
 * Every `fixed` event of the SEMVER/ECOSYSTEM ranges on the entries matching the queried
 * package, deduplicated in record order. GIT ranges carry commit hashes, not versions, and
 * stay visible only in `affectedRanges`. No fallback: with no matching entry the list is empty.
 */
function extractFixedVersions(matching: RawOsvAffected[]): string[] {
  const seen = new Set<string>();
  for (const entry of matching) {
    for (const range of entry.ranges ?? []) {
      if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') continue;
      for (const evt of range.events ?? []) {
        if (evt.fixed !== undefined) seen.add(evt.fixed);
      }
    }
  }
  return [...seen];
}

/**
 * The RustSec informational kind shared by every entry matching the queried package. A matching
 * entry without one, or with another kind, leaves it absent: that entry presents the advisory as
 * an ordinary vulnerability. No matching entry, no kind.
 */
function extractInformational(matching: RawOsvAffected[]): string | undefined {
  let kind: string | undefined;
  for (const entry of matching) {
    const value =
      RawOsvAffectedDatabaseFieldsSchema.parse(entry.database_specific)?.informational ?? undefined;
    if (value === undefined || (kind !== undefined && value !== kind)) return undefined;
    kind = value;
  }
  return kind;
}

/** Copy raw severity entries to their normalized shape. */
function toSeverityEntries(entries: RawOsvSeverity[]): OsvSeverityEntry[] {
  return entries.map((s) => ({ type: s.type, score: s.score }));
}

/**
 * Rebuild free-form metadata with every object's keys sorted, nested objects included; arrays keep
 * their order and every key and value survives. OSV serves these protobuf `Struct` values with
 * their keys in a different order per request, so sorting keeps an identical record byte-identical
 * and a field-page offset on the same key. `Object.fromEntries` defines own properties, so keys
 * such as `"__proto__"` stay own data.
 */
function canonicalMetadata(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalMetadata);
  if (value === null || typeof value !== 'object') return value;
  const object = value as Record<string, unknown>;
  return Object.fromEntries(
    Object.keys(object)
      .sort()
      .map((key) => [key, canonicalMetadata(object[key])]),
  );
}

/**
 * Normalize a raw vuln record into a typed OsvVulnerability. `severityScope` is the set of
 * affected entries whose package-level severity may label the record — every entry unless a
 * package query narrows it.
 */
function normalizeVuln(
  raw: RawOsvVulnerability,
  severityScope: RawOsvAffected[] | undefined = raw.affected,
): OsvVulnerability {
  const affectedRanges = extractAffectedRanges(raw.affected);
  const severity = toSeverityEntries(raw.severity ?? []);

  // Package-less entries (GIT-range-only CVE records) are surfaced with empty
  // packageName/ecosystem — they carry the only affected source range and must
  // not be dropped. Each range keeps the ordered events, GIT repo, and explicit
  // versions in addition to the collapsed introduced/fixed/lastAffected scalars.
  const affected = (raw.affected ?? []).map((a) => ({
    packageName: a.package?.name ?? '',
    ecosystem: a.package?.ecosystem ?? '',
    ...(a.package?.purl ? { purl: a.package.purl } : {}),
    ...(a.severity?.length ? { severity: toSeverityEntries(a.severity) } : {}),
    ...(a.ecosystem_specific === undefined
      ? {}
      : { ecosystem_specific: canonicalMetadata(a.ecosystem_specific) }),
    ...(a.database_specific === undefined
      ? {}
      : { database_specific: canonicalMetadata(a.database_specific) }),
    versions: a.versions ?? [],
    ranges: (a.ranges ?? []).map((r) => {
      const events = r.events ?? [];
      const out: OsvVulnerability['affected'][number]['ranges'][number] = {
        rangeType: r.type ?? '',
        events: extractEvents(events),
        ...(r.database_specific === undefined
          ? {}
          : { database_specific: canonicalMetadata(r.database_specific) }),
      };
      for (const evt of events) {
        if (evt.introduced !== undefined) out.introduced = evt.introduced;
        if (evt.fixed !== undefined) out.fixed = evt.fixed;
        if (evt.last_affected !== undefined) out.lastAffected = evt.last_affected;
      }
      if (r.repo !== undefined) out.repo = r.repo;
      return out;
    }),
  }));

  const references = (raw.references ?? []).map((ref) => ({
    type: ref.type ?? '',
    url: ref.url ?? '',
  }));
  // Credit is a schema-typed message, so code order alone fixes its key order.
  const credits = (raw.credits ?? []).map(({ name, contact, type }) => ({
    name,
    ...(contact === undefined ? {} : { contact }),
    ...(type === undefined ? {} : { type }),
  }));

  return {
    id: raw.id,
    summary: raw.summary ?? '',
    details: raw.details ?? '',
    aliases: raw.aliases ?? [],
    ...(raw.upstream === undefined ? {} : { upstream: raw.upstream }),
    ...(raw.related === undefined ? {} : { related: raw.related }),
    published: raw.published ?? '',
    modified: raw.modified ?? '',
    severity,
    ...deriveSeverity(raw, severityScope),
    affected,
    cweIds: RawOsvDatabaseFieldsSchema.parse(raw.database_specific)?.cwe_ids ?? [],
    references,
    ...(credits.length ? { credits } : {}),
    ...(raw.database_specific === undefined
      ? {}
      : { database_specific: canonicalMetadata(raw.database_specific) }),
    schemaVersion: raw.schema_version ?? '',
    affectedRanges,
    ...(raw.withdrawn ? { withdrawn: raw.withdrawn } : {}),
  };
}

/**
 * Normalize a vuln returned for a package query, scoping the package-level fields to the
 * queried package targets: `fixedVersions`, `informational`, and the affected entries a severity
 * label may come from.
 */
function normalizePackageVuln(
  raw: RawOsvVulnerability,
  matchTargets: readonly PackageQuery[],
): OsvPackageVulnerability {
  const matching = (raw.affected ?? []).filter((a) =>
    matchTargets.some((target) => matchesAffectedEntry(a, target)),
  );
  const informational = extractInformational(matching);
  return {
    ...normalizeVuln(raw, matching),
    fixedVersions: extractFixedVersions(matching),
    ...(informational === undefined ? {} : { informational }),
  };
}

/** Trim a package-query vuln to a batch-output brief. */
function toBrief(vuln: OsvPackageVulnerability): BatchVulnBrief {
  return {
    id: vuln.id,
    summary: vuln.summary,
    aliases: vuln.aliases,
    ...(vuln.upstream === undefined ? {} : { upstream: vuln.upstream }),
    severityLabel: vuln.severityLabel,
    severitySource: vuln.severitySource,
    ...(vuln.informational === undefined ? {} : { informational: vuln.informational }),
    ...(vuln.knownExploited === undefined ? {} : { knownExploited: vuln.knownExploited }),
    fixedVersions: vuln.fixedVersions,
  };
}

// ---------------------------------------------------------------------------
// Response validation
// ---------------------------------------------------------------------------

/** Validate a record before normalization reads it; a failure names the advisory. */
function parseAdvisory(record: unknown, id: string): RawOsvVulnerability {
  const parsed = RawOsvVulnerabilitySchema.safeParse(record);
  if (!parsed.success) {
    throw serviceUnavailable(
      `OSV returned a malformed record for advisory ${id}.`,
      { id },
      { cause: parsed.error },
    );
  }
  return parsed.data;
}

/**
 * Validate a `GET /v1/vulns/{id}` body. OSV echoes the requested ID byte for byte on a 200, so a
 * body with another ID or none is not the advisory asked for.
 */
function requestedAdvisory(id: string, status: number, data: unknown): RawOsvVulnerability {
  if (status !== 200 || (data as { id?: unknown } | null)?.id !== id) {
    throw serviceUnavailable(`OSV could not retrieve advisory ${id}.`, { id, status });
  }
  return parseAdvisory(data, id);
}

/** Validate a `POST /v1/query` page, then each advisory on it. */
function parseQueryPage(data: unknown): {
  records: RawOsvVulnerability[];
  nextToken: string | undefined;
} {
  const page = RawOsvQueryPageSchema.safeParse(data);
  if (!page.success) {
    throw serviceUnavailable('OSV API returned a malformed query page.', undefined, {
      cause: page.error,
    });
  }
  const records = (page.data.vulns ?? []).map((record) => {
    const id = (record as { id?: unknown } | null)?.id;
    if (typeof id !== 'string' || !id) {
      throw serviceUnavailable('OSV API returned an advisory without an ID.');
    }
    return parseAdvisory(record, id);
  });
  return { records, nextToken: page.data.next_page_token || undefined };
}

// ---------------------------------------------------------------------------
// Service class
// ---------------------------------------------------------------------------

/** Construction options for {@link OsvApiService}. */
export interface OsvApiServiceOptions {
  /** Maximum concurrent outbound batch requests. Defaults to {@link DEFAULT_BATCH_CONCURRENCY}. */
  batchConcurrency?: number;
  /** Per-fetch timeout for CISA KEV catalog requests in milliseconds. Defaults to 8000. */
  kevTimeoutMs?: number;
  /** Maximum OSV result pages followed per package in either query path. Defaults to {@link DEFAULT_MAX_QUERY_PAGES}. */
  maxQueryPages?: number;
  /** HTTP request timeout in milliseconds. Defaults to {@link DEFAULT_REQUEST_TIMEOUT_MS}. */
  timeoutMs?: number;
}

export class OsvApiService {
  private readonly timeoutMs: number;
  private readonly batchConcurrency: number;
  private readonly maxQueryPages: number;
  private readonly cisaKev: CisaKevClient;

  constructor(options: OsvApiServiceOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.batchConcurrency = options.batchConcurrency ?? DEFAULT_BATCH_CONCURRENCY;
    this.maxQueryPages = options.maxQueryPages ?? DEFAULT_MAX_QUERY_PAGES;
    this.cisaKev = new CisaKevClient(
      options.kevTimeoutMs === undefined ? undefined : { timeoutMs: options.kevTimeoutMs },
    );
  }

  private async enrichPackageVulnsWithKev(
    vulns: OsvPackageVulnerability[],
    ctx: Context,
    skipFetch = false,
  ): Promise<{ vulns: OsvPackageVulnerability[]; knownExploitedCatalogUnavailable?: true }> {
    if (!hasCveCandidates(vulns)) return { vulns };
    const catalog = await this.cisaKev.getCatalog(ctx, { skipFetch });
    if (!catalog.available) return { vulns, knownExploitedCatalogUnavailable: true };
    return {
      vulns: vulns.map((vuln) => {
        const knownExploited = matchKnownExploited(vuln, catalog.entries);
        return knownExploited === undefined ? vuln : { ...vuln, knownExploited };
      }),
    };
  }

  /** Query a full Git commit, retaining record-wide severity and source ranges. */
  async queryCommit(
    commit: string,
    ctx: Context,
    cursor?: string,
  ): Promise<QueryFindings<OsvVulnerability> | { invalid: true; message: string }> {
    const identity = { commit: commit.toLowerCase() };
    const token = cursor === undefined ? undefined : decodeQueryCursor(identity, cursor);
    const result = await this.fetchQueryPages({ commit }, ctx, token);
    if ('invalid' in result) return result;
    const { vulns, nextToken } = result;
    return {
      vulns: vulns.map((record) => normalizeVuln(record)),
      truncated: nextToken !== undefined,
      ...(nextToken === undefined ? {} : { nextCursor: encodeQueryCursor(identity, nextToken) }),
    };
  }

  /**
   * Query one package at a pin or across versions (null).
   * Returns the full vulnerability list or an empty array when none found; each vuln's
   * `fixedVersions` is scoped to the queried package.
   * Throws for network errors; returns { invalid: true } when OSV returns HTTP 400 (invalid ecosystem).
   */
  async queryPackage(
    name: string,
    ecosystem: string,
    version: string | null,
    ctx: Context,
    identifier?: PackageLookup,
    cursor?: string,
  ): Promise<
    | (QueryFindings<OsvPackageVulnerability> &
        Partial<UbuntuSourceResolution> & {
          invalid: false;
          knownExploitedCatalogUnavailable?: true;
          unverifiedEcosystemSuffix?: true;
          versionOrderingUnavailable?: true;
        })
    | { invalid: true; message: string }
  > {
    const pkg = identifier ?? { name, ecosystem, version };
    const body = packageBody(pkg);
    const continuation = cursor === undefined ? undefined : decodePackageContinuation(pkg, cursor);
    if (ubuntuMappingRelease(pkg) && continuation?.version !== 1) {
      return this.queryMultiTargetPackage(pkg, ctx, 'ubuntu', continuation);
    }
    const targets = staticTargets(pkg);
    if (targets !== undefined && continuation?.version !== 1) {
      return this.queryMultiTargetPackage(pkg, ctx, targets, continuation);
    }
    if (continuation?.version === 2) throw invalidCursor();
    const matchTargets = targets ?? singleMatchTargets(pkg);
    // Bind the cursor to the requested pin even when local filtering omits it on the wire.
    const fetched = await this.fetchQueryPages(wireQueryBody(pkg), ctx, continuation?.token);
    if ('invalid' in fetched) return fetched;
    const truncated = fetched.nextToken !== undefined;
    const local = matchLocally(pkg, fetched.vulns, !truncated);
    const normalized = (local?.records ?? fetched.vulns).map((record) =>
      normalizePackageVuln(record, matchTargets),
    );
    const { vulns, knownExploitedCatalogUnavailable } = await this.enrichPackageVulnsWithKev(
      normalized,
      ctx,
      fetched.deadlineExpired,
    );
    return {
      vulns,
      truncated,
      ...(fetched.nextToken === undefined
        ? {}
        : { nextCursor: encodeQueryCursor(body, fetched.nextToken) }),
      invalid: false,
      ...(knownExploitedCatalogUnavailable ? { knownExploitedCatalogUnavailable } : {}),
      ...(pkg.unverifiedEcosystemSuffix ? { unverifiedEcosystemSuffix: true as const } : {}),
      ...orderingUnavailable(local),
    };
  }

  private resolveUbuntu(packages: PackageLookup[], ctx: Context) {
    return resolveUbuntuSources(
      packages,
      (body) => postJson('/v1experimental/ubuntu/binary-to-source', body, this.timeoutMs, ctx),
      ctx.signal,
    );
  }

  private async ubuntuPackageResolution(
    pkg: PackageLookup,
    ctx: Context,
    continuation?: Extract<PackageContinuation, { version: 2 }>,
  ): Promise<UbuntuSourceResolution> {
    if (!ubuntuMappingRelease(pkg)) throw invalidCursor();
    if (
      continuation?.sourceResolutionUnavailable &&
      continuation.sources.length === 1 &&
      continuation.sources[0]?.name === pkg.name
    ) {
      return { sourceNames: [pkg.name], sourceResolutionUnavailable: true };
    }
    if (continuation?.sourceResolutionUnavailable) throw invalidCursor();
    const resolutions = await this.resolveUbuntu([pkg], ctx);
    const resolution = resolutions.get(pkg);
    if (resolution instanceof McpError) throw resolution;
    if (!resolution) throw new Error('Missing resolution for release-qualified Ubuntu package.');
    if (continuation) {
      if (resolution.sourceResolutionUnavailable) {
        throw serviceUnavailable('Ubuntu source resolution is required to resume this OSV cursor.');
      }
      if (
        continuation.sources.length !== resolution.sourceNames.length ||
        continuation.sources.some(({ name }, index) => name !== resolution.sourceNames[index])
      ) {
        throw invalidCursor();
      }
    }
    return resolution;
  }

  private async queryMultiTargetPackage(
    pkg: PackageLookup,
    ctx: Context,
    mode: 'ubuntu' | readonly PackageQuery[],
    continuation?: Extract<PackageContinuation, { version: 2 }>,
  ) {
    if (mode !== 'ubuntu' && continuation !== undefined) {
      validateTargetContinuation(mode, continuation);
    }
    const deadline = startQueryDeadline(ctx);
    const records = new Map<string, RawOsvVulnerability>();
    const originalBody = packageBody(pkg);
    let wireTargets: readonly PackageQuery[];
    let matchTargets: readonly PackageQuery[];
    let ubuntuResolution: UbuntuSourceResolution | undefined;
    let expectedWireEco: string | undefined;
    let sources: SourceCheckpoint[];
    let deadlineExpired = false;
    let versionOrderingUnavailable = false;
    try {
      if (mode === 'ubuntu') {
        const resolution = await this.ubuntuPackageResolution(pkg, deadline.ctx, continuation);
        const wireEco = ubuntuQueryEcosystem(pkg.ecosystem);
        expectedWireEco = ubuntuWireEcosystem(pkg.ecosystem);
        wireTargets = resolution.sourceNames.map((name) => ({ name, ecosystem: wireEco }));
        matchTargets = resolution.sourceNames.map((name) => ({ name, ecosystem: pkg.ecosystem }));
        ubuntuResolution = resolution;
      } else {
        wireTargets = mode;
        matchTargets = mode;
      }
      sources = continuation?.sources ?? wireTargets.map(({ name }) => ({ name }));
      let completed = false;
      const pageBudget = { remaining: this.maxQueryPages };
      for (const [index, source] of sources.entries()) {
        ctx.signal.throwIfAborted();
        if (pageBudget.remaining === 0) break;
        if (deadline.expired()) {
          if (!completed) throw timeout(deadline.reason.message);
          break;
        }
        if (source.token === null) continue;
        // biome-ignore lint/style/noNonNullAssertion: sources length matches wireTargets length
        const target = wireTargets[index]!;
        const targetPkg: PackageLookup = {
          name: target.name,
          ecosystem: target.ecosystem,
          version: pkg.version,
        };
        try {
          const result = await this.fetchQueryPages(
            wireQueryBody(targetPkg),
            ctx,
            source.token,
            deadline,
            pageBudget,
          );
          if ('invalid' in result) return result;
          const local = matchLocally(targetPkg, result.vulns, result.nextToken === undefined);
          if (local?.versionOrderingUnavailable) versionOrderingUnavailable = true;
          for (const record of local?.records ?? result.vulns) {
            if (!records.has(record.id)) records.set(record.id, record);
          }
          source.token = result.nextToken ?? null;
          completed = true;
        } catch (error) {
          ctx.signal.throwIfAborted();
          if (!deadline.expired() || !completed) throw error;
          break;
        }
      }
      deadlineExpired = deadline.expired();
    } catch (error) {
      ctx.signal.throwIfAborted();
      if (deadline.expired()) throw timeout(deadline.reason.message, {}, { cause: error });
      throw error;
    } finally {
      deadline.stop();
    }
    const truncated = sources.some(({ token }) => token !== null);
    const normalized = [...records.values()].map((record) =>
      normalizePackageVuln(record, matchTargets),
    );
    const { vulns, knownExploitedCatalogUnavailable } = await this.enrichPackageVulnsWithKev(
      normalized,
      ctx,
      deadlineExpired,
    );
    return {
      invalid: false as const,
      vulns,
      truncated,
      ...(ubuntuResolution === undefined ? {} : { sourceNames: ubuntuResolution.sourceNames }),
      ...(knownExploitedCatalogUnavailable ? { knownExploitedCatalogUnavailable } : {}),
      ...(ubuntuResolution?.sourceResolutionUnavailable
        ? { sourceResolutionUnavailable: ubuntuResolution.sourceResolutionUnavailable }
        : {}),
      ...(pkg.unverifiedEcosystemSuffix ? { unverifiedEcosystemSuffix: true as const } : {}),
      ...(versionOrderingUnavailable ? { versionOrderingUnavailable: true as const } : {}),
      ...(truncated
        ? {
            nextCursor: encodeSourceCursor(
              originalBody,
              sources,
              ubuntuResolution?.sourceResolutionUnavailable,
              expectedWireEco,
            ),
          }
        : {}),
    };
  }

  private async fetchQueryPages(
    body: object,
    ctx: Context,
    token?: string,
    operationDeadline?: QueryDeadline,
    pageBudget = { remaining: this.maxQueryPages },
  ): Promise<
    | { vulns: RawOsvVulnerability[]; nextToken: string | undefined; deadlineExpired: boolean }
    | { invalid: true; message: string }
  > {
    let pageToken = token;
    const deadline = operationDeadline ?? startQueryDeadline(ctx);
    const vulns: RawOsvVulnerability[] = [];
    let completed = 0;
    try {
      for (; pageBudget.remaining > 0; completed++) {
        const { status, data } = await postJson(
          '/v1/query',
          { ...body, ...(pageToken ? { page_token: pageToken } : {}) },
          this.timeoutMs,
          deadline.ctx,
        );
        if (status === 400) {
          if (data.message.toLowerCase() === 'invalid cursor') throw invalidCursor();
          return { invalid: true, message: data.message };
        }
        const { records, nextToken } = parseQueryPage(data);
        vulns.push(...records);
        pageBudget.remaining--;
        pageToken = nextToken;
        if (!pageToken) break;
      }
    } catch (error) {
      ctx.signal.throwIfAborted();
      if (!deadline.expired()) throw error;
      if (!completed || !pageToken) throw timeout(deadline.reason.message, {}, { cause: error });
    } finally {
      if (operationDeadline === undefined) deadline.stop();
    }
    return { vulns, nextToken: pageToken, deadlineExpired: deadline.expired() };
  }

  /**
   * Fetch the full record for a single OSV vulnerability ID.
   * Returns `{ found: false, aliases }` on HTTP 404 (naming any alias IDs OSV
   * reported in the 404 payload); throws when OSV serves no record for a 200 response.
   */
  async getVulnerability(id: string, ctx: Context): Promise<VulnerabilityLookupResult> {
    const { status, data } = await getJson(
      `/v1/vulns/${encodeURIComponent(id)}`,
      this.timeoutMs,
      ctx,
      { readNotFoundBody: true },
    );
    if (status === 404) return { found: false, aliases: parseNotFoundAliases(data) };
    return { found: true, vulnerability: normalizeVuln(requestedAdvisory(id, status, data)) };
  }

  /** Fetch one advisory and retain the original package matcher for fixes and severity. */
  async getPackageVulnerability(
    id: string,
    query: PackageLookup,
    ctx: Context,
    cursor?: string,
  ): Promise<
    {
      advisory: OsvPackageVulnerability | null;
      knownExploitedCatalogUnavailable?: true;
    } & Partial<UbuntuSourceResolution>
  > {
    const continuation =
      cursor === undefined ? undefined : decodePackageContinuation(query, cursor);
    const isUbuntu = ubuntuMappingRelease(query) !== undefined;
    const targets = isUbuntu ? undefined : staticTargets(query);
    if (continuation?.version === 2 && !isUbuntu) {
      if (targets !== undefined) {
        validateTargetContinuation(targets, continuation);
      } else {
        throw invalidCursor();
      }
    }
    const deadline = startQueryDeadline(ctx);
    let resolution: UbuntuSourceResolution | undefined;
    let normalized: OsvPackageVulnerability | null = null;
    let deadlineExpired = false;
    try {
      if (isUbuntu && continuation?.version !== 1) {
        resolution = await this.ubuntuPackageResolution(query, deadline.ctx, continuation);
      }
      const { status, data } = await getJson(
        `/v1/vulns/${encodeURIComponent(id)}`,
        this.timeoutMs,
        deadline.ctx,
      );
      if (status === 404) return { advisory: null };
      const matchTargets =
        resolution !== undefined
          ? resolution.sourceNames.map((name) => ({ name, ecosystem: query.ecosystem }))
          : (targets ?? singleMatchTargets(query));
      normalized = normalizePackageVuln(requestedAdvisory(id, status, data), matchTargets);
      deadlineExpired = deadline.expired();
    } catch (error) {
      ctx.signal.throwIfAborted();
      if (deadline.expired()) throw timeout(deadline.reason.message, {}, { cause: error });
      throw error;
    } finally {
      deadline.stop();
    }
    const { vulns, knownExploitedCatalogUnavailable } = await this.enrichPackageVulnsWithKev(
      [normalized],
      ctx,
      deadlineExpired,
    );
    return {
      advisory: vulns[0] ?? normalized,
      ...resolution,
      ...(knownExploitedCatalogUnavailable ? { knownExploitedCatalogUnavailable } : {}),
    };
  }

  /**
   * Positional native ID preflight with per-call raw advisory enrichment. Each row normalizes
   * shared records against its own package. Validation recovery, pagination and detail work
   * share a bounded request pool and operation deadline; caller cancellation propagates.
   */
  async queryBatch(
    packages: PackageIdentifier[],
    ctx: Context,
    operation?: BatchPageOperation,
  ): Promise<
    Array<
      {
        name: string;
        ecosystem: string;
        version: string;
        purl?: string;
        releaseName?: string;
        rubygemsPlatform?: string;
        error: string | null;
        knownExploitedCatalogUnavailable?: true;
        lookupFailure?: McpError;
        unverifiedEcosystemSuffix?: true;
        versionOrderingUnavailable?: true;
      } & QueryFindings<BatchVulnBrief> &
        Partial<UbuntuSourceResolution>
    >
  > {
    const deadline = operation?.deadline ?? startQueryDeadline(ctx);
    const batchCtx = deadline.ctx;
    const { signal } = batchCtx;
    const inputs = packages.map((input) => {
      let pkg: ResolvedPackage;
      let error: McpError | string | null = null;
      try {
        pkg = resolvePackage(input);
      } catch (cause) {
        pkg = {
          name: input.name ?? '',
          ecosystem: input.ecosystem ?? '',
          version: input.version ?? '',
          ...(input.purl === undefined ? {} : { purl: input.purl }),
        };
        error = cause instanceof Error ? cause.message : String(cause);
      }
      return {
        pkg,
        error,
      };
    });
    const rawRecords = new Map<string, RawOsvVulnerability>();
    const message = (error: unknown) => (error instanceof Error ? error.message : String(error));
    const lookupError = (error: unknown) => (error instanceof McpError ? error : message(error));
    const detailErrors = new Map<string, McpError | string>();
    /** Listed IDs whose `GET /v1/vulns/{id}` answered 404: OSV no longer serves the record. */
    const absentRecords = new Set<string>();
    const checkCancelled = () => ctx.signal.throwIfAborted();
    const latestToken = (target: BatchTarget) => target.pages.at(-1)?.nextToken;
    const failedRow = (pkg: ResolvedPackage, error: McpError | string, truncated: boolean) => ({
      ...pkg,
      vulns: [],
      error: typeof error === 'string' ? error : error.message,
      ...(typeof error === 'string' ? {} : { lookupFailure: error }),
      truncated,
      ...orderingUnavailable(matchLocally(pkg, [], false)),
    });
    const bodyFor = (row: BatchTarget) => {
      const token = latestToken(row);
      return { ...wireQueryBody(row.pkg), ...(token ? { page_token: token } : {}) };
    };
    const pool = async <T>(items: T[], run: (item: T) => Promise<void>) => {
      let cursor = 0;
      await Promise.all(
        Array.from({ length: Math.min(this.batchConcurrency, items.length) }, async () => {
          while (cursor < items.length) {
            checkCancelled();
            if (signal.aborted) break;
            // biome-ignore lint/style/noNonNullAssertion: cursor is bounded by items.length
            await run(items[cursor++]!);
          }
        }),
      );
    };
    const fallback = async (unresolved: BatchTarget[]) => {
      await pool(unresolved, async (row) => {
        try {
          while (row.pageBudget.remaining > 0) {
            signal.throwIfAborted();
            row.pageBudget.remaining--;
            const { status, data } = await postJson(
              '/v1/query',
              bodyFor(row),
              this.timeoutMs,
              batchCtx,
            );
            if (status === 400) {
              row.error = batchQueryRejection(row.pkg.ecosystem, data.message);
              return;
            }
            const { records, nextToken } = parseQueryPage(data);
            const ids = records.map((record) => {
              if (!rawRecords.has(record.id)) rawRecords.set(record.id, record);
              return record.id;
            });
            row.pages.push({ ids, nextToken });
            if (!nextToken) break;
          }
        } catch (error) {
          checkCancelled();
          if (!deadline.expired()) row.error = lookupError(error);
        }
      });
    };
    const hydrate = async (ids: Iterable<string>) => {
      await pool(
        [...new Set(ids)].filter((id) => !rawRecords.has(id) && !detailErrors.has(id)),
        async (id) => {
          let lookup = operation?.advisoryLookups.get(id);
          if (lookup === undefined) {
            let absent = false;
            try {
              const { status, data } = await getJson(
                `/v1/vulns/${encodeURIComponent(id)}`,
                this.timeoutMs,
                batchCtx,
              );
              absent = status === 404;
              lookup = { record: requestedAdvisory(id, status, data) };
            } catch (error) {
              checkCancelled();
              if (deadline.expired()) return;
              lookup = { error: lookupError(error), absent };
            }
            operation?.advisoryLookups.set(id, lookup);
          }
          if ('record' in lookup) {
            rawRecords.set(id, lookup.record);
          } else {
            detailErrors.set(id, lookup.error);
            if (lookup.absent) absentRecords.add(id);
          }
        },
      );
    };
    const queryTargets = async (targets: BatchTarget[]) => {
      let pending = targets.filter((target) => target.pageBudget.remaining > 0);
      let recoveredIndex = false;
      while (pending.length) {
        checkCancelled();
        const reserved = new Map<BatchTarget['pageBudget'], number>();
        const round = pending.filter(({ pageBudget }) => {
          const count = reserved.get(pageBudget) ?? 0;
          if (count === pageBudget.remaining) return false;
          reserved.set(pageBudget, count + 1);
          return true;
        });
        try {
          signal.throwIfAborted();
          const { status, data } = await postJson(
            '/v1/querybatch',
            { queries: round.map(bodyFor) },
            this.timeoutMs,
            batchCtx,
          );
          if (status === 400) {
            const indexMatch = /^error in query at index (\d+):/.exec(data.message);
            const index = indexMatch ? Number(indexMatch[1]) : -1;
            const row = round[index];
            if (indexMatch && row && !recoveredIndex) {
              const detail = data.message.slice(indexMatch[0].length).trimStart();
              row.error = batchQueryRejection(row.pkg.ecosystem, detail, data.message);
              pending = pending.filter((target) => target !== row);
              recoveredIndex = true;
              continue;
            }
            await fallback(pending);
            break;
          }
          const parsed = BatchResponseSchema.safeParse(data);
          if (!parsed.success || parsed.data.results.length !== round.length) {
            throw serviceUnavailable('OSV API returned a malformed or misaligned batch response.', {
              status,
            });
          }
          const pageIds = parsed.data.results.flatMap((result, i) => {
            // biome-ignore lint/style/noNonNullAssertion: validated positional cardinality
            const row = round[i]!;
            const ids = (result.vulns ?? []).map(({ id }) => id);
            row.pages.push({ ids, nextToken: result.next_page_token || undefined });
            row.pageBudget.remaining--;
            return ids;
          });
          if (pageIds.length > 0) await hydrate(pageIds);
          pending = pending.filter(
            (row) => row.pageBudget.remaining > 0 && (row.pages.length === 0 || latestToken(row)),
          );
        } catch (error) {
          checkCancelled();
          if (!deadline.expired()) for (const row of pending) row.error = lookupError(error);
          break;
        }
      }
    };
    try {
      const resolutions = await this.resolveUbuntu(
        inputs.filter(({ error }) => !error).map(({ pkg }) => pkg),
        batchCtx,
      ).catch((error: unknown) => {
        checkCancelled();
        if (!deadline.expired()) throw error;
        return new Map<ResolvedPackage, UbuntuSourceResolution | McpError>();
      });
      const rows = inputs.map(({ pkg, error }) => {
        const resolution = resolutions.get(pkg);
        const failure = error ?? (resolution instanceof McpError ? resolution : null);
        const mapping = resolution instanceof McpError ? undefined : resolution;
        let rowTargets: BatchTarget[] = [];
        let matchTargets: readonly PackageQuery[] = [];
        let expectedWireEco: string | undefined;
        let multiTarget = false;
        if (failure === null) {
          const pageBudget = { remaining: this.maxQueryPages };
          const toTarget = (targetPkg: ResolvedPackage): BatchTarget => ({
            pkg: targetPkg,
            pageBudget,
            pages: [],
            error: null,
          });
          if (mapping !== undefined) {
            const wireEco = ubuntuQueryEcosystem(pkg.ecosystem);
            expectedWireEco = ubuntuWireEcosystem(pkg.ecosystem);
            rowTargets = mapping.sourceNames.map((name) =>
              toTarget({ name, ecosystem: wireEco, version: pkg.version }),
            );
            matchTargets = mapping.sourceNames.map((name) => ({ name, ecosystem: pkg.ecosystem }));
            multiTarget = true;
          } else {
            const multiTargets = staticTargets(pkg);
            if (multiTargets !== undefined) {
              rowTargets = multiTargets.map((target) =>
                toTarget({ name: target.name, ecosystem: target.ecosystem, version: pkg.version }),
              );
              matchTargets = multiTargets;
              multiTarget = true;
            } else {
              rowTargets = [toTarget(pkg)];
              matchTargets = singleMatchTargets(pkg);
            }
          }
        }
        return {
          pkg,
          targets: rowTargets,
          mapping,
          matchTargets,
          expectedWireEco,
          multiTarget,
          failure,
        };
      });
      const targets = rows.flatMap((row) => row.targets);
      for (let offset = 0; offset < targets.length; offset += MAX_OSV_BATCH_QUERIES) {
        await queryTargets(targets.slice(offset, offset + MAX_OSV_BATCH_QUERIES));
      }
      // A locally matched target cannot evaluate a listed advisory OSV no longer serves. /v1/query
      // returns records inline, so the target re-reads its package there, as osv_query_package does.
      const reread = deadline.expired()
        ? []
        : targets.filter(
            (target) =>
              needsLocalVersionMatch(target.pkg.ecosystem) &&
              target.pages.some((page) => page.ids.some((id) => absentRecords.has(id))),
          );
      for (const target of reread) {
        target.pages = [];
        target.error = null;
        target.pageBudget.remaining = this.maxQueryPages;
      }
      await fallback(reread);
      checkCancelled();
      const builtRows = rows.map(
        ({
          pkg,
          targets: rowTargets,
          mapping,
          matchTargets,
          expectedWireEco,
          multiTarget,
          failure,
        }) => {
          if (failure) return failedRow(pkg, failure, false);
          const truncated = rowTargets.some((target) => Boolean(latestToken(target)));
          const rowRecords = new Map<string, RawOsvVulnerability>();
          let error: McpError | string | null = null;
          let hasCheckpoint = false;
          let versionOrderingUnavailable = false;
          const sources: SourceCheckpoint[] = [];
          for (const target of rowTargets) {
            error ??= target.error;
            let checkpoint: (typeof target.pages)[number] | undefined;
            const targetIds = new Set<string>();
            for (const page of target.pages) {
              const missing = page.ids.find((id) => !rawRecords.has(id));
              if (missing !== undefined) {
                error ??= detailErrors.get(missing) ?? null;
                break;
              }
              for (const id of page.ids) targetIds.add(id);
              checkpoint = page;
            }
            hasCheckpoint ||= checkpoint !== undefined;
            const token = checkpoint === undefined ? undefined : (checkpoint.nextToken ?? null);
            sources.push({ name: target.pkg.name, token });
            if (error === null && checkpoint !== undefined) {
              // biome-ignore lint/style/noNonNullAssertion: all IDs have records or a detail error above
              const targetRecords = [...targetIds].map((id) => rawRecords.get(id)!);
              const local = matchLocally(target.pkg, targetRecords, token === null);
              if (local?.versionOrderingUnavailable) versionOrderingUnavailable = true;
              for (const record of local?.records ?? targetRecords) {
                if (!rowRecords.has(record.id)) rowRecords.set(record.id, record);
              }
            }
          }
          if (!hasCheckpoint && deadline.expired()) error ??= timeout(deadline.reason.message);
          if (error) return { ...failedRow(pkg, error, truncated), ...mapping };
          const token = sources[0]?.token;
          // The cursor stays bound to the versioned query while the wire query may omit the version.
          const nextCursor = multiTarget
            ? sources.some((source) => source.token !== null)
              ? encodeSourceCursor(
                  packageBody(pkg),
                  sources,
                  mapping?.sourceResolutionUnavailable,
                  expectedWireEco,
                )
              : undefined
            : token
              ? encodeQueryCursor(packageBody(pkg), token)
              : undefined;
          // Hydration validated every record, so normalization cannot fail on upstream data here.
          const vulns = [...rowRecords.values()].map((record) =>
            toBrief(normalizePackageVuln(record, matchTargets)),
          );
          return {
            ...pkg,
            ...mapping,
            vulns,
            error: null,
            truncated: nextCursor !== undefined,
            ...(nextCursor === undefined ? {} : { nextCursor }),
            ...(versionOrderingUnavailable ? { versionOrderingUnavailable: true as const } : {}),
          };
        },
      );

      const needsKev = builtRows.some((row) => row.error === null && hasCveCandidates(row.vulns));
      if (!needsKev) return builtRows;

      let kevCatalog = operation?.kevCatalog;
      if (kevCatalog === undefined) {
        kevCatalog = await this.cisaKev.getCatalog(ctx, { skipFetch: deadline.expired() });
        if (operation !== undefined) operation.kevCatalog = kevCatalog;
      }
      if (!kevCatalog.available) {
        return builtRows.map((row) =>
          row.error === null && hasCveCandidates(row.vulns)
            ? { ...row, knownExploitedCatalogUnavailable: true as const }
            : row,
        );
      }
      const catalogEntries = kevCatalog.entries;
      return builtRows.map((row) => {
        if (row.error !== null || !hasCveCandidates(row.vulns)) return row;
        return {
          ...row,
          vulns: row.vulns.map((vuln) => {
            const knownExploited = matchKnownExploited(vuln, catalogEntries);
            return knownExploited === undefined ? vuln : { ...vuln, knownExploited };
          }),
        };
      });
    } finally {
      if (operation === undefined) deadline.stop();
    }
  }
}

// ---------------------------------------------------------------------------
// Init / accessor pattern
// ---------------------------------------------------------------------------

let _service: OsvApiService | undefined;

export function initOsvApiService(options?: OsvApiServiceOptions): void {
  _service = new OsvApiService(options);
}

export function getOsvApiService(): OsvApiService {
  if (!_service) {
    throw new Error('OsvApiService not initialized — call initOsvApiService() in setup()');
  }
  return _service;
}

export type {
  BatchVulnBrief,
  KnownExploitedMatch,
  OsvAffectedRange,
  OsvPackageVulnerability,
  OsvRangeEvent,
  OsvVulnerability,
};
