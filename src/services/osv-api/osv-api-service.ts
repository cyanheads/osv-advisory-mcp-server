/**
 * @fileoverview Service wrapping the OSV.dev REST API v1.
 * Handles HTTP fetch, timeout, retry, error body parsing, and normalization of
 * raw API responses to typed domain objects.
 * @module services/osv-api/osv-api-service
 */

import { type Context, z } from '@cyanheads/mcp-ts-core';
import { McpError, serviceUnavailable, timeout } from '@cyanheads/mcp-ts-core/errors';
import { fetchWithTimeout, withRetry } from '@cyanheads/mcp-ts-core/utils';
import { DEFAULT_REQUEST_TIMEOUT_MS } from '@/config/server-config.js';
import { matchesQueriedPackage, type PackageQuery } from './affected-match.js';
import {
  type LocalVersionMatch,
  matchVersionLocally,
  needsLocalVersionMatch,
} from './local-version-match.js';
import {
  type PackageIdentifier,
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
  type OsvAffectedRange,
  type OsvApiError,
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
} from './ubuntu-source-resolution.js';

const OSV_BASE_URL = 'https://api.osv.dev';

function decodePackageContinuation(pkg: ResolvedPackage, cursor: string): PackageContinuation {
  const legacyUbuntuBody =
    pkg.purl !== undefined && pkg.wirePurl === undefined && ubuntuMappingRelease(pkg.ecosystem)
      ? packageBody({ ...pkg, wirePurl: pkg.purl })
      : undefined;
  return decodePackageCursor(packageBody(pkg), cursor, legacyUbuntuBody);
}

/** The package query OSV receives: without a version where versions are matched locally. */
function wireQueryBody(pkg: ResolvedPackage) {
  return needsLocalVersionMatch(pkg.ecosystem)
    ? { package: { name: pkg.name, ecosystem: pkg.ecosystem } }
    : packageBody(pkg);
}

/**
 * The records a version-less query returned that cover the queried version, for an ecosystem
 * whose versions are matched locally; undefined where OSV matched the version itself. `complete`
 * is false when the lookup stopped before the last page or failed.
 */
function matchLocally(pkg: ResolvedPackage, records: RawOsvVulnerability[], complete: boolean) {
  return needsLocalVersionMatch(pkg.ecosystem)
    ? matchVersionLocally(records, pkg, pkg.version, complete)
    : undefined;
}

/** The result flag for a local match that left an advisory undecided. */
function orderingUnavailable(match: LocalVersionMatch | undefined) {
  return match?.versionOrderingUnavailable ? { versionOrderingUnavailable: true as const } : {};
}

/** Recovery for a package query whose ecosystem OSV does not recognize. */
export const INVALID_ECOSYSTEM_RECOVERY =
  'Call osv_list_ecosystems to see valid ecosystem strings, then retry with the correct value.';

/** Match the package tool's error message before the framework attaches recovery. */
export function invalidEcosystemMessage(ecosystem: string): string {
  return `Ecosystem "${ecosystem}" is not recognized by OSV.`;
}

function batchQueryRejection(
  ecosystem: string,
  detail: string | undefined,
  original = detail,
): string {
  if (
    detail === 'invalid ecosystem' ||
    detail === 'rpc error: code = InvalidArgument desc = invalid ecosystem'
  ) {
    return `${invalidEcosystemMessage(ecosystem)} ${INVALID_ECOSYSTEM_RECOVERY}`;
  }
  return original ?? 'Invalid package query.';
}

/** Default maximum concurrent outbound requests in {@link OsvApiService.queryBatch}. */
const DEFAULT_BATCH_CONCURRENCY = 10;

/**
 * Default cap on OSV result pages {@link OsvApiService.queryPackage} will follow
 * before marking a result truncated. OSV can time-slice a query and return a
 * bare `next_page_token` with no vulns.
 */
const DEFAULT_MAX_QUERY_PAGES = 10;

/** Maximum retries after the initial request. */
const MAX_RETRIES = 2;

/** Base delay for exponential backoff. */
const BASE_DELAY_MS = 500;

/** Bound all query stages below the SDK's default 60-second request deadline. */
const QUERY_DEADLINE_MS = 50_000;

interface QueryDeadline {
  ctx: Context;
  expired: () => boolean;
  reason: DOMException;
  stop: () => void;
}

type AdvisoryLookup =
  | { record: RawOsvVulnerability }
  | { error: McpError | string; absent: boolean };

/** State shared by the sequential row reads within one batch results page. */
export interface BatchPageOperation {
  advisoryLookups: Map<string, AdvisoryLookup>;
  deadline: QueryDeadline;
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
 * queried package: `fixedVersions`, `informational`, and the affected entries a severity label
 * may come from.
 */
function normalizePackageVuln(
  raw: RawOsvVulnerability,
  query: PackageQuery,
  sourceNames?: string[],
): OsvPackageVulnerability {
  const matching = (raw.affected ?? []).filter((a) =>
    sourceNames === undefined
      ? matchesQueriedPackage(a.package, query)
      : sourceNames.some((name) => matchesQueriedPackage(a.package, { ...query, name })),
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
    ...(vuln.informational === undefined ? {} : { informational: vuln.informational }),
    fixedVersions: vuln.fixedVersions,
  };
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

/** Parse an OSV response body, preserving malformed upstream payloads as typed failures. */
function parseJson(text: string, url: string): unknown {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw serviceUnavailable('OSV API returned malformed JSON.', { url }, { cause: error });
  }
}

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

/** Fetch and parse JSON with framework timeout, cancellation, status, and retry handling. */
function requestJson(
  url: string,
  init: RequestInit,
  expectedStatuses: number[],
  timeoutMs: number,
  ctx: Context,
): Promise<{ status: number; data: unknown }> {
  return withRetry(
    async () => {
      ctx.signal.throwIfAborted();
      try {
        const response = await fetchWithTimeout(url, timeoutMs, ctx, {
          ...init,
          expectedStatuses,
          signal: ctx.signal,
        });
        const text = await response.text();
        ctx.signal.throwIfAborted();
        return { status: response.status, data: parseJson(text, url) };
      } catch (error) {
        ctx.signal.throwIfAborted();
        if (!(error instanceof McpError)) throw error;
        const status = error.data?.status;
        if (
          typeof status !== 'number' ||
          !expectedStatuses.includes(status) ||
          typeof error.data?.body !== 'string'
        ) {
          throw error;
        }
        return { status, data: parseJson(error.data.body, url) };
      }
    },
    {
      operation: 'OsvApiService.requestJson',
      context: ctx,
      baseDelayMs: BASE_DELAY_MS,
      maxRetries: MAX_RETRIES,
      signal: ctx.signal,
    },
  );
}

/** POST JSON to an OSV endpoint, parse the response body. */
function postJson(
  path: string,
  body: unknown,
  timeoutMs: number,
  ctx: Context,
): Promise<{ status: number; data: unknown }> {
  const url = `${OSV_BASE_URL}${path}`;
  return requestJson(
    url,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(body),
    },
    [400],
    timeoutMs,
    ctx,
  );
}

/** GET from an OSV endpoint, parse the response body. */
function getJson(
  path: string,
  timeoutMs: number,
  ctx: Context,
): Promise<{ status: number; data: unknown }> {
  const url = `${OSV_BASE_URL}${path}`;
  return requestJson(
    url,
    { method: 'GET', headers: { Accept: 'application/json' } },
    [404],
    timeoutMs,
    ctx,
  );
}

// ---------------------------------------------------------------------------
// Service class
// ---------------------------------------------------------------------------

/** Construction options for {@link OsvApiService}. */
export interface OsvApiServiceOptions {
  /** Maximum concurrent outbound batch requests. Defaults to {@link DEFAULT_BATCH_CONCURRENCY}. */
  batchConcurrency?: number;
  /** Maximum OSV result pages followed per package in either query path. Defaults to {@link DEFAULT_MAX_QUERY_PAGES}. */
  maxQueryPages?: number;
  /** HTTP request timeout in milliseconds. Defaults to {@link DEFAULT_REQUEST_TIMEOUT_MS}. */
  timeoutMs?: number;
}

export class OsvApiService {
  private readonly timeoutMs: number;
  private readonly batchConcurrency: number;
  private readonly maxQueryPages: number;

  constructor(options: OsvApiServiceOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.batchConcurrency = options.batchConcurrency ?? DEFAULT_BATCH_CONCURRENCY;
    this.maxQueryPages = options.maxQueryPages ?? DEFAULT_MAX_QUERY_PAGES;
  }

  /** Query a full Git commit, retaining record-wide severity and source ranges. */
  async queryCommit(
    commit: string,
    ctx: Context,
    cursor?: string,
  ): Promise<QueryFindings<OsvVulnerability> | { invalid: true; message: string }> {
    const identity = { commit: commit.toLowerCase() };
    const token = cursor === undefined ? undefined : decodeQueryCursor(identity, cursor);
    return await this.queryPages(
      { commit },
      (record) => normalizeVuln(record),
      ctx,
      token,
      identity,
    );
  }

  /**
   * Query vulnerabilities for a single package+version.
   * Returns the full vulnerability list or an empty array when none found; each vuln's
   * `fixedVersions` is scoped to the queried package.
   * Throws for network errors; returns { invalid: true } when OSV returns HTTP 400 (invalid ecosystem).
   */
  async queryPackage(
    name: string,
    ecosystem: string,
    version: string,
    ctx: Context,
    identifier?: ResolvedPackage,
    cursor?: string,
  ): Promise<
    | (QueryFindings<OsvPackageVulnerability> &
        Partial<UbuntuSourceResolution> & {
          invalid: false;
          versionOrderingUnavailable?: true;
        })
    | { invalid: true; message: string }
  > {
    const pkg = identifier ?? { name, ecosystem, version };
    const body = packageBody(pkg);
    const continuation = cursor === undefined ? undefined : decodePackageContinuation(pkg, cursor);
    if (ubuntuMappingRelease(ecosystem) && continuation?.version !== 1) {
      return this.queryUbuntuPackage(pkg, ctx, continuation);
    }
    if (continuation?.version === 2) throw invalidCursor();
    const query: PackageQuery = { name, ecosystem };
    // The cursor stays bound to the versioned query while the wire query may omit the version.
    const result = await this.queryPages(
      wireQueryBody(pkg),
      (record) => record,
      ctx,
      continuation?.token,
      body,
    );
    if ('invalid' in result) return result;
    const local = matchLocally(pkg, result.vulns, !result.truncated);
    return {
      ...result,
      vulns: (local?.records ?? result.vulns).map((record) => normalizePackageVuln(record, query)),
      invalid: false,
      ...orderingUnavailable(local),
    };
  }

  private resolveUbuntu(packages: ResolvedPackage[], ctx: Context) {
    return resolveUbuntuSources(
      packages,
      (body) => postJson('/v1experimental/ubuntu/binary-to-source', body, this.timeoutMs, ctx),
      ctx.signal,
    );
  }

  private async ubuntuPackageResolution(
    pkg: ResolvedPackage,
    ctx: Context,
    continuation?: Extract<PackageContinuation, { version: 2 }>,
  ): Promise<UbuntuSourceResolution> {
    if (!ubuntuMappingRelease(pkg.ecosystem)) throw invalidCursor();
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

  private async queryUbuntuPackage(
    pkg: ResolvedPackage,
    ctx: Context,
    continuation?: Extract<PackageContinuation, { version: 2 }>,
  ) {
    const deadline = startQueryDeadline(ctx);
    const records = new Map<string, RawOsvVulnerability>();
    const originalBody = packageBody(pkg);
    try {
      const { sourceNames, sourceResolutionUnavailable } = await this.ubuntuPackageResolution(
        pkg,
        deadline.ctx,
        continuation,
      );
      const sources: SourceCheckpoint[] =
        continuation?.sources ?? sourceNames.map((name) => ({ name }));
      let completed = false;
      const pageBudget = { remaining: this.maxQueryPages };
      for (const source of sources) {
        if (pageBudget.remaining === 0) break;
        if (source.token === null) continue;
        const body = packageBody({
          name: source.name,
          ecosystem: pkg.ecosystem,
          version: pkg.version,
        });
        try {
          const result = await this.fetchQueryPages(
            body,
            (record) => record,
            ctx,
            source.token,
            deadline,
            pageBudget,
          );
          if ('invalid' in result) return result;
          for (const record of result.vulns) records.set(record.id, record);
          source.token = result.nextToken ?? null;
          completed = true;
        } catch (error) {
          ctx.signal.throwIfAborted();
          if (!deadline.expired() || !completed) throw error;
          break;
        }
      }
      const truncated = sources.some(({ token }) => token !== null);
      return {
        invalid: false as const,
        vulns: [...records.values()].map((record) =>
          normalizePackageVuln(record, pkg, sourceNames),
        ),
        truncated,
        sourceNames,
        ...(sourceResolutionUnavailable ? { sourceResolutionUnavailable } : {}),
        ...(truncated
          ? { nextCursor: encodeSourceCursor(originalBody, sources, sourceResolutionUnavailable) }
          : {}),
      };
    } catch (error) {
      ctx.signal.throwIfAborted();
      if (deadline.expired()) throw timeout(deadline.reason.message, {}, { cause: error });
      throw error;
    } finally {
      deadline.stop();
    }
  }

  private async queryPages<T>(
    body: object,
    normalize: (record: RawOsvVulnerability) => T,
    ctx: Context,
    token?: string,
    identity = body,
  ): Promise<QueryFindings<T> | { invalid: true; message: string }> {
    const result = await this.fetchQueryPages(body, normalize, ctx, token);
    if ('invalid' in result) return result;
    const { vulns, nextToken } = result;
    return {
      vulns,
      truncated: nextToken !== undefined,
      ...(nextToken === undefined ? {} : { nextCursor: encodeQueryCursor(identity, nextToken) }),
    };
  }

  private async fetchQueryPages<T>(
    body: object,
    normalize: (record: RawOsvVulnerability) => T,
    ctx: Context,
    token?: string,
    operationDeadline?: QueryDeadline,
    pageBudget = { remaining: this.maxQueryPages },
  ): Promise<{ vulns: T[]; nextToken: string | undefined } | { invalid: true; message: string }> {
    let pageToken = token;
    const deadline = operationDeadline ?? startQueryDeadline(ctx);
    const vulns: T[] = [];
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
          const { message } = data as OsvApiError;
          if (message?.trim().toLowerCase() === 'invalid cursor') throw invalidCursor();
          return { invalid: true, message: message ?? 'Invalid OSV query.' };
        }
        if (status !== 200)
          throw serviceUnavailable(`OSV API returned HTTP ${status}.`, { status });
        const { records, nextToken } = parseQueryPage(data);
        for (const record of records) vulns.push(normalize(record));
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
    return { vulns, nextToken: pageToken };
  }

  /**
   * Fetch the full record for a single OSV vulnerability ID.
   * Returns null when the ID does not exist (HTTP 404); throws when OSV serves no record for it.
   */
  async getVulnerability(id: string, ctx: Context): Promise<OsvVulnerability | null> {
    const { status, data } = await getJson(
      `/v1/vulns/${encodeURIComponent(id)}`,
      this.timeoutMs,
      ctx,
    );
    if (status === 404) return null;
    return normalizeVuln(requestedAdvisory(id, status, data));
  }

  /** Fetch one advisory and retain the original package matcher for fixes and severity. */
  async getPackageVulnerability(
    id: string,
    query: ResolvedPackage,
    ctx: Context,
    cursor?: string,
  ): Promise<{ advisory: OsvPackageVulnerability | null } & Partial<UbuntuSourceResolution>> {
    const continuation =
      cursor === undefined ? undefined : decodePackageContinuation(query, cursor);
    const deadline = startQueryDeadline(ctx);
    try {
      const resolution =
        continuation?.version === 2
          ? await this.ubuntuPackageResolution(query, deadline.ctx, continuation)
          : continuation === undefined && ubuntuMappingRelease(query.ecosystem)
            ? await this.ubuntuPackageResolution(query, deadline.ctx)
            : undefined;
      const { status, data } = await getJson(
        `/v1/vulns/${encodeURIComponent(id)}`,
        this.timeoutMs,
        deadline.ctx,
      );
      if (status === 404) return { advisory: null };
      return {
        advisory: normalizePackageVuln(
          requestedAdvisory(id, status, data),
          query,
          resolution?.sourceNames,
        ),
        ...resolution,
      };
    } catch (error) {
      ctx.signal.throwIfAborted();
      if (deadline.expired()) throw timeout(deadline.reason.message, {}, { cause: error });
      throw error;
    } finally {
      deadline.stop();
    }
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
        error: string | null;
        lookupFailure?: McpError;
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
              row.error = batchQueryRejection(row.pkg.ecosystem, (data as OsvApiError).message);
              return;
            }
            if (status !== 200)
              throw serviceUnavailable(`OSV API returned HTTP ${status}.`, { status });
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
            const error = data as OsvApiError;
            const indexMatch = /^error in query at index (\d+):/.exec(error.message ?? '');
            const index = indexMatch ? Number(indexMatch[1]) : -1;
            const row = round[index];
            if (indexMatch && row && !recoveredIndex) {
              const detail = error.message.slice(indexMatch[0].length).trimStart();
              row.error = batchQueryRejection(row.pkg.ecosystem, detail, error.message);
              pending = pending.filter((target) => target !== row);
              recoveredIndex = true;
              continue;
            }
            await fallback(pending);
            break;
          }
          const parsed = BatchResponseSchema.safeParse(data);
          if (status !== 200 || !parsed.success || parsed.data.results.length !== round.length) {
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
        const pageBudget = { remaining: this.maxQueryPages };
        const targets: BatchTarget[] = failure
          ? []
          : (mapping?.sourceNames ?? [pkg.name]).map((name) => ({
              pkg:
                mapping === undefined
                  ? pkg
                  : { name, ecosystem: pkg.ecosystem, version: pkg.version },
              pageBudget,
              pages: [],
              error: null,
            }));
        return { pkg, targets, mapping, failure };
      });
      const targets = rows.flatMap((row) => row.targets);
      for (let offset = 0; offset < targets.length; offset += MAX_OSV_BATCH_QUERIES) {
        await queryTargets(targets.slice(offset, offset + MAX_OSV_BATCH_QUERIES));
      }
      // A locally matched row cannot evaluate a listed advisory OSV no longer serves. /v1/query
      // returns records inline, so the row re-reads its package there, as osv_query_package does.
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
      return rows.map(({ pkg, targets: rowTargets, mapping, failure }) => {
        if (failure) return failedRow(pkg, failure, false);
        const truncated = rowTargets.some((target) => Boolean(latestToken(target)));
        const ids = new Set<string>();
        let error: McpError | string | null = null;
        let hasCheckpoint = false;
        const sources: SourceCheckpoint[] = [];
        for (const target of rowTargets) {
          error ??= target.error;
          let checkpoint: (typeof target.pages)[number] | undefined;
          for (const page of target.pages) {
            const missing = page.ids.find((id) => !rawRecords.has(id));
            if (missing !== undefined) {
              error ??= detailErrors.get(missing) ?? null;
              break;
            }
            for (const id of page.ids) ids.add(id);
            checkpoint = page;
          }
          hasCheckpoint ||= checkpoint !== undefined;
          sources.push({
            name: target.pkg.name,
            token: checkpoint === undefined ? undefined : (checkpoint.nextToken ?? null),
          });
        }
        if (!hasCheckpoint && deadline.expired()) error ??= timeout(deadline.reason.message);
        if (error) return { ...failedRow(pkg, error, truncated), ...mapping };
        // biome-ignore lint/style/noNonNullAssertion: all IDs have records or a detail error above
        const records = [...ids].map((id) => rawRecords.get(id)!);
        const token = sources[0]?.token;
        // The cursor stays bound to the versioned query while the wire query may omit the version.
        const nextCursor = mapping
          ? sources.some((source) => source.token !== null)
            ? encodeSourceCursor(packageBody(pkg), sources, mapping.sourceResolutionUnavailable)
            : undefined
          : token
            ? encodeQueryCursor(packageBody(pkg), token)
            : undefined;
        const local = matchLocally(pkg, records, nextCursor === undefined);
        // Hydration validated every record, so normalization cannot fail on upstream data here.
        const vulns = (local?.records ?? records).map((record) =>
          toBrief(normalizePackageVuln(record, pkg, mapping?.sourceNames)),
        );
        return {
          ...pkg,
          ...mapping,
          vulns,
          error: null,
          truncated: nextCursor !== undefined,
          ...(nextCursor === undefined ? {} : { nextCursor }),
          ...orderingUnavailable(local),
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
  OsvAffectedRange,
  OsvPackageVulnerability,
  OsvRangeEvent,
  OsvVulnerability,
};
