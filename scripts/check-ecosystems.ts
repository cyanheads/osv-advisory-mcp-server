#!/usr/bin/env bun
/**
 * @fileoverview Drift check for the `osv_list_ecosystems` catalog. The catalog is every
 * member of the OSV schema's `$defs.ecosystemName` enum that live `POST /v1/query`
 * accepts, plus `GIT`. This script fetches `validation/schema.json`, probes every enum
 * member, `GIT`, and every catalog entry against OSV.dev, and scans OSV's listed exports
 * for suffixed package ecosystems on bases that the server treats as unsuffixed:
 *
 *   add      — in the schema (or GIT), accepted, missing from the catalog
 *   withhold — in the schema, rejected, and not in the catalog
 *   remove   — a catalog entry OSV.dev rejects or the schema no longer lists
 *   suffix drift — a published suffixed ecosystem whose base rejects suffixes
 *
 * Exit codes: 0 in sync (a withhold-only result included), 1 drift, 2 incomplete check.
 *
 * Standalone on purpose, not a devcheck step: its verdict moves with upstream, and
 * `scripts/devcheck.ts` is a framework copy the maintenance sync overwrites.
 * Run with `bun run check:ecosystems` and Python 3 on PATH.
 *
 * @module scripts/check-ecosystems
 */

import { execFile } from 'node:child_process';
import { createWriteStream } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { createInterface } from 'node:readline';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { z } from 'zod';
import {
  NO_SUFFIX_ECOSYSTEMS,
  SUPPORTED_ECOSYSTEMS,
} from '../src/services/osv-api/ecosystem-catalog.js';

export const SCHEMA_URL =
  'https://raw.githubusercontent.com/ossf/osv-schema/main/validation/schema.json';
export const QUERY_URL = 'https://api.osv.dev/v1/query';
const EXPORT_ORIGIN = 'https://osv-vulnerabilities.storage.googleapis.com';
export const EXPORT_INDEX_URL = `${EXPORT_ORIGIN}/ecosystems.txt`;

/** `GIT` is valid through `$defs.ecosystemWithSuffix`, not the named enum. */
const GIT = 'GIT';
const PROBE_CONCURRENCY = 8;
const REQUEST_TIMEOUT_MS = 20_000;
// Large exports can exceed 1 GB. Bound the download and time without scan progress separately.
const ARCHIVE_DOWNLOAD_TIMEOUT_MS = 600_000;
const ARCHIVE_SCAN_IDLE_MS = 600_000;
const runScanner = promisify(execFile);
const scannerPath = fileURLToPath(new URL('./scan-osv-export.py', import.meta.url));
const suffixKeys = z.array(z.string());

/** A catalog entry to drop, and why. */
export interface Removal {
  name: string;
  reason: 'not in the schema' | 'rejected by OSV.dev';
}

/** The three drift lists. */
export interface Classification {
  add: string[];
  remove: Removal[];
  withhold: string[];
}

type SuffixDrift = { base: string; key: string };
type CheckFailure = { kind: 'failed'; request: string; reason: string };
type ExportCheck =
  | { kind: 'scanned'; exportsScanned: number; suffixes: SuffixDrift[] }
  | CheckFailure;

/** Outcome of one check run. */
export type CheckResult =
  | ({
      kind: 'checked';
      probed: number;
      exportsScanned: number;
      suffixes: SuffixDrift[];
    } & Classification)
  | CheckFailure;

type ProbeOutcome = { kind: 'probed'; name: string; accepted: boolean } | CheckFailure;

/** Sort the schema members (plus GIT) and catalog entries into add / withhold / remove. */
export function classifyEcosystems(input: {
  accepted: ReadonlyMap<string, boolean>;
  catalog: readonly string[];
  schema: readonly string[];
}): Classification {
  const candidates = [...new Set([...input.schema, GIT])];
  const inSchema = new Set(candidates);
  const inCatalog = new Set(input.catalog);
  const isAccepted = (name: string) => input.accepted.get(name) === true;

  return {
    add: candidates.filter((name) => isAccepted(name) && !inCatalog.has(name)),
    withhold: candidates.filter((name) => !isAccepted(name) && !inCatalog.has(name)),
    remove: input.catalog.flatMap((name): Removal[] => {
      if (!inSchema.has(name)) return [{ name, reason: 'not in the schema' }];
      if (!isAccepted(name)) return [{ name, reason: 'rejected by OSV.dev' }];
      return [];
    }),
  };
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function fetchSchemaEcosystems(
  fetchFn: typeof fetch,
): Promise<{ kind: 'ok'; names: string[] } | CheckFailure> {
  const request = `GET ${SCHEMA_URL}`;
  try {
    const response = await fetchFn(SCHEMA_URL, {
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) return { kind: 'failed', request, reason: `HTTP ${response.status}` };
    const schema = (await response.json()) as {
      $defs?: { ecosystemName?: { enum?: unknown } };
    };
    const names = schema.$defs?.ecosystemName?.enum;
    if (!Array.isArray(names) || !names.every((name) => typeof name === 'string')) {
      return {
        kind: 'failed',
        request,
        reason: 'no string $defs.ecosystemName.enum in the schema',
      };
    }
    return { kind: 'ok', names };
  } catch (error) {
    return { kind: 'failed', request, reason: describeError(error) };
  }
}

/** 200 → accepted; 400 invalid-ecosystem → rejected; anything else is a failed request. */
async function probeEcosystem(name: string, fetchFn: typeof fetch): Promise<ProbeOutcome> {
  const request = `POST ${QUERY_URL} (ecosystem "${name}")`;
  try {
    const response = await fetchFn(QUERY_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ package: { name: 'x', ecosystem: name }, version: '1.0.0' }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (response.status === 200) return { kind: 'probed', name, accepted: true };
    const body = await response.text();
    if (response.status === 400 && /invalid ecosystem/i.test(body)) {
      return { kind: 'probed', name, accepted: false };
    }
    return { kind: 'failed', request, reason: `HTTP ${response.status} ${body.trim()}` };
  } catch (error) {
    return { kind: 'failed', request, reason: describeError(error) };
  }
}

/** Run `task` over `items` with at most `limit` in flight; results keep input order. */
async function mapBounded<T, R>(
  items: readonly T[],
  limit: number,
  task: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = [];
  let next = 0;
  const worker = async () => {
    for (let index = next++; index < items.length; index = next++) {
      results[index] = await task(items[index] as T);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

/** Validate the official index before deciding that a base has no export. */
async function fetchExportIndex(fetchFn: typeof fetch): Promise<Set<string> | CheckFailure> {
  const request = `GET ${EXPORT_INDEX_URL}`;
  try {
    const response = await fetchFn(EXPORT_INDEX_URL, {
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (response.status !== 200)
      return { kind: 'failed', request, reason: `HTTP ${response.status}` };
    const names = (await response.text())
      .split(/\r?\n/)
      .map((name) => name.trim())
      .filter(Boolean);
    if (names.length === 0 || names.some((name) => /[/\\<>]/.test(name))) {
      return { kind: 'failed', request, reason: 'invalid ecosystem index' };
    }
    return new Set(names);
  } catch (error) {
    return { kind: 'failed', request, reason: describeError(error) };
  }
}

/** Abort on silence; only an advancing count or a transition to record scanning renews the timer. */
export function watchArchiveProgress(
  stderr: NodeJS.ReadableStream,
  controller: AbortController,
  idleMs: number,
  onProgress?: (progress: string) => void,
): () => void {
  const lines = createInterface({ input: stderr });
  const expire = () =>
    controller.abort(new Error(`Archive scan made no progress for ${idleMs} ms.`));
  let timer = setTimeout(expire, idleMs);
  let scanning = false;
  let lastCount = -1;
  lines.on('line', (line) => {
    const match = /^progress: (?:index (\d+)|scan (\d+)\/\d+)$/.exec(line);
    if (!match) return;
    const scanCount = match[2];
    if (scanning && scanCount === undefined) return;
    const count = Number(scanCount ?? match[1]);
    const enteredScan = !scanning && scanCount !== undefined;
    if (!enteredScan && count <= lastCount) return;

    scanning ||= enteredScan;
    lastCount = count;
    clearTimeout(timer);
    timer = setTimeout(expire, idleMs);
    onProgress?.(line.slice('progress: '.length));
  });
  return () => {
    clearTimeout(timer);
    lines.close();
  };
}

async function scanArchive(
  archive: string,
  base: string,
  onProgress?: (progress: string) => void,
): Promise<string[]> {
  const controller = new AbortController();
  const done = runScanner('python3', [scannerPath, archive, base], {
    signal: controller.signal,
  });
  const stderr = done.child.stderr;
  const stop = stderr && watchArchiveProgress(stderr, controller, ARCHIVE_SCAN_IDLE_MS, onProgress);
  try {
    const { stdout } = await done;
    return suffixKeys.parse(JSON.parse(stdout));
  } catch (error) {
    controller.signal.throwIfAborted();
    throw error;
  } finally {
    stop?.();
  }
}

/** Spool one ZIP at a time; the scanner reads entries directly from the archive. */
async function scanExports(
  fetchFn: typeof fetch,
  onProgress?: (base: string, progress: string) => void,
): Promise<ExportCheck> {
  const index = await fetchExportIndex(fetchFn);
  if (!(index instanceof Set)) return index;
  const bases = [...NO_SUFFIX_ECOSYSTEMS].filter((base) => index.has(base)).sort();
  const suffixes: SuffixDrift[] = [];
  for (const base of bases) {
    const url = `${EXPORT_ORIGIN}/${encodeURIComponent(base)}/all.zip`;
    const request = `GET ${url}`;
    let directory: string | undefined;
    try {
      const signal = AbortSignal.timeout(ARCHIVE_DOWNLOAD_TIMEOUT_MS);
      const response = await fetchFn(url, { signal });
      if (response.status !== 200) {
        await response.body?.cancel();
        return { kind: 'failed', request, reason: `HTTP ${response.status}` };
      }
      if (!response.body) return { kind: 'failed', request, reason: 'missing archive body' };
      directory = await mkdtemp(join(tmpdir(), 'osv-export-'));
      const archive = join(directory, 'all.zip');
      await pipeline(Readable.fromWeb(response.body), createWriteStream(archive), { signal });
      const keys = await scanArchive(archive, base, (progress) => onProgress?.(base, progress));
      for (const key of keys) {
        suffixes.push({ base, key });
      }
    } catch (error) {
      return { kind: 'failed', request, reason: describeError(error) };
    } finally {
      if (directory) await rm(directory, { recursive: true, force: true });
    }
  }
  return { kind: 'scanned', exportsScanned: bases.length, suffixes };
}

/** Probe the catalog and scan OSV's exported package ecosystem keys. */
export async function checkEcosystems(options: {
  catalog: readonly string[];
  fetch: typeof fetch;
  onProgress?: (base: string, progress: string) => void;
}): Promise<CheckResult> {
  const schema = await fetchSchemaEcosystems(options.fetch);
  if (schema.kind === 'failed') return schema;

  const candidates = [...new Set([...schema.names, GIT, ...options.catalog])];
  const outcomes = await mapBounded(candidates, PROBE_CONCURRENCY, (name) =>
    probeEcosystem(name, options.fetch),
  );

  const accepted = new Map<string, boolean>();
  for (const outcome of outcomes) {
    if (outcome.kind === 'failed') return outcome;
    accepted.set(outcome.name, outcome.accepted);
  }

  const exports = await scanExports(options.fetch, options.onProgress);
  if (exports.kind === 'failed') return exports;
  return {
    kind: 'checked',
    probed: candidates.length,
    exportsScanned: exports.exportsScanned,
    suffixes: exports.suffixes,
    ...classifyEcosystems({ schema: schema.names, catalog: options.catalog, accepted }),
  };
}

/** 0 in sync or withhold-only, 1 drift, 2 incomplete. */
export function exitCodeFor(result: CheckResult): 0 | 1 | 2 {
  if (result.kind === 'failed') return 2;
  return result.add.length > 0 || result.remove.length > 0 || result.suffixes.length > 0 ? 1 : 0;
}

/** Human-readable report of one check run. */
export function renderReport(result: CheckResult): string {
  if (result.kind === 'failed') {
    return `Ecosystem check FAILED — no report.\n  request: ${result.request}\n  error:   ${result.reason}`;
  }
  const section = (title: string, entries: string[]) =>
    `${title} (${entries.length}):\n${entries.length > 0 ? entries.map((entry) => `  - ${entry}`).join('\n') : '  (none)'}`;
  const verdict = [];
  if (exitCodeFor(result) === 0) {
    verdict.push(
      'In sync — the catalog matches the accepted schema set plus GIT, and no suffix drift was found.',
    );
  }
  if (result.add.length > 0 || result.remove.length > 0) {
    verdict.push(
      'Drift — update SUPPORTED_ECOSYSTEMS in src/services/osv-api/ecosystem-catalog.ts, the listing tool verification date, and the pinning test.',
    );
  }
  if (result.suffixes.length > 0) {
    verdict.push(
      'Drift — review NO_SUFFIX_ECOSYSTEMS in src/services/osv-api/ecosystem-catalog.ts for the affected bases.',
    );
  }
  return [
    `Probed ${result.probed} ecosystems against ${QUERY_URL}.`,
    section('add — in the schema, accepted, missing from the catalog', result.add),
    section('withhold — in the schema, rejected by OSV.dev', result.withhold),
    section(
      'remove — catalog entries OSV.dev rejects or the schema dropped',
      result.remove.map(({ name, reason }) => `${name} — ${reason}`),
    ),
    `Scanned ${result.exportsScanned} OSV exports listed for bases that reject suffixes.`,
    section(
      'suffix drift — published keys for bases that reject suffixes',
      result.suffixes.map(({ base, key }) => `${base} → ${key}`),
    ),
    ...verdict,
  ].join('\n\n');
}

if (import.meta.main) {
  const result = await checkEcosystems({
    catalog: SUPPORTED_ECOSYSTEMS,
    fetch: globalThis.fetch,
    onProgress: (base, progress) => console.error(`${base}: ${progress}`),
  });
  console.log(renderReport(result));
  process.exitCode = exitCodeFor(result);
}
