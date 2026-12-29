/**
 * @fileoverview Live OSV.dev records saved under tests/fixtures/osv/, plus an HTTP stub
 * that serves them to a real OsvApiService so tool tests exercise normalization end to end.
 * @module tests/helpers/osv-fixtures
 */

import { readFileSync } from 'node:fs';
import { vi } from 'vitest';
import type { ReleaseVerification } from '@/mcp-server/tools/inconclusive-result.js';
import {
  type DepsDevTarget,
  normalizeDepsDevKey,
} from '@/services/deps-dev/deps-dev-normalizer.js';
import { type DepsDevService, initDepsDevService } from '@/services/deps-dev/deps-dev-service.js';
import type { RawOsvVulnerability } from '@/services/osv-api/types.js';

function emptyUbuntuSourceMappings(init?: RequestInit): Response {
  const { binary_names }: { binary_names: string[] } = JSON.parse(String(init?.body));
  return Response.json({ results: binary_names.map(() => ({})) });
}

/**
 * Default offline CISA KEV responder returning an empty catalog so offline OSV tests never hit
 * live `www.cisa.gov` or trigger `knownExploitedCatalogUnavailable`.
 */
export function defaultCisaKevResponse(): Response {
  return Response.json({ vulnerabilities: [] });
}

/**
 * Default offline deps.dev responder returning a valid `found` record for both
 * `GET /v3/systems/...` and `POST /v3alpha/versionbatch` so offline OSV tests never hit the
 * live network or turn clean fixtures into `not_found`/`unchecked`.
 */
export function defaultDepsDevResponse(url: URL, init?: RequestInit): Response {
  if (url.pathname === '/v3alpha/versionbatch') {
    const { requests = [] } = JSON.parse(String(init?.body ?? '{}')) as {
      requests?: Array<{ versionKey: { system: string; name: string; version: string } }>;
    };
    return Response.json({
      responses: requests.map((request) => ({
        request,
        version: {
          versionKey: request.versionKey,
          publishedAt: '2024-01-01T00:00:00Z',
          isDeprecated: false,
          deprecatedReason: '',
        },
      })),
      nextPageToken: '',
    });
  }
  const match = /^\/v3\/systems\/([^/]+)\/packages\/([^/]+)\/versions\/([^/]+)$/.exec(url.pathname);
  if (match) {
    return Response.json({
      versionKey: {
        system: decodeURIComponent(match[1] ?? ''),
        name: decodeURIComponent(match[2] ?? ''),
        version: decodeURIComponent(match[3] ?? ''),
      },
      publishedAt: '2024-01-01T00:00:00Z',
      isDeprecated: false,
      deprecatedReason: '',
    });
  }
  return new Response('unexpected deps.dev request', { status: 500 });
}

/**
 * Default offline RubyGems.org v2 responder returning HTTP 404 when a test explicitly forces a
 * deps.dev 404 without providing a custom RubyGems stub.
 */
export function defaultRubyGemsResponse(_url: URL): Response {
  return new Response('This version could not be found.', { status: 404 });
}

/** Create an in-memory mock `DepsDevService` that marks every eligible bare target `found`. */
export function createFoundDepsDevMock(): Pick<
  DepsDevService,
  'verifyRelease' | 'verifyBatch' | 'clearCache'
> {
  const found: ReleaseVerification = { status: 'found' };
  return {
    verifyRelease: vi.fn(async (target: DepsDevTarget) =>
      normalizeDepsDevKey(target) ? found : undefined,
    ),
    verifyBatch: vi.fn(async (targets: readonly DepsDevTarget[]) =>
      targets.map((target) => (normalizeDepsDevKey(target) ? found : undefined)),
    ),
    clearCache: vi.fn(),
  };
}

/** Load a saved live OSV record (`GET /v1/vulns/{id}` shape) by ID. */
export function loadOsvRecord(id: string): RawOsvVulnerability {
  return JSON.parse(
    readFileSync(new URL(`../fixtures/osv/${id}.json`, import.meta.url), 'utf8'),
  ) as RawOsvVulnerability;
}

/** Queried package as sent in a `POST /v1/query` body. */
export interface QueriedPackage {
  ecosystem: string;
  name: string;
}

/** A `POST /v1/query` request body as the service sent it. */
export interface QueryRequestBody {
  package: QueriedPackage;
  page_token?: string;
  version: string;
}

type HostResponder = (url: URL, init?: RequestInit) => Response | Promise<Response>;

interface AuxiliaryResponders {
  cisaKev?: HostResponder;
  depsDev?: HostResponder;
  rubyGems?: HostResponder;
}

function stubAuxiliaryRequest(
  parsed: URL,
  init: RequestInit | undefined,
  responders?: AuxiliaryResponders,
): Promise<Response> | undefined {
  if (parsed.hostname === 'www.cisa.gov') {
    return Promise.resolve(
      responders?.cisaKev ? responders.cisaKev(parsed, init) : defaultCisaKevResponse(),
    );
  }
  if (parsed.hostname === 'api.deps.dev') {
    return Promise.resolve(
      responders?.depsDev ? responders.depsDev(parsed, init) : defaultDepsDevResponse(parsed, init),
    );
  }
  if (parsed.hostname === 'rubygems.org') {
    return Promise.resolve(
      responders?.rubyGems ? responders.rubyGems(parsed, init) : defaultRubyGemsResponse(parsed),
    );
  }
  if (parsed.pathname === '/v1experimental/ubuntu/binary-to-source') {
    return Promise.resolve(emptyUbuntuSourceMappings(init));
  }
  return undefined;
}

/**
 * Serve full queries, native ID preflight and advisory GETs from `records`, stubbing deps.dev
 * as `found` and CISA KEV as empty by default; return submitted OSV package query bodies in order.
 */
export function captureOsvQueries(
  records: RawOsvVulnerability[],
  options?: AuxiliaryResponders,
): QueryRequestBody[] {
  initDepsDevService();
  const bodies: QueryRequestBody[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      const auxiliary = stubAuxiliaryRequest(parsed, init, options);
      if (auxiliary) return auxiliary;
      const path = parsed.pathname;
      if (path.startsWith('/v1/vulns/')) {
        const id = decodeURIComponent(path.slice('/v1/vulns/'.length));
        return Promise.resolve(Response.json(records.find((record) => record.id === id)));
      }
      const body = JSON.parse(String(init?.body));
      if (body.queries) {
        bodies.push(...body.queries);
        return Promise.resolve(
          Response.json({
            results: body.queries.map(() => ({
              vulns: records.map(({ id, modified }) => ({ id, modified })),
            })),
          }),
        );
      }
      bodies.push(body as QueryRequestBody);
      return Promise.resolve(Response.json({ vulns: records }));
    }),
  );
  return bodies;
}

/**
 * Serve package queries and native ID preflight with `query`'s records, retaining
 * raw advisories for subsequent GETs and stubbing deps.dev as `found` and CISA KEV as empty by
 * default. An explicit `vuln` overrides detail lookup.
 */
export function stubOsvApi(
  responders: AuxiliaryResponders & {
    query?: (pkg: QueriedPackage) => RawOsvVulnerability[];
    vuln?: RawOsvVulnerability;
  },
): void {
  initDepsDevService();
  const records = new Map<string, RawOsvVulnerability>();
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string | URL, init?: RequestInit) => {
      const parsed = new URL(String(url));
      const auxiliary = stubAuxiliaryRequest(parsed, init, responders);
      if (auxiliary) return auxiliary;
      const path = parsed.pathname;
      if (path === '/v1/querybatch' && responders.query) {
        const body = JSON.parse(String(init?.body)) as { queries: QueryRequestBody[] };
        return Promise.resolve(
          Response.json({
            results: body.queries.map((query) => {
              const vulns = responders.query!(query.package);
              for (const record of vulns) records.set(record.id!, record);
              return { vulns: vulns.map(({ id, modified }) => ({ id, modified })) };
            }),
          }),
        );
      }
      if (path === '/v1/query' && responders.query) {
        const body = JSON.parse(String(init?.body)) as { package: QueriedPackage };
        return Promise.resolve(Response.json({ vulns: responders.query(body.package) }));
      }
      if (path.startsWith('/v1/vulns/')) {
        const record =
          responders.vuln ?? records.get(decodeURIComponent(path.slice('/v1/vulns/'.length)));
        if (record) return Promise.resolve(Response.json(record));
      }
      return Promise.reject(new Error(`Unexpected OSV request: ${init?.method ?? 'GET'} ${path}`));
    }),
  );
}
