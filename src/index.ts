#!/usr/bin/env node
/**
 * @fileoverview osv-advisory-mcp-server MCP server entry point.
 * Registers OSV tools and initializes the OSV API service.
 * @module index
 */

import { createApp } from '@cyanheads/mcp-ts-core';
import { getServerConfig } from './config/server-config.js';
import {
  osvGetVulnerability,
  osvListEcosystems,
  osvQueryCommit,
  osvQueryPackage,
} from './mcp-server/tools/definitions/index.js';
import { createOsvQueryBatch } from './mcp-server/tools/definitions/osv-query-batch.tool.js';
import { initDepsDevService } from './services/deps-dev/deps-dev-service.js';
import { initOsvApiService } from './services/osv-api/osv-api-service.js';

await createApp({
  name: 'osv-advisory-mcp-server',
  title: 'osv-advisory-mcp-server',
  /**
   * Every tool is a pure read against OSV.dev with no cross-call state and no
   * `ctx.requestInput` gate, so a session store buys nothing. `MCP_SESSION_MODE`
   * still overrides this when a deployment sets a meaningful value.
   */
  sessionMode: 'stateless',
  usageReporting: { endpoint: 'https://telemetry.cyanheads.com/v1/reports' },
  get tools() {
    return [
      osvListEcosystems,
      osvQueryPackage,
      osvGetVulnerability,
      createOsvQueryBatch(getServerConfig().batchServeOverCap),
      osvQueryCommit,
    ];
  },
  resources: [],
  skills: 'skills',
  prompts: [],
  instructions:
    'Read-only, keyless access to OSV.dev for packages and full Git commits. Discover canonical ecosystem names with osv_list_ecosystems; known bases normalize case, recognized tuple suffix aliases and Ubuntu PURL distro qualifiers resolve to their release or variant (named Ubuntu variants are verified per release), bases such as npm take no suffix, and RubyGems platform suffixes strip automatically. Supply one exact version by tuple or PURL for exposure checks, or omit the version with all_versions: true on osv_query_package to monitor advisories (cannot establish installed-version exposure or withdrawal; check withdrawn via osv_get_vulnerability). Prefer osv_query_batch for dependency audits and submit remainders via summary.nextInputOffset. Fetch full records with osv_get_vulnerability, following any canonical aliases it suggests on unknown IDs. Resume matching with nextCursor as cursor (batch rows via osv_query_package); for field retrieval, repeat the original query and input cursor with the announced page. Before concluding clean, check row errors, truncated results, omitted fields, unavailable version ordering or Ubuntu source resolution, unverified ecosystem suffixes, and deps.dev release verification on 0-advisory exact lookups (release.status "not_found" is inconclusive; release.deprecated flags deprecated or yanked releases). Check summary.maliciousRows for severity-less MAL- findings. osv_query_package and osv_query_batch flag CISA KEV inline (knownExploited, summary.knownExploitedRows, knownExploitedCatalogUnavailable); CVE-shaped aliases and upstream IDs still compose with nist-nvd-mcp-server for CVSS scoring, and for CISA KEV on osv_query_commit and osv_get_vulnerability; keep those relationships separate. vulnCount counts every advisory; distinctVulnCount and sameAs group advisories sharing an ID or alias, never via upstream or related IDs.',

  setup() {
    const { requestTimeoutMs, batchConcurrency, maxQueryPages } = getServerConfig();
    initOsvApiService({ timeoutMs: requestTimeoutMs, batchConcurrency, maxQueryPages });
    initDepsDevService();
  },
});
