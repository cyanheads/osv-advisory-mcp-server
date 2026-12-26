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
    'Read-only, keyless access to OSV.dev for packages and full Git commits. Discover canonical ecosystem names with osv_list_ecosystems; known bases normalize case, recognized tuple suffix aliases resolve to their release or variant, and bases such as npm take no suffix. For exposure checks, supply exactly one version by tuple or PURL. To monitor advisories across versions, use osv_query_package with all_versions: true and omit the version. This cannot establish installed-version exposure or withdrawal. Check withdrawn on previously seen IDs using osv_get_vulnerability. Prefer osv_query_batch for dependency audits and submit remaining input using summary.nextInputOffset. Use returned advisory IDs with osv_get_vulnerability for full records. Resume upstream matching with nextCursor as cursor; batch rows resume through osv_query_package. For field retrieval, repeat the original query and its input cursor, if any, with the announced page. Check row errors, incomplete upstream results, unavailable version ordering or source resolution, unverified ecosystem suffixes, and omitted fields before concluding a scan is clean. CVE-shaped aliases and upstream IDs compose with nist-nvd-mcp-server for CVSS scoring and CISA KEV status; keep those relationships separate. vulnCount counts every advisory; distinctVulnCount and sameAs group advisories that share an ID or alias, never through upstream or related IDs.',

  setup() {
    const { requestTimeoutMs, batchConcurrency, maxQueryPages } = getServerConfig();
    initOsvApiService({ timeoutMs: requestTimeoutMs, batchConcurrency, maxQueryPages });
  },
});
