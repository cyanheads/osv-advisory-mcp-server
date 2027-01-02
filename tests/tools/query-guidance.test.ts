/**
 * @fileoverview Regression coverage for caller-visible alias and paging guidance.
 * @module tests/tools/query-guidance.test
 */
import { readFileSync } from 'node:fs';
import { z } from '@cyanheads/mcp-ts-core';
import { describe, expect, it } from 'vitest';
import {
  osvGetVulnerability,
  osvQueryBatch,
  osvQueryCommit,
  osvQueryPackage,
} from '@/mcp-server/tools/definitions/index.js';

describe('query guidance', () => {
  it('distinguishes package monitoring from exact checks and withdrawal status', () => {
    for (const text of [osvQueryPackage.description, readFileSync('src/index.ts', 'utf8')]) {
      expect(text).toContain('all_versions: true');
      expect(text).toContain('installed-version exposure');
      expect(text).toContain('withdrawn');
    }
    for (const schema of [
      z.toJSONSchema(osvQueryBatch.input),
      z.toJSONSchema(osvQueryBatch.input, { io: 'input' }),
    ]) {
      expect(schema).not.toHaveProperty('properties.all_versions');
      expect(JSON.stringify(schema)).not.toContain('all_versions');
    }
  });

  it('preserves alias chaining to the available NVD capabilities and inline CISA KEV on query tools', () => {
    for (const [tool, path] of [
      [osvGetVulnerability, 'properties.aliases.description'],
      [osvQueryCommit, 'properties.vulns.items.properties.aliases.description'],
    ] as const) {
      expect(z.toJSONSchema(tool.output)).toHaveProperty(
        path,
        expect.stringMatching(/nist-nvd-mcp-server.*CVSS.*CISA KEV/),
      );
    }
    for (const [tool, path] of [
      [osvQueryPackage, 'properties.vulns.items.properties.aliases.description'],
      [
        osvQueryBatch,
        'properties.results.items.properties.vulns.items.properties.aliases.description',
      ],
    ] as const) {
      expect(z.toJSONSchema(tool.output)).toHaveProperty(
        path,
        expect.stringMatching(/CISA KEV.*knownExploited.*nist-nvd-mcp-server.*CVSS/),
      );
    }
  });

  it('never advertises EPSS as an NVD server capability', () => {
    for (const file of [
      'src/index.ts',
      'src/mcp-server/tools/definitions/osv-get-vulnerability.tool.ts',
      'src/mcp-server/tools/definitions/osv-query-package.tool.ts',
      'src/mcp-server/tools/definitions/osv-query-batch.tool.ts',
    ]) {
      expect(readFileSync(file, 'utf8')).not.toContain('EPSS');
    }
  });

  it('gives the complete paging request recipe on every tool', () => {
    for (const tool of [osvGetVulnerability, osvQueryPackage, osvQueryBatch]) {
      expect(tool.description).toContain('page: overflow.page');
      expect(tool.description).toContain('nextOffset');
      expect(tool.description).toContain('without a revision');
      expect(tool.description).toContain('output page');
      expect(tool.description).not.toContain('eligibility criteria');
    }
  });

  it('removes superseded exact-mode Ubuntu binary mapping restrictions from tool descriptions (#89)', () => {
    expect(osvQueryPackage.description).not.toContain('only package-wide lookups map binaries');
    expect(osvQueryPackage.description).toContain('release-qualified Ubuntu ecosystems');
    expect(osvQueryBatch.description).toContain('Release-qualified Ubuntu tuples');
    expect(z.toJSONSchema(osvQueryBatch.input)).toHaveProperty(
      'properties.packages.description',
      expect.not.stringContaining('Use a source name and release tuple for early releases'),
    );
  });

  it('documents per-release Ubuntu verification, Ubuntu PURL distro scoping, and deps.dev release checks (#93, #94, #97, #111)', () => {
    expect(osvQueryPackage.description).toContain(
      'Both Ubuntu:Pro and recognized named variant suffixes complete :LTS for LTS releases and are verified per release',
    );
    expect(readFileSync('src/index.ts', 'utf8')).toContain(
      'both Ubuntu:Pro and named Ubuntu variants are verified per release',
    );
    expect(osvQueryPackage.description).toContain('codename, or variant-stream');
    expect(osvQueryPackage.description).toContain('deps.dev');
    expect(
      osvQueryPackage.errors?.find((e) => e.reason === 'invalid_ecosystem_suffix')?.when,
    ).toContain('Ubuntu PURL distro qualifier');
    expect(z.toJSONSchema(osvQueryPackage.output)).toHaveProperty(
      'properties.vulns.description',
      expect.stringContaining('verified ecosystem suffix'),
    );
    expect(z.toJSONSchema(osvQueryPackage.output)).toHaveProperty(
      'properties.vulns.description',
      expect.stringContaining('release.status !== "not_found"'),
    );

    expect(osvQueryBatch.description).toContain('codename, or variant stream');
    expect(osvQueryBatch.description).toContain('deps.dev');
    expect(osvQueryBatch.description).toContain('releaseNotFoundRowRanges');
    expect(osvQueryBatch.description).toContain('deprecatedReleaseRowRanges');
    expect(z.toJSONSchema(osvQueryBatch.input)).toHaveProperty(
      'properties.packages.description',
      expect.stringContaining('codename, or variant stream'),
    );
    expect(z.toJSONSchema(osvQueryBatch.output)).toHaveProperty(
      'properties.summary.properties.unverifiedEcosystemSuffixRowRanges.description',
      expect.stringContaining('unverified variant or variant-release stream'),
    );
  });

  it('documents maliciousRows (#98) and inline CISA KEV flagging (#99) on package and batch tools', () => {
    expect(osvQueryPackage.description).toContain('knownExploited');
    expect(osvQueryPackage.description).toContain('knownExploitedCatalogUnavailable');
    expect(osvQueryPackage.description).toMatch(/absence from CISA KEV does not mean unexploited/i);

    expect(osvQueryBatch.description).toContain('summary.maliciousRows');
    expect(osvQueryBatch.description).toContain('summary.knownExploitedRows');
    expect(osvQueryBatch.description).toContain('knownExploitedCatalogUnavailable');
    expect(osvQueryBatch.description).toMatch(/absence from CISA KEV does not mean unexploited/i);
  });

  it('advises callers querying GIT repositories to pass project-page casing on package name (#106)', () => {
    expect(z.toJSONSchema(osvQueryPackage.input)).toHaveProperty(
      'properties.name.description',
      expect.stringMatching(/GIT.*project-page casing/i),
    );
    expect(z.toJSONSchema(osvQueryBatch.input)).toHaveProperty(
      'properties.packages.items.properties.name.description',
      expect.stringMatching(/GIT.*project-page casing/i),
    );
  });

  it('documents GHSA/PYSEC malware caveat on maliciousRows (#105) and pkg:github / unverifiedGitTag guidance (#107)', () => {
    expect(osvQueryBatch.description).toMatch(/GHSA.*PYSEC/i);
    expect(osvQueryBatch.description).toMatch(/does not rule out malware/i);
    expect(z.toJSONSchema(osvQueryBatch.output)).toHaveProperty(
      'properties.summary.properties.maliciousRows.description',
      expect.stringMatching(/does not rule out malware.*GHSA.*PYSEC.*advisory summaries/i),
    );

    expect(osvQueryPackage.description).toContain('pkg:github');
    expect(osvQueryPackage.description).toContain('unverifiedGitTag');
    expect(osvQueryPackage.description).toContain('osv_query_commit');
    expect(z.toJSONSchema(osvQueryPackage.output)).toHaveProperty(
      'properties.vulns.description',
      expect.stringContaining('unverifiedGitTag'),
    );

    expect(osvQueryBatch.description).toContain('pkg:github');
    expect(osvQueryBatch.description).toContain('unverifiedGitTagRowRanges');
    expect(osvQueryBatch.description).toContain('osv_query_commit');
    expect(z.toJSONSchema(osvQueryBatch.output)).toHaveProperty(
      'properties.summary.properties.unverifiedGitTagRowRanges.description',
      expect.stringContaining('GIT'),
    );
  });

  it('documents Canonical slash-form Ubuntu PURLs (#100), Go subpath module checks (#102), RubyGems.org fallback (#103), and server instructions (#105, #107)', () => {
    const instructions = readFileSync('src/index.ts', 'utf8');

    for (const text of [osvQueryPackage.description, osvQueryBatch.description, instructions]) {
      expect(text).toContain('esm-infra/xenial');
      expect(text).toContain('fips-updates/jammy');
      expect(text).toContain('RubyGems.org');
      expect(text).toContain('#subpath');
    }

    expect(z.toJSONSchema(osvQueryBatch.input)).toHaveProperty(
      'properties.packages.description',
      expect.stringContaining('esm-infra/xenial'),
    );
    expect(z.toJSONSchema(osvQueryPackage.output)).toHaveProperty(
      'properties.release.description',
      expect.stringContaining('RubyGems.org'),
    );
    expect(z.toJSONSchema(osvQueryPackage.output)).toHaveProperty(
      'properties.release.properties.status.description',
      expect.stringContaining('RubyGems.org'),
    );
    expect(osvQueryBatch.description).toMatch(/<=20.*429.*unchecked/i);

    expect(instructions).toMatch(/GHSA.*PYSEC/i);
    expect(instructions).toMatch(/does not rule out malware/i);
    expect(instructions).toContain('pkg:github');
    expect(instructions).toContain('unverifiedGitTag');
    expect(instructions).toContain('unverifiedGitTagRowRanges');
    expect(instructions).toContain('osv_query_commit');
  });

  it('documents Go #subpath dual-target (#108), plain Ubuntu:Pro base-release lookup (#111), pkg:github GitHub Actions dual-ecosystem + commit-SHA caveat (#112), and offset-0 revision tolerance (#113)', () => {
    const instructions = readFileSync('src/index.ts', 'utf8');

    for (const text of [osvQueryPackage.description, osvQueryBatch.description, instructions]) {
      expect(text).toMatch(/pkg:golang\/ #subpath.*Go module path and the subpath/i);
      expect(text).toContain('Ubuntu:<MM.YY>');
      expect(text).toContain('GitHub Actions');
      expect(text).toMatch(/plain GIT tuples stay GIT-only/i);
      expect(text).toMatch(/osv_query_commit matches GIT commit ranges only/i);
    }

    expect(osvQueryCommit.description).toMatch(/GIT commit ranges.*GitHub Actions/i);
    expect(z.toJSONSchema(osvQueryPackage.input)).toHaveProperty(
      'properties.name.description',
      expect.stringMatching(/Plain GIT tuples check GIT only.*GitHub Actions/i),
    );
    expect(z.toJSONSchema(osvQueryPackage.input)).toHaveProperty(
      'properties.version.description',
      expect.stringMatching(/osv_query_commit matches GIT commit ranges only.*GitHub Actions/i),
    );
    expect(z.toJSONSchema(osvQueryBatch.output)).toHaveProperty(
      'properties.summary.properties.unverifiedEcosystemSuffixRowRanges.description',
      expect.stringContaining('Ubuntu:Pro'),
    );

    for (const tool of [osvGetVulnerability, osvQueryPackage, osvQueryCommit, osvQueryBatch]) {
      const when = tool.errors?.find((e) => e.reason === 'stale_page_revision')?.when;
      expect(when).toContain('offset > 0');
      expect(when).toContain('offset 0');
    }
  });
});
