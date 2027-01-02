/**
 * @fileoverview Exclusive tuple and PURL package input shapes.
 * @module mcp-server/tools/package-input
 */
import { z } from '@cyanheads/mcp-ts-core';

/** Existing exact tuple fields, including whitespace normalization. */
export const PackageTupleInput = z.object({
  name: z
    .string()
    .trim()
    .regex(/\S/, 'Package name must not be blank — provide the exact package name.')
    .describe(
      'Exact package name in its ecosystem. For GIT, pass the repository URL with project-page casing (for example https://github.com/HDFGroup/hdf5); a lowercase URL cannot reveal mixed-case OSV records. Plain GIT tuples check GIT only (for a GitHub Action, pass pkg:github or ecosystem "GitHub Actions").',
    ),
  ecosystem: z
    .string()
    .trim()
    .regex(/\S/, 'Ecosystem must not be blank — see osv_list_ecosystems.')
    .describe(
      'Ecosystem identifier from osv_list_ecosystems. Known base names are case-insensitive. Preserve suffix spelling.',
    ),
  version: z
    .string()
    .trim()
    .regex(/\S/, 'Version must not be blank — provide the exact version string.')
    .describe(
      'Exact installed version from the lockfile, never a range. npm/crates.io require three numeric components with optional prerelease/build metadata or leading v; = and == exact pins are normalized. Recognized RubyGems platform suffixes (such as -x86_64-linux) are stripped. For GIT, pass a release tag; full 40/64-character commit hashes are refused (osv_query_commit matches GIT commit ranges only, missing version-range-only GitHub Actions advisories; for a GitHub Action pinned by commit SHA, pass the resolved x.y.z release tag or monitor ecosystem "GitHub Actions" via osv_query_package).',
    ),
});

/** PURL parsing errors are handled per row so invalid batch identifiers remain isolated. */
export const PackagePurlInput = z
  .object({
    purl: z
      .string()
      .trim()
      .describe(
        'Complete Package URL, such as pkg:pypi/jinja2@3.1.4. Supply its version either here or separately, exactly once.',
      ),
    version: z
      .string()
      .trim()
      .regex(/\S/, 'Version must not be blank — provide the exact version string.')
      .optional()
      .describe(
        'Exact installed version only when the PURL does not embed one; the same ecosystem-specific version rules apply.',
      ),
  })
  .strict();
