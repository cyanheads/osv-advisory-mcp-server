/**
 * @fileoverview The shared inconclusive-result rule, tabled once for every query tool.
 * @module tests/tools/inconclusive-result.test
 */
import { describe, expect, it } from 'vitest';
import { isInconclusive } from '@/mcp-server/tools/inconclusive-result.js';

describe('isInconclusive', () => {
  it.each([
    [{}, false],
    [
      {
        sourceResolutionUnavailable: undefined,
        unverifiedEcosystemSuffix: undefined,
        versionOrderingUnavailable: undefined,
      },
      false,
    ],
    [{ sourceResolutionUnavailable: true }, true],
    [{ unverifiedEcosystemSuffix: true }, true],
    [{ versionOrderingUnavailable: true }, true],
    [{ sourceResolutionUnavailable: true, versionOrderingUnavailable: true }, true],
    [{ sourceResolutionUnavailable: true, unverifiedEcosystemSuffix: true }, true],
    [
      {
        sourceResolutionUnavailable: true,
        unverifiedEcosystemSuffix: true,
        versionOrderingUnavailable: true,
      },
      true,
    ],
  ] as const)('%j → %s', (result, inconclusive) => {
    expect(isInconclusive(result)).toBe(inconclusive);
  });
});
