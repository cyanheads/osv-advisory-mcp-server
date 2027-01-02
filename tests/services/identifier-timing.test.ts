/**
 * @fileoverview Adversarial CPU growth checks for caller-sized PURLs and commit hashes.
 * @module tests/services/identifier-timing.test
 */
import { describe, expect, it } from 'vitest';
import { osvQueryCommit } from '@/mcp-server/tools/definitions/osv-query-commit.tool.js';
import {
  normalizeDepsDevKey,
  normalizeDepsDevTarget,
} from '@/services/deps-dev/deps-dev-normalizer.js';
import {
  canonicalGitRepo,
  gitTargetNames,
  normalizeGitWireUrl,
} from '@/services/osv-api/git-url.js';
import { resolvePackage } from '@/services/osv-api/package-identifier.js';

function measureThreadCpu(run: () => void): number {
  const start = process.threadCpuUsage();
  for (let i = 0; i < 16; i++) run();
  const { user, system } = process.threadCpuUsage(start);
  return (user + system) / 16;
}

function assertLinearCpuGrowth(cases: ReadonlyArray<(size: number) => () => void>): void {
  for (const build of cases) {
    const base = build(5_000);
    for (const size of [10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
      const sample = build(size);
      let leastGrowth = Number.POSITIVE_INFINITY;
      let leastCpu = Number.POSITIVE_INFINITY;
      for (let trial = 0; trial < 5; trial++) {
        const baseline = measureThreadCpu(base);
        const cpu = measureThreadCpu(sample);
        leastGrowth = Math.min(leastGrowth, cpu / baseline);
        leastCpu = Math.min(leastCpu, cpu);
      }
      expect(leastGrowth).toBeLessThan(4 * (size / 5_000));
      expect(leastCpu).toBeLessThan(50_000);
    }
  }
}

describe('identifier timing', () => {
  it('bounds ecosystem, Maven and Alpine coordinate scans', () => {
    const cases = [
      (size: number) => ({ name: 'a', ecosystem: 'A'.repeat(size), version: '1' }),
      (size: number) => ({ name: `${'a'.repeat(size)}\n:g`, ecosystem: 'Maven', version: '1' }),
      (size: number) => ({ name: 'a\n'.repeat(size / 2), ecosystem: 'Maven', version: '1' }),
      (size: number) => ({ purl: `pkg:apk/alpine/a@1?distro=${'1'.repeat(size)}.1` }),
      (size: number) => ({ purl: `pkg:deb/ubuntu/a?distro=${'a'.repeat(size)}`, version: null }),
      (size: number) => ({
        name: 'a',
        ecosystem: `Ubuntu:Pro:${'A'.repeat(size)}:22.04:LTS`,
        version: null,
      }),
      (size: number) => ({
        name: 'a',
        ecosystem: `Ubuntu:Pro:${'A'.repeat(size)}:22.04:LT`,
        version: null,
      }),
      (size: number) => ({
        name: 'a',
        ecosystem: `Ubuntu:Pro:${'A'.repeat(size)}:22.04:LTS`,
        version: '1',
      }),
      (size: number) => ({
        name: 'a',
        ecosystem: `Ubuntu:${':'.repeat(size)}`,
        version: '1',
      }),
      (size: number) => ({
        name: 'a',
        ecosystem: `Ubuntu:${'Pro:'.repeat(size / 4)}22.04:LTS`,
        version: '1',
      }),
      (size: number) => ({
        name: 'a',
        ecosystem: `Ubuntu:Pro:${'A'.repeat(size)}:`,
        version: '1',
      }),
      (size: number) => ({
        name: 'a',
        ecosystem: `Ubuntu:Pro:${'A\n'.repeat(size / 2)}:22.04:LTS`,
        version: '1',
      }),
    ];
    assertLinearCpuGrowth(
      cases.map((build) => (size) => {
        const input = build(size);
        return () => {
          try {
            resolvePackage(input);
          } catch (error) {
            const reason =
              'ecosystem' in input && input.ecosystem.startsWith('Ubuntu:')
                ? 'invalid_ecosystem_suffix'
                : 'version' in input && input.version === null
                  ? 'invalid_ecosystem_suffix'
                  : 'invalid_maven_name';
            expect(error).toMatchObject({ data: { reason } });
          }
        };
      }),
    );
  }, 0);

  it('bounds parser and hash-check CPU across a 64-fold input span', () => {
    const measure = (run: () => void, repetitions: number) => {
      let best = Number.POSITIVE_INFINITY;
      for (let trial = 0; trial < 5; trial++) {
        const start = process.threadCpuUsage();
        for (let i = 0; i < repetitions; i++) run();
        const elapsed = process.threadCpuUsage(start);
        best = Math.min(best, (elapsed.user + elapsed.system) / repetitions);
      }
      return best;
    };
    for (const build of [
      (size: number) => `pkg:pypi/${'a'.repeat(size)}@1`,
      (size: number) => `pkg:golang/example.org/repo@1#${'a/'.repeat(size / 2)}`,
      (size: number) => `pkg:pypi/${'a'.repeat(size)}\n@1`,
      (size: number) => `pkg:pypi/${'a\n'.repeat(size / 2)}@1`,
      (size: number) => `pkg:pypi/a@1?${'q='.repeat(size / 2)}`,
    ]) {
      const run = (size: number) => {
        const input = build(size);
        expect(resolvePackage({ purl: input }).version).toBe('1');
        return () => {
          resolvePackage({ purl: input });
        };
      };
      const base = measure(run(5_000), 32);
      for (const size of [10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
        const cpu = measure(run(size), 4);
        expect(cpu).toBeLessThan(500_000);
        expect(cpu / base).toBeLessThan(4 * (size / 5_000));
      }
    }
    for (const build of [
      (size: number) => 'a'.repeat(size),
      (size: number) => `${'a'.repeat(size)}\n`,
      (size: number) => 'a\n'.repeat(size / 2),
    ]) {
      const run = (size: number) => {
        const commit = build(size);
        expect(osvQueryCommit.input.safeParse({ commit }).success).toBe(false);
        return () => {
          osvQueryCommit.input.safeParse({ commit });
        };
      };
      const base = measure(run(5_000), 64);
      for (const size of [10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
        const cpu = measure(run(size), 16);
        expect(cpu).toBeLessThan(50_000);
        expect(cpu / base).toBeLessThan(4 * (size / 5_000));
      }
    }
  }, 60000);

  it('bounds RubyGems platform-suffix and Ubuntu PURL distro scans across a 64-fold span', () => {
    const cases: Array<(size: number) => () => void> = [
      (size) => {
        const input = { name: 'grpc', ecosystem: 'RubyGems', version: `1.${'0'.repeat(size)}` };
        expect(resolvePackage(input).version).toBe(input.version);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          name: 'grpc',
          ecosystem: 'RubyGems',
          version: `1.0.0${'-'.repeat(size)}`,
        };
        expect(resolvePackage(input).version).toBe(input.version);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          name: 'grpc',
          ecosystem: 'RubyGems',
          version: `1.0.0${'-x86_64-linux'.repeat(Math.floor(size / 13))}-unknown`,
        };
        expect(resolvePackage(input).version).toBe(input.version);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const baseVersion = `1.${'0'.repeat(size)}`;
        const input = {
          name: 'grpc',
          ecosystem: 'RubyGems',
          version: `${baseVersion}-x86_64-linux-gnu`,
        };
        expect(resolvePackage(input).version).toBe(baseVersion);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          name: 'grpc',
          ecosystem: 'RubyGems',
          version: `1.0.0-${'a'.repeat(size)}`,
        };
        expect(resolvePackage(input).version).toBe(input.version);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          name: 'grpc',
          ecosystem: 'RubyGems',
          version: `1.0.0-${'§1 x'.repeat(Math.floor(size / 4))}\ny`,
        };
        expect(resolvePackage(input).version).toBe(input.version);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          name: 'grpc',
          ecosystem: 'RubyGems',
          version: `1.0.0-${'  \r\n'.repeat(Math.floor(size / 4))}x`,
        };
        expect(resolvePackage(input).version).toBe(input.version);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const baseVersion = `1.${'0'.repeat(size)}`;
        const input = { purl: `pkg:gem/grpc@${baseVersion}-x86_64-linux` };
        expect(resolvePackage(input).version).toBe(baseVersion);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = { purl: `pkg:deb/ubuntu/a@1?distro=${'a'.repeat(size)}` };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_ecosystem_suffix' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected validation error.
          }
        };
      },
      (size) => {
        const input = { purl: `pkg:deb/ubuntu/a@1?distro=UBUNTU-22.04.${'1'.repeat(size)}` };
        expect(resolvePackage(input).ecosystem).toBe('Ubuntu:22.04');
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          purl: `pkg:deb/ubuntu/a@1?distro=${'ubuntu-'.repeat(Math.floor(size / 7))}`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_ecosystem_suffix' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected validation error.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:deb/ubuntu/a@1?distro=${encodeURIComponent(`${'§1 x'.repeat(Math.floor(size / 4))}\ny`)}`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_ecosystem_suffix' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected validation error.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:deb/ubuntu/a@1?distro=${encodeURIComponent(`x${'  \r\n'.repeat(Math.floor(size / 4))}y`)}`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_ecosystem_suffix' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected validation error.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:deb/ubuntu/a@1?distro=${'fips/'.repeat(Math.floor(size / 5))}`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_ecosystem_suffix' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected validation error.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:deb/ubuntu/a@1?distro=fips/${'a'.repeat(size)}`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_ecosystem_suffix' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected validation error.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:deb/ubuntu/a@1?distro=${'a'.repeat(size)}/jammy`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_ecosystem_suffix' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected validation error.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:deb/ubuntu/a@1?distro=${encodeURIComponent(`fips/${'§1 x'.repeat(Math.floor(size / 4))}\ny`)}`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_ecosystem_suffix' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected validation error.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:deb/ubuntu/a@1?distro=${encodeURIComponent(`fips/${'  \r\n'.repeat(Math.floor(size / 4))}y`)}`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_ecosystem_suffix' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected validation error.
          }
        };
      },
    ];
    assertLinearCpuGrowth(cases);
  }, 0);

  it('bounds deps.dev key canonicalization across a 64-fold span', () => {
    const cases: Array<(size: number) => () => void> = [
      (size) => {
        const input = {
          ecosystem: 'PyPI',
          name: `a${'_.-'.repeat(Math.floor(size / 3))}b`,
          version: '1.0.0',
        };
        expect(normalizeDepsDevKey(input)?.name).toBe('a-b');
        return () => {
          normalizeDepsDevKey(input);
        };
      },
      (size) => {
        const input = {
          ecosystem: 'crates.io',
          name: 'A_'.repeat(Math.floor(size / 2)),
          version: '1.0.0',
        };
        expect(normalizeDepsDevKey(input)?.name.length).toBe(input.name.length);
        return () => {
          normalizeDepsDevKey(input);
        };
      },
      (size) => {
        const input = {
          ecosystem: 'NuGet',
          name: 'Newtonsoft.Json',
          version: `${'0'.repeat(size)}1.0.0.0`,
        };
        expect(normalizeDepsDevKey(input)?.version).toBe('1.0.0');
        return () => {
          normalizeDepsDevKey(input);
        };
      },
      (size) => {
        const input = {
          ecosystem: 'NuGet',
          name: 'Newtonsoft.Json',
          version: `1.0.0.0-${'A'.repeat(size)}+${'b'.repeat(size)}`,
        };
        expect(normalizeDepsDevKey(input)?.version).toBe(`1.0.0-${'a'.repeat(size)}`);
        return () => {
          normalizeDepsDevKey(input);
        };
      },
      (size) => {
        const input = {
          ecosystem: 'NuGet',
          name: 'Newtonsoft.Json',
          version: `1.${'0.'.repeat(Math.floor(size / 2))}0`,
        };
        expect(normalizeDepsDevKey(input)?.version).toBe(input.version);
        return () => {
          normalizeDepsDevKey(input);
        };
      },
      (size) => {
        const input = {
          ecosystem: 'NuGet',
          name: 'Newtonsoft.Json',
          version: `${'§1 x'.repeat(Math.floor(size / 4))}\ny`,
        };
        expect(normalizeDepsDevKey(input)?.version).toBe(input.version.trim());
        return () => {
          normalizeDepsDevKey(input);
        };
      },
      (size) => {
        const input = {
          ecosystem: 'NuGet',
          name: 'Newtonsoft.Json',
          version: `1.0.0-${'  \r\n'.repeat(Math.floor(size / 4))}x`,
        };
        expect(normalizeDepsDevKey(input)?.version).toBe(input.version.toLowerCase());
        return () => {
          normalizeDepsDevKey(input);
        };
      },
      (size) => {
        const input = {
          ecosystem: 'RubyGems',
          name: 'sorbet-static',
          version: '0.6.13793',
          platform: `${'A'.repeat(size)}`,
        };
        expect(normalizeDepsDevTarget(input)?.rubygemsPlatform?.length).toBe(size);
        return () => {
          normalizeDepsDevTarget(input);
        };
      },
      (size) => {
        const input = {
          ecosystem: 'RubyGems',
          name: 'sorbet-static',
          version: '0.6.13793',
          platform: `${'§1 x'.repeat(Math.floor(size / 4))}\ny`,
        };
        expect(normalizeDepsDevTarget(input)?.rubygemsPlatform).toBe(input.platform.trim());
        return () => {
          normalizeDepsDevTarget(input);
        };
      },
      (size) => {
        const input = {
          ecosystem: 'RubyGems',
          name: 'sorbet-static',
          version: '0.6.13793',
          platform: `${'  \r\n'.repeat(Math.floor(size / 4))}x`,
        };
        expect(normalizeDepsDevTarget(input)?.rubygemsPlatform).toBe('x');
        return () => {
          normalizeDepsDevTarget(input);
        };
      },
      (size) => {
        const input = {
          purl: `pkg:gem/sorbet-static@0.6.13793?platform=${'A'.repeat(size)}`,
        };
        expect(resolvePackage(input).rubygemsPlatform?.length).toBe(size);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          purl: `pkg:gem/sorbet-static@0.6.13793?platform=${encodeURIComponent(`${'§1 x'.repeat(Math.floor(size / 4))}\ny`)}`,
        };
        expect(resolvePackage(input).rubygemsPlatform).toContain('§1 x');
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          purl: `pkg:golang/github.com/owner/repo@v1.2.3#${'sub/'.repeat(Math.floor(size / 4))}leaf`,
        };
        expect(resolvePackage(input).releaseName).toBe('github.com/owner/repo');
        return () => {
          resolvePackage(input);
        };
      },
    ];
    assertLinearCpuGrowth(cases);
  }, 0);

  it('bounds GIT wire URL normalization and target derivation across a 64-fold span (#106)', () => {
    const cases: Array<(size: number) => () => void> = [
      (size) => {
        const input = `HTTPS://${'A'.repeat(size)}.com/org/repo`;
        expect(gitTargetNames(input)).toHaveLength(1);
        return () => {
          normalizeGitWireUrl(input);
          gitTargetNames(input);
        };
      },
      (size) => {
        const input = `https://${'a@'.repeat(Math.floor(size / 2))}GitHub.com/Org/Repo.GIT`;
        expect(gitTargetNames(input)).toHaveLength(2);
        return () => {
          normalizeGitWireUrl(input);
          gitTargetNames(input);
        };
      },
      (size) => {
        const input = `${'a'.repeat(size)}://GitHub.com/org/repo`;
        expect(gitTargetNames(input)).toHaveLength(1);
        return () => {
          normalizeGitWireUrl(input);
          gitTargetNames(input);
        };
      },
      (size) => {
        const input = `https://github.com/org/repo.GIT${'/'.repeat(size)}`;
        expect(gitTargetNames(input)).toEqual([
          `https://github.com/org/repo.git${'/'.repeat(size)}`,
        ]);
        return () => {
          normalizeGitWireUrl(input);
          gitTargetNames(input);
        };
      },
      (size) => {
        const input = `git@${'['.repeat(size)}]:Org/Repo.GIT`;
        expect(gitTargetNames(input)).toHaveLength(2);
        return () => {
          normalizeGitWireUrl(input);
          gitTargetNames(input);
        };
      },
      (size) => {
        const input = `git@${'A:'.repeat(Math.floor(size / 2))}Org/Repo`;
        expect(gitTargetNames(input)).toHaveLength(2);
        return () => {
          normalizeGitWireUrl(input);
          gitTargetNames(input);
        };
      },
      (size) => {
        const input = `https://github.com/${'§1 x'.repeat(Math.floor(size / 4))}\ny`;
        expect(gitTargetNames(input)).toEqual([input]);
        return () => {
          normalizeGitWireUrl(input);
          gitTargetNames(input);
        };
      },
      (size) => {
        const input = `${'  \r\n'.repeat(Math.floor(size / 4))}https://GitHub.com/Org/Repo`;
        expect(gitTargetNames(input)).toHaveLength(2);
        return () => {
          normalizeGitWireUrl(input);
          gitTargetNames(input);
        };
      },
    ];
    assertLinearCpuGrowth(cases);
  }, 0);

  it('bounds canonicalGitRepo across a 64-fold span (#109)', () => {
    const cases: Array<(size: number) => () => void> = [
      (size) => {
        const input = `HTTPS://${'A'.repeat(size)}.com/org/repo.GIT`;
        expect(canonicalGitRepo(input)).toBe(`${'a'.repeat(size)}.com/org/repo`);
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const input = `https://${'a@'.repeat(Math.floor(size / 2))}GitHub.com/Org/Repo.GIT`;
        expect(canonicalGitRepo(input)).toBe('github.com/Org/Repo');
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const input = `${'https://'.repeat(Math.floor(size / 8))}github.com/org/repo`;
        expect(canonicalGitRepo(input)).toBeDefined();
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const input = `https://github.com/org/repo.GIT${'/'.repeat(size)}`;
        expect(canonicalGitRepo(input)).toBe('github.com/org/repo');
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const count = Math.floor(size / 4);
        const input = `https://github.com/org/repo${'.git'.repeat(count)}`;
        expect(canonicalGitRepo(input)).toBe(`github.com/org/repo${'.git'.repeat(count - 1)}`);
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const prefix = 'a/'.repeat(Math.floor(size / 2));
        const input = `https://github.com/${prefix}repo.git`;
        expect(canonicalGitRepo(input)).toBe(`github.com/${prefix}repo`);
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const input = `https://github.com/org/repo?${'a=1&'.repeat(Math.floor(size / 4))}#frag`;
        expect(canonicalGitRepo(input)).toBe('github.com/org/repo');
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const input = `git@${'['.repeat(size)}]:Org/Repo.GIT`;
        expect(canonicalGitRepo(input)).toBeDefined();
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const input = `git@${'A:'.repeat(Math.floor(size / 2))}Org/Repo`;
        expect(canonicalGitRepo(input)).toBeDefined();
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const tail = `${'§1 x'.repeat(Math.floor(size / 4))}\ny`;
        const input = `https://github.com/${tail}`;
        expect(canonicalGitRepo(input)).toBe(`github.com/${tail}`);
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const input = `${'  \r\n'.repeat(Math.floor(size / 4))}https://GitHub.com/Org/Repo`;
        expect(canonicalGitRepo(input)).toBeUndefined();
        return () => {
          canonicalGitRepo(input);
        };
      },
      (size) => {
        const input = ' '.repeat(size);
        expect(canonicalGitRepo(input)).toBeUndefined();
        return () => {
          canonicalGitRepo(input);
        };
      },
    ];
    assertLinearCpuGrowth(cases);
  }, 0);

  it('bounds pkg:github validation and GIT commit-hash checks across a 64-fold span (#107)', () => {
    const cases: Array<(size: number) => () => void> = [
      (size) => {
        const input = { purl: `pkg:github/${'A'.repeat(size)}/repo@1.0.0` };
        expect(resolvePackage(input).ecosystem).toBe('GIT');
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = { purl: `pkg:github/org/${'a'.repeat(size)}@1.0.0` };
        expect(resolvePackage(input).ecosystem).toBe('GIT');
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = { purl: `pkg:github/${'a/'.repeat(Math.floor(size / 2))}repo@1.0.0` };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_purl' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected invalid_purl.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:github/${encodeURIComponent(`${'§1 x'.repeat(Math.floor(size / 4))}\ny`)}/repo@1.0.0`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_purl' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected invalid_purl.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:github/${encodeURIComponent(`x${'  \r\n'.repeat(Math.floor(size / 4))}y`)}/repo@1.0.0`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'invalid_purl' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected invalid_purl.
          }
        };
      },
      (size) => {
        const input = {
          purl: `pkg:github/curl/curl@8.5.0?repository_url=https://github.com/${'a'.repeat(size)}`,
        };
        expect(() => resolvePackage(input)).toThrow(
          expect.objectContaining({ data: { reason: 'unsupported_purl' } }),
        );
        return () => {
          try {
            resolvePackage(input);
          } catch {
            // Expected unsupported_purl.
          }
        };
      },
      (size) => {
        const input = {
          name: 'https://github.com/curl/curl',
          ecosystem: 'GIT',
          version: 'a'.repeat(size),
        };
        expect(resolvePackage(input).version.length).toBe(size);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          name: 'https://github.com/curl/curl',
          ecosystem: 'GIT',
          version: `${'§1 x'.repeat(Math.floor(size / 4))}\ny`,
        };
        expect(resolvePackage(input).version).toBe(input.version);
        return () => {
          resolvePackage(input);
        };
      },
      (size) => {
        const input = {
          name: 'https://github.com/curl/curl',
          ecosystem: 'GIT',
          version: `${'  \r\n'.repeat(Math.floor(size / 4))}${'a'.repeat(40)}`,
        };
        expect(resolvePackage(input).version).toBe(input.version);
        return () => {
          resolvePackage(input);
        };
      },
    ];
    assertLinearCpuGrowth(cases);
  }, 0);
});
