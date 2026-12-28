/**
 * @fileoverview Adversarial CPU growth checks for caller-sized PURLs and commit hashes.
 * @module tests/services/identifier-timing.test
 */
import { describe, expect, it } from 'vitest';
import { osvQueryCommit } from '@/mcp-server/tools/definitions/osv-query-commit.tool.js';
import { normalizeDepsDevKey } from '@/services/deps-dev/deps-dev-normalizer.js';
import { resolvePackage } from '@/services/osv-api/package-identifier.js';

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
    const measure = (run: () => void) => {
      const start = process.threadCpuUsage();
      for (let i = 0; i < 16; i++) run();
      const { user, system } = process.threadCpuUsage(start);
      return (user + system) / 16;
    };
    for (const build of cases) {
      const run = (size: number) => {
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
      };
      const base = run(5_000);
      for (const size of [10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
        const sample = run(size);
        let leastGrowth = Number.POSITIVE_INFINITY;
        let leastCpu = Number.POSITIVE_INFINITY;
        for (let trial = 0; trial < 5; trial++) {
          const baseline = measure(base);
          const cpu = measure(sample);
          leastGrowth = Math.min(leastGrowth, cpu / baseline);
          leastCpu = Math.min(leastCpu, cpu);
        }
        expect(leastGrowth).toBeLessThan(4 * (size / 5_000));
        expect(leastCpu).toBeLessThan(50_000);
      }
    }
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
    const measure = (run: () => void) => {
      const start = process.threadCpuUsage();
      for (let i = 0; i < 16; i++) run();
      const { user, system } = process.threadCpuUsage(start);
      return (user + system) / 16;
    };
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
    ];
    for (const build of cases) {
      const base = build(5_000);
      for (const size of [10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
        const sample = build(size);
        let leastGrowth = Number.POSITIVE_INFINITY;
        let leastCpu = Number.POSITIVE_INFINITY;
        for (let trial = 0; trial < 5; trial++) {
          const baseline = measure(base);
          const cpu = measure(sample);
          leastGrowth = Math.min(leastGrowth, cpu / baseline);
          leastCpu = Math.min(leastCpu, cpu);
        }
        expect(leastGrowth).toBeLessThan(4 * (size / 5_000));
        expect(leastCpu).toBeLessThan(50_000);
      }
    }
  }, 0);

  it('bounds deps.dev key canonicalization across a 64-fold span', () => {
    const measure = (run: () => void) => {
      const start = process.threadCpuUsage();
      for (let i = 0; i < 16; i++) run();
      const { user, system } = process.threadCpuUsage(start);
      return (user + system) / 16;
    };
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
    ];
    for (const build of cases) {
      const base = build(5_000);
      for (const size of [10_000, 20_000, 40_000, 80_000, 160_000, 320_000]) {
        const sample = build(size);
        let leastGrowth = Number.POSITIVE_INFINITY;
        let leastCpu = Number.POSITIVE_INFINITY;
        for (let trial = 0; trial < 5; trial++) {
          const baseline = measure(base);
          const cpu = measure(sample);
          leastGrowth = Math.min(leastGrowth, cpu / baseline);
          leastCpu = Math.min(leastCpu, cpu);
        }
        expect(leastGrowth).toBeLessThan(4 * (size / 5_000));
        expect(leastCpu).toBeLessThan(50_000);
      }
    }
  }, 0);
});
