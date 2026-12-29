/**
 * @fileoverview Unit tests for deps.dev ecosystem/version normalization and cache keys (#97).
 * @module tests/services/deps-dev-normalizer.test
 */

import { describe, expect, it } from 'vitest';
import {
  depsDevCacheKey,
  normalizeDepsDevKey,
  normalizeDepsDevTarget,
  rubyGemsPlatformCacheKey,
} from '@/services/deps-dev/deps-dev-normalizer.js';
import {
  normalizeRubyGemsPlatform,
  splitRubyGemsPlatform,
  stripRubyGemsPlatform,
} from '@/services/osv-api/package-identifier.js';

describe('normalizeDepsDevKey', () => {
  it.each([
    [
      { ecosystem: 'npm', name: 'lodash', version: '4.17.21' },
      { system: 'NPM', name: 'lodash', version: '4.17.21' },
    ],
    [
      { ecosystem: 'npm', name: '@babel/core', version: '7.24.0' },
      { system: 'NPM', name: '@babel/core', version: '7.24.0' },
    ],
    [
      { ecosystem: 'PyPI', name: 'PyYAML', version: '6.0.1' },
      { system: 'PYPI', name: 'pyyaml', version: '6.0.1' },
    ],
    [
      { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core', version: '2.14.1' },
      { system: 'MAVEN', name: 'org.apache.logging.log4j:log4j-core', version: '2.14.1' },
    ],
    [
      { ecosystem: 'Go', name: 'github.com/gin-gonic/gin', version: 'v1.9.1' },
      { system: 'GO', name: 'github.com/gin-gonic/gin', version: 'v1.9.1' },
    ],
    [
      { ecosystem: 'crates.io', name: 'serde', version: '1.0.210' },
      { system: 'CARGO', name: 'serde', version: '1.0.210' },
    ],
    [
      { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: '13.0.3' },
      { system: 'NUGET', name: 'newtonsoft.json', version: '13.0.3' },
    ],
    [
      { ecosystem: 'RubyGems', name: 'grpc', version: '1.54.0' },
      { system: 'RUBYGEMS', name: 'grpc', version: '1.54.0' },
    ],
  ])('maps supported bare ecosystem %j', (input, expected) => {
    expect(normalizeDepsDevKey(input)).toEqual(expected);
  });

  it.each([
    // npm & crates.io leading v/V stripping
    [
      { ecosystem: 'npm', name: 'lodash', version: 'v4.17.21' },
      { system: 'NPM', name: 'lodash', version: '4.17.21' },
    ],
    [
      { ecosystem: 'npm', name: 'lodash', version: 'V4.17.21' },
      { system: 'NPM', name: 'lodash', version: '4.17.21' },
    ],
    [
      { ecosystem: 'crates.io', name: 'serde', version: 'v1.0.210' },
      { system: 'CARGO', name: 'serde', version: '1.0.210' },
    ],
    [
      { ecosystem: 'crates.io', name: 'serde', version: 'V1.0.210' },
      { system: 'CARGO', name: 'serde', version: '1.0.210' },
    ],
    [
      { ecosystem: 'npm', name: 'lodash', version: 'v' },
      { system: 'NPM', name: 'lodash', version: 'v' },
    ],
    // Go leading v enforcement & +incompatible preservation
    [
      { ecosystem: 'Go', name: 'github.com/gin-gonic/gin', version: '1.9.1' },
      { system: 'GO', name: 'github.com/gin-gonic/gin', version: 'v1.9.1' },
    ],
    [
      { ecosystem: 'Go', name: 'github.com/gin-gonic/gin', version: 'V1.9.1' },
      { system: 'GO', name: 'github.com/gin-gonic/gin', version: 'v1.9.1' },
    ],
    [
      { ecosystem: 'Go', name: 'github.com/docker/docker', version: 'v24.0.7+incompatible' },
      { system: 'GO', name: 'github.com/docker/docker', version: 'v24.0.7+incompatible' },
    ],
    [
      { ecosystem: 'Go', name: 'github.com/docker/docker', version: '24.0.7+incompatible' },
      { system: 'GO', name: 'github.com/docker/docker', version: 'v24.0.7+incompatible' },
    ],
    [
      { ecosystem: 'Go', name: 'golang.org/x/sys', version: '0.0.0-20220715151400-c0bba94af5f8' },
      { system: 'GO', name: 'golang.org/x/sys', version: 'v0.0.0-20220715151400-c0bba94af5f8' },
    ],
    // PyPI +local stripping ONLY on PyPI
    [
      { ecosystem: 'PyPI', name: 'torch', version: '2.1.0+cu118' },
      { system: 'PYPI', name: 'torch', version: '2.1.0' },
    ],
    [
      { ecosystem: 'PyPI', name: 'requests', version: '2.31.0+local.1' },
      { system: 'PYPI', name: 'requests', version: '2.31.0' },
    ],
    [
      { ecosystem: 'PyPI', name: 'torch', version: '+cu118' },
      { system: 'PYPI', name: 'torch', version: '+cu118' },
    ],
    [
      { ecosystem: 'npm', name: 'lodash', version: '4.17.21+build.1' },
      { system: 'NPM', name: 'lodash', version: '4.17.21+build.1' },
    ],
    [
      { ecosystem: 'crates.io', name: 'serde', version: '1.0.210+build' },
      { system: 'CARGO', name: 'serde', version: '1.0.210+build' },
    ],
    // PyPI PEP 503 name canonicalization + +local stripping
    [
      { ecosystem: 'PyPI', name: 'typing_extensions', version: '4.12.2' },
      { system: 'PYPI', name: 'typing-extensions', version: '4.12.2' },
    ],
    [
      { ecosystem: 'PyPI', name: 'Typing.Extensions', version: '4.12.2' },
      { system: 'PYPI', name: 'typing-extensions', version: '4.12.2' },
    ],
    [
      { ecosystem: 'PyPI', name: 'zope.interface', version: '7.0' },
      { system: 'PYPI', name: 'zope-interface', version: '7.0' },
    ],
    [
      { ecosystem: 'PyPI', name: 'Backports___Tarfile..Extra', version: '1.2.0+local1' },
      { system: 'PYPI', name: 'backports-tarfile-extra', version: '1.2.0' },
    ],
    // crates.io lowercase + underscore-to-hyphen canonicalization
    [
      { ecosystem: 'crates.io', name: 'serde_json', version: '1.0.133' },
      { system: 'CARGO', name: 'serde-json', version: '1.0.133' },
    ],
    [
      { ecosystem: 'crates.io', name: 'Serde_JSON', version: 'v1.0.133' },
      { system: 'CARGO', name: 'serde-json', version: '1.0.133' },
    ],
    [
      { ecosystem: 'crates.io', name: 'unicode_ident', version: '1.0.14' },
      { system: 'CARGO', name: 'unicode-ident', version: '1.0.14' },
    ],
    [
      { ecosystem: 'crates.io', name: 'my_multi_word_crate', version: '0.1.0' },
      { system: 'CARGO', name: 'my-multi-word-crate', version: '0.1.0' },
    ],
    // NuGet lowercase name + version canonicalization (live-verified against api.deps.dev)
    [
      { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: '13.0.3.0' },
      { system: 'NUGET', name: 'newtonsoft.json', version: '13.0.3' },
    ],
    [
      { ecosystem: 'NuGet', name: 'NEWTONSOFT.JSON', version: '013.00.03.00+build1' },
      { system: 'NUGET', name: 'newtonsoft.json', version: '13.0.3' },
    ],
    [
      { ecosystem: 'NuGet', name: 'System.Data.SQLite', version: '1.0.118.0' },
      { system: 'NUGET', name: 'system.data.sqlite', version: '1.0.118' },
    ],
    [
      { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: '13.0.2.0-BETA1+meta' },
      { system: 'NUGET', name: 'newtonsoft.json', version: '13.0.2-beta1' },
    ],
    [
      { ecosystem: 'NuGet', name: 'NUnit', version: '3' },
      { system: 'NUGET', name: 'nunit', version: '3.0.0' },
    ],
    [
      { ecosystem: 'NuGet', name: 'NUnit', version: '3.14' },
      { system: 'NUGET', name: 'nunit', version: '3.14.0' },
    ],
    [
      { ecosystem: 'NuGet', name: 'NUnit', version: '3.14-BETA1' },
      { system: 'NUGET', name: 'nunit', version: '3.14.0-beta1' },
    ],
    // NuGet non-zero 4th segment preserved; non-NuGet / invalid NuGet forms untouched
    [
      { ecosystem: 'NuGet', name: 'Antlr', version: '3.5.0.2' },
      { system: 'NUGET', name: 'antlr', version: '3.5.0.2' },
    ],
    [
      { ecosystem: 'NuGet', name: 'Antlr', version: '3.5.0.02' },
      { system: 'NUGET', name: 'antlr', version: '3.5.0.2' },
    ],
    [
      { ecosystem: 'NuGet', name: 'AutoMapper', version: '1.1.0.118' },
      { system: 'NUGET', name: 'automapper', version: '1.1.0.118' },
    ],
    [
      { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: '13.0.3.0.0' },
      { system: 'NUGET', name: 'newtonsoft.json', version: '13.0.3.0.0' },
    ],
    [
      { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: 'v13.0.3' },
      { system: 'NUGET', name: 'newtonsoft.json', version: 'v13.0.3' },
    ],
    [
      { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: '13.0.3-' },
      { system: 'NUGET', name: 'newtonsoft.json', version: '13.0.3-' },
    ],
    [
      { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: '13.0.3+' },
      { system: 'NUGET', name: 'newtonsoft.json', version: '13.0.3+' },
    ],
    // Case-sensitive ecosystems stay untouched
    [
      { ecosystem: 'npm', name: 'Lodash', version: '4.17.21' },
      { system: 'NPM', name: 'Lodash', version: '4.17.21' },
    ],
    [
      { ecosystem: 'Maven', name: 'org.Example:Lib', version: '1.0.0.0' },
      { system: 'MAVEN', name: 'org.Example:Lib', version: '1.0.0.0' },
    ],
    [
      { ecosystem: 'RubyGems', name: 'RedCloth', version: '4.3.2' },
      { system: 'RUBYGEMS', name: 'RedCloth', version: '4.3.2' },
    ],
    // RubyGems platform suffix stripping while keeping prereleases
    [
      { ecosystem: 'RubyGems', name: 'grpc', version: '1.54.0-x86_64-linux' },
      { system: 'RUBYGEMS', name: 'grpc', version: '1.54.0' },
    ],
    [
      { ecosystem: 'RubyGems', name: 'grpc', version: '1.54.0-x86_64-linux-gnu' },
      { system: 'RUBYGEMS', name: 'grpc', version: '1.54.0' },
    ],
    [
      { ecosystem: 'RubyGems', name: 'nokogiri', version: '1.18.9-arm64-darwin' },
      { system: 'RUBYGEMS', name: 'nokogiri', version: '1.18.9' },
    ],
    [
      { ecosystem: 'RubyGems', name: 'openc3', version: '7.0.0-rc3' },
      { system: 'RUBYGEMS', name: 'openc3', version: '7.0.0-rc3' },
    ],
  ])('normalizes edge case %j', (input, expected) => {
    expect(normalizeDepsDevKey(input)).toEqual(expected);
  });

  it.each([
    { ecosystem: 'Maven:https://repo.example.com', name: 'g:a', version: '1.0.0' },
    { ecosystem: 'Maven:central', name: 'g:a', version: '1.0.0' },
    { ecosystem: 'Echo:PyPI', name: 'requests', version: '2.31.0' },
    { ecosystem: 'Echo:PyPi', name: 'requests', version: '2.31.0' },
    { ecosystem: 'Red Hat Lightwell:PyPI', name: 'requests', version: '2.31.0' },
    { ecosystem: 'Root:PyPI', name: 'requests', version: '2.31.0' },
    { ecosystem: 'TuxCare:PyPI', name: 'requests', version: '2.31.0' },
    { ecosystem: 'Root:npm', name: 'lodash', version: '4.17.21' },
    { ecosystem: 'NPM', name: 'lodash', version: '4.17.21' },
    { ecosystem: 'pypi', name: 'requests', version: '2.31.0' },
    { ecosystem: 'Ubuntu:22.04:LTS', name: 'openssl', version: '3.0.2-0ubuntu1' },
    { ecosystem: 'Debian:12', name: 'openssl', version: '3.0.8-1' },
    { ecosystem: 'Alpine:v3.17', name: 'openssl', version: '3.0.8-r0' },
    { ecosystem: 'GitHub Actions', name: 'actions/checkout', version: '4.1.0' },
    { ecosystem: 'Packagist', name: 'guzzlehttp/guzzle', version: '7.4.0' },
    { ecosystem: 'Linux', name: 'Kernel', version: '5.10.0' },
    { ecosystem: 'Go', name: 'stdlib', version: '1.23.4' },
    { ecosystem: 'Go', name: 'toolchain', version: 'go1.23.4' },
    { ecosystem: 'npm', name: '', version: '1.0.0' },
    { ecosystem: 'npm', name: '   ', version: '1.0.0' },
    { ecosystem: 'npm', name: 'lodash', version: '' },
    { ecosystem: 'npm', name: 'lodash', version: '   ' },
  ])('returns null for ineligible or blank target %j', (input) => {
    expect(normalizeDepsDevKey(input)).toBeNull();
  });

  it('produces collision-free cache keys across delimiters', () => {
    const a = depsDevCacheKey({ system: 'MAVEN', name: 'a:b', version: 'c' });
    const b = depsDevCacheKey({ system: 'MAVEN', name: 'a', version: 'b:c' });
    const c = depsDevCacheKey({ system: 'NPM', name: 'x\x00y', version: '1' });
    const d = depsDevCacheKey({ system: 'NPM', name: 'x', version: 'y\x001' });
    expect(a).not.toBe(b);
    expect(c).not.toBe(d);
  });
});

describe('normalizeDepsDevTarget and RubyGems platform helpers (#103)', () => {
  it('splits RubyGems platform suffixes while keeping stripRubyGemsPlatform identical', () => {
    const cases: Array<[string, { version: string; platform?: string }]> = [
      ['0.6.13793-x86_64-linux', { version: '0.6.13793', platform: 'x86_64-linux' }],
      ['1.18.9-X86_64-LINUX-GNU', { version: '1.18.9', platform: 'x86_64-linux-gnu' }],
      ['0.15.4-Java', { version: '0.15.4', platform: 'java' }],
      ['1.54.0-ruby', { version: '1.54.0', platform: 'ruby' }],
      ['0.5.11000-universal-darwin-22', { version: '0.5.11000', platform: 'universal-darwin-22' }],
      ['7.0.0-rc3', { version: '7.0.0-rc3' }],
      ['1.0.0--java', { version: '1.0.0--java' }],
      ['x86_64-linux', { version: 'x86_64-linux' }],
    ];
    for (const [input, expected] of cases) {
      expect(splitRubyGemsPlatform(input)).toEqual(expected);
      expect(stripRubyGemsPlatform(input)).toBe(expected.version);
    }

    expect(normalizeRubyGemsPlatform(' X86_64-LINUX ')).toBe('x86_64-linux');
    expect(normalizeRubyGemsPlatform('ruby')).toBeUndefined();
    expect(normalizeRubyGemsPlatform('  RUBY  ')).toBeUndefined();
    expect(normalizeRubyGemsPlatform('   ')).toBeUndefined();
    expect(normalizeRubyGemsPlatform(undefined)).toBeUndefined();
  });

  it('extracts lowercased non-ruby platform for RUBYGEMS only while keeping DepsDevKey platform-agnostic', () => {
    expect(
      normalizeDepsDevTarget({
        ecosystem: 'RubyGems',
        name: 'sorbet-static',
        version: '0.6.13793-X86_64-LINUX',
      }),
    ).toEqual({
      key: { system: 'RUBYGEMS', name: 'sorbet-static', version: '0.6.13793' },
      rubygemsPlatform: 'x86_64-linux',
    });

    expect(
      normalizeDepsDevTarget({
        ecosystem: 'RubyGems',
        name: 'RedCloth',
        version: '4.3.2',
        platform: '  UNIVERSAL-DARWIN ',
      }),
    ).toEqual({
      key: { system: 'RUBYGEMS', name: 'RedCloth', version: '4.3.2' },
      rubygemsPlatform: 'universal-darwin',
    });

    // Stripped suffix wins over explicit platform when both are provided
    expect(
      normalizeDepsDevTarget({
        ecosystem: 'RubyGems',
        name: 'sorbet-static',
        version: '0.6.13793-x86_64-linux',
        platform: 'java',
      }),
    ).toEqual({
      key: { system: 'RUBYGEMS', name: 'sorbet-static', version: '0.6.13793' },
      rubygemsPlatform: 'x86_64-linux',
    });
    expect(
      normalizeDepsDevTarget({
        ecosystem: 'RubyGems',
        name: 'sorbet-static',
        version: '0.6.13793-ruby',
        platform: 'x86_64-linux',
      }),
    ).toEqual({
      key: { system: 'RUBYGEMS', name: 'sorbet-static', version: '0.6.13793' },
    });

    // Plain ruby, blank platform, and non-RubyGems ecosystems omit rubygemsPlatform
    for (const target of [
      { ecosystem: 'RubyGems', name: 'sorbet-static', version: '0.6.13793' },
      { ecosystem: 'RubyGems', name: 'sorbet-static', version: '0.6.13793', platform: 'ruby' },
      { ecosystem: 'RubyGems', name: 'sorbet-static', version: '0.6.13793', platform: '   ' },
      { ecosystem: 'npm', name: 'lodash', version: '4.17.21', platform: 'x86_64-linux' },
      { ecosystem: 'Go', name: 'github.com/gin-gonic/gin', version: 'v1.9.1', platform: 'linux' },
    ]) {
      const normalized = normalizeDepsDevTarget(target);
      expect(normalized).not.toBeNull();
      expect(normalized).not.toHaveProperty('rubygemsPlatform');
    }
  });

  it('keeps platform-scoped cache keys collision-free and disjoint from deps.dev cache keys', () => {
    const base = { system: 'RUBYGEMS' as const, name: 'sorbet-static', version: '0.6.13793' };
    const ddKey = depsDevCacheKey(base);
    const linuxKey = rubyGemsPlatformCacheKey(base, 'x86_64-linux');
    const darwinKey = rubyGemsPlatformCacheKey(base, 'universal-darwin');
    const splitA = rubyGemsPlatformCacheKey({ name: 'a:b', version: '1' }, 'c');
    const splitB = rubyGemsPlatformCacheKey({ name: 'a', version: 'b:1' }, 'c');
    expect(new Set([ddKey, linuxKey, darwinKey]).size).toBe(3);
    expect(splitA).not.toBe(splitB);
  });
});
