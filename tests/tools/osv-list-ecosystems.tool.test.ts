/**
 * @fileoverview Tests for osv_list_ecosystems tool.
 * @module tests/tools/osv-list-ecosystems.tool.test
 */

import { createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { describe, expect, it } from 'vitest';
import { osvListEcosystems } from '@/mcp-server/tools/definitions/osv-list-ecosystems.tool.js';
import {
  canonicalEcosystem,
  NO_SUFFIX_ECOSYSTEMS,
  SUPPORTED_ECOSYSTEMS,
} from '@/services/osv-api/ecosystem-catalog.js';

describe('osvListEcosystems', () => {
  it('returns all supported ecosystems', async () => {
    const ctx = createMockContext();
    const result = await osvListEcosystems.handler({}, ctx);
    expect(result.ecosystems).toHaveLength(SUPPORTED_ECOSYSTEMS.length);
    expect(result.ecosystems).toContain('npm');
    expect(result.ecosystems).toContain('PyPI');
    expect(result.ecosystems).toContain('crates.io');
    expect(result.ecosystems).toContain('Go');
    expect(result.ecosystems).toContain('Maven');
  });

  it('includes the advisory note field', async () => {
    const ctx = createMockContext();
    const result = await osvListEcosystems.handler({}, ctx);
    expect(result.note).toBeTruthy();
    expect(result.note.length).toBeGreaterThan(10);
  });

  it('does not include incorrect ecosystem strings', async () => {
    const ctx = createMockContext();
    const result = await osvListEcosystems.handler({}, ctx);
    // The list shows canonical spellings, even when queries accept other casing.
    expect(result.ecosystems).not.toContain('pypi');
    expect(result.ecosystems).not.toContain('NPM');
    // #12: GSD is an OSV vulnerability-ID prefix, not an ecosystem — OSV rejects it.
    expect(result.ecosystems).not.toContain('GSD');
  });

  it('pins the catalog — 53 accepted schema names + GIT, GSD absent (#12)', async () => {
    const ctx = createMockContext();
    const result = await osvListEcosystems.handler({}, ctx);
    // Offline guard: the count is the schema's ecosystemName members OSV.dev accepts (53) plus GIT.
    // `bun run check:ecosystems` reports upstream drift; update SUPPORTED_ECOSYSTEMS and this number together.
    expect(result.ecosystems).toHaveLength(54);
    expect(new Set(result.ecosystems).size).toBe(result.ecosystems.length);
    // A representative slice of the catalog — including the entries earlier lists omitted.
    for (const eco of [
      'AlmaLinux',
      'Alpaquita',
      'Azure Linux',
      'Ubuntu',
      'FreeBSD',
      'Homebrew',
      'Kubernetes',
      'Red Hat',
      'Raspberry Pi OS',
      'Red Hat Lightwell',
      'VSCode',
      'WordPress',
      'npm',
      'PyPI',
      'crates.io',
      'GIT',
    ]) {
      expect(result.ecosystems).toContain(eco);
    }
    const text = osvListEcosystems.format!(result)
      .map((block) => (block.type === 'text' ? block.text : ''))
      .join('\n');
    expect(text).toContain('`Raspberry Pi OS`');
    expect(text).toContain('`Red Hat Lightwell`');
    // GSD is a vulnerability-ID prefix, not an ecosystem, and must never reappear.
    expect(result.ecosystems).not.toContain('GSD');
  });

  it('states the catalog rule and one verification date in the note and the description', async () => {
    const result = await osvListEcosystems.handler({}, createMockContext());
    const dates = [result.note, osvListEcosystems.description].map(
      (text) => text.match(/\d{4}-\d{2}-\d{2}/g) ?? [],
    );
    expect(dates[0]).toHaveLength(1);
    expect(dates[1]).toEqual(dates[0]);
    for (const text of [result.note, osvListEcosystems.description]) {
      expect(text).toContain('GIT');
      expect(text).toMatch(/accept/i);
      expect(text).toContain('Alpine:v3.17');
      expect(text).not.toContain('Preserve suffix spelling.');
      expect(text).toContain(
        'Recognized tuple suffix aliases resolve to their release or variant, such as Ubuntu:jammy to Ubuntu:22.04:LTS. Bases such as npm, PyPI, and crates.io take no suffix.',
      );
    }
  });

  it('draws every no-suffix base from the catalog, keeping suffixed Docker Hardened Images out', () => {
    // Docker Hardened Images names no schema suffix, yet OSV.dev keys forms such as `:Debian:13`.
    expect(NO_SUFFIX_ECOSYSTEMS.size).toBe(28);
    for (const base of NO_SUFFIX_ECOSYSTEMS) expect(SUPPORTED_ECOSYSTEMS).toContain(base);
    expect(SUPPORTED_ECOSYSTEMS).toContain('Docker Hardened Images');
    expect(NO_SUFFIX_ECOSYSTEMS.has('Docker Hardened Images')).toBe(false);
    // Every base whose suffix the catalog resolves or keeps stays out of the set.
    for (const base of ['Debian', 'Alpine', 'Ubuntu', 'Maven', 'Packagist', 'Echo', 'Red Hat'])
      expect(NO_SUFFIX_ECOSYSTEMS.has(base)).toBe(false);
  });

  it('keeps bare package-manager names off the list and mapped to listed ecosystems', async () => {
    const { ecosystems } = await osvListEcosystems.handler({}, createMockContext());
    // A listed name always folds to itself, so a new catalog entry never hides behind a mapping.
    for (const ecosystem of ecosystems) {
      expect(canonicalEcosystem(ecosystem.toLowerCase())).toBe(ecosystem);
      expect(canonicalEcosystem(ecosystem.toUpperCase())).toBe(ecosystem);
    }
    const folded = ecosystems.map((ecosystem) => ecosystem.toLowerCase());
    for (const [name, ecosystem] of [
      ['cargo', 'crates.io'],
      ['crates', 'crates.io'],
      ['composer', 'Packagist'],
      ['python', 'PyPI'],
      ['pip', 'PyPI'],
      ['gem', 'RubyGems'],
    ] as const) {
      expect(folded).not.toContain(name);
      expect(ecosystems).toContain(ecosystem);
      expect(canonicalEcosystem(name)).toBe(ecosystem);
    }
  });

  it('formats output with ecosystem list', () => {
    const output = {
      ecosystems: ['npm', 'PyPI', 'crates.io'],
      note: 'Test note.',
    };
    const blocks = osvListEcosystems.format!(output);
    const text = (blocks[0] as { text: string }).text;
    expect(text).toContain('npm');
    expect(text).toContain('PyPI');
    expect(text).toContain('crates.io');
    expect(text).toContain('Test note.');
  });
});
