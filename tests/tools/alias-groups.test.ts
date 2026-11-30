/**
 * @fileoverview Value table for alias-equivalence grouping within one OSV result.
 * @module tests/tools/alias-groups.test
 */
import { describe, expect, it } from 'vitest';
import { type AliasIdentity, aliasGroups } from '@/mcp-server/tools/alias-groups.js';

/** An advisory identity; `links` carries the upstream and related lists grouping must ignore. */
function adv(
  id: string,
  aliases: string[] = [],
  links: { upstream?: string[]; related?: string[] } = {},
): AliasIdentity & { upstream?: string[]; related?: string[] } {
  return { id, aliases, ...links };
}

describe('aliasGroups', () => {
  it.each<[string, AliasIdentity[], number, Array<string[] | undefined>]>([
    ['an empty result', [], 0, []],
    ['a singleton', [adv('A', ['CVE-1'])], 1, [undefined]],
    ['a direct alias, earlier lists later', [adv('A', ['B']), adv('B')], 1, [['B'], ['A']]],
    ['a reverse alias, later lists earlier', [adv('A'), adv('B', ['A'])], 1, [['B'], ['A']]],
    [
      'GHSA/PYSEC twins listing each other and one CVE',
      [
        adv('GHSA-8r7q-cvjq-x353', ['CVE-2014-1402', 'PYSEC-2014-8']),
        adv('PYSEC-2014-8', ['CVE-2014-1402', 'GHSA-8r7q-cvjq-x353']),
      ],
      1,
      [['PYSEC-2014-8'], ['GHSA-8r7q-cvjq-x353']],
    ],
    ['a shared CVE only', [adv('A', ['CVE-1']), adv('B', ['CVE-1'])], 1, [['B'], ['A']]],
    [
      'a transitive chain with no shared identifier at its ends',
      [adv('A', ['CVE-1']), adv('B', ['CVE-1', 'CVE-2']), adv('C', ['CVE-2'])],
      1,
      [
        ['B', 'C'],
        ['A', 'C'],
        ['A', 'B'],
      ],
    ],
    [
      'a later advisory bridging two formed groups',
      [
        adv('A', ['CVE-1']),
        adv('B', ['CVE-2']),
        adv('C', ['CVE-1']),
        adv('D', ['CVE-2']),
        adv('E', ['CVE-2', 'CVE-1']),
      ],
      1,
      [
        ['B', 'C', 'D', 'E'],
        ['A', 'C', 'D', 'E'],
        ['A', 'B', 'D', 'E'],
        ['A', 'B', 'C', 'E'],
        ['A', 'B', 'C', 'D'],
      ],
    ],
    [
      'upstream and related lists only',
      [
        adv('DEBIAN-CVE-1', [], { upstream: ['CVE-1'], related: ['USN-1'] }),
        adv('USN-1', [], { upstream: ['CVE-1'], related: ['DEBIAN-CVE-1'] }),
        adv('CVE-1', [], { related: ['USN-1'] }),
      ],
      3,
      [undefined, undefined, undefined],
    ],
    ['an alias naming an advisory outside the result', [adv('A', ['GHSA-absent'])], 1, [undefined]],
    ['an advisory aliasing itself', [adv('A', ['A', 'CVE-1'])], 1, [undefined]],
    ['a repeated ID', [adv('A'), adv('A')], 1, [undefined, undefined]],
    [
      'a repeated ID inside a group',
      [adv('A', ['CVE-1']), adv('B', ['CVE-1']), adv('A')],
      1,
      [['B'], ['A'], ['B']],
    ],
    [
      'groups and singletons interleaved, in result order',
      [
        adv('GHSA-a', ['CVE-1', 'PYSEC-a']),
        adv('GHSA-b', ['CVE-2']),
        adv('GHSA-c', ['CVE-3', 'PYSEC-c']),
        adv('PYSEC-a', ['CVE-1', 'GHSA-a']),
        adv('PYSEC-c', ['CVE-3', 'GHSA-c']),
      ],
      3,
      [['PYSEC-a'], undefined, ['PYSEC-c'], ['GHSA-a'], ['GHSA-c']],
    ],
  ])('groups %s', (_name, advisories, distinctCount, sameAs) => {
    expect(aliasGroups(advisories)).toEqual({ distinctCount, sameAs });
  });

  it.each([
    ['forward', (i: number) => i],
    ['reverse', (i: number) => 63 - i],
    ['interleaved', (i: number) => (i % 2 === 0 ? i / 2 : 63 - (i - 1) / 2)],
  ])('closes a 64-link chain presented in %s order', (_order, position) => {
    // Link k shares CVE-k with link k+1, so only the whole chain connects its ends.
    const chain = Array.from({ length: 64 }, (_, k) =>
      adv(`ADV-${k}`, [`CVE-${k}`, ...(k > 0 ? [`CVE-${k - 1}`] : [])]),
    );
    const advisories = Array.from({ length: 64 }, (_, i) => chain[position(i)]!);
    const ids = advisories.map(({ id }) => id);
    const { distinctCount, sameAs } = aliasGroups(advisories);
    expect(distinctCount).toBe(1);
    expect(sameAs).toEqual(ids.map((id) => ids.filter((other) => other !== id)));
  });

  it('keeps two chains apart until a single identifier joins them', () => {
    const left = Array.from({ length: 8 }, (_, k) => adv(`L-${k}`, [`LC-${k}`, `LC-${k + 1}`]));
    const right = Array.from({ length: 8 }, (_, k) => adv(`R-${k}`, [`RC-${k}`, `RC-${k + 1}`]));
    expect(aliasGroups([...left, ...right]).distinctCount).toBe(2);
    const joined = aliasGroups([...left, ...right, adv('BRIDGE', ['LC-8', 'RC-0'])]);
    expect(joined.distinctCount).toBe(1);
    expect(joined.sameAs.at(-1)).toEqual([...left, ...right].map(({ id }) => id));
  });
});
