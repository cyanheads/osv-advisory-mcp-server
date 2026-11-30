/**
 * @fileoverview Alias-equivalence groups within one OSV result: advisories whose IDs and aliases
 * share an identifier, directly or through a chain, describe one vulnerability.
 * @module mcp-server/tools/alias-groups
 */

/** The identity fields grouping reads. `upstream` and `related` lists never join advisories. */
export interface AliasIdentity {
  readonly aliases: readonly string[];
  readonly id: string;
}

/** Groups over one result, positionally matching its advisories. */
export interface AliasGroups {
  /** Number of groups: the result's distinct vulnerabilities. */
  readonly distinctCount: number;
  /**
   * Per advisory, the distinct IDs of the other advisories in its group, in result order and
   * never its own ID; undefined when no other advisory shares an identifier with it.
   */
  readonly sameAs: ReadonlyArray<string[] | undefined>;
}

/** A union-find node; a root has no parent and carries its group's size. */
interface GroupNode {
  parent: GroupNode | undefined;
  size: number;
}

/** Union by size keeps every tree within log2(n) levels, so lookups need no path compression. */
function rootOf(node: GroupNode): GroupNode {
  let root = node;
  while (root.parent) root = root.parent;
  return root;
}

function union(a: GroupNode, b: GroupNode): void {
  let root = rootOf(a);
  let child = rootOf(b);
  if (root === child) return;
  if (root.size < child.size) [root, child] = [child, root];
  child.parent = root;
  root.size += child.size;
}

/**
 * Join advisories whose `{id} ∪ aliases` sets share any identifier, closed transitively, as
 * osv-scanner groups one package's results. Advisories repeating one ID form one group.
 */
export function aliasGroups(advisories: readonly AliasIdentity[]): AliasGroups {
  const entries = advisories.map(({ id, aliases }) => {
    const node: GroupNode = { parent: undefined, size: 1 };
    return { id, aliases, node };
  });
  // Each identifier joins every later holder to its first holder.
  const holders = new Map<string, GroupNode>();
  const claim = (identifier: string, node: GroupNode) => {
    const first = holders.get(identifier);
    if (first === undefined) holders.set(identifier, node);
    else union(first, node);
  };
  for (const { id, aliases, node } of entries) {
    claim(id, node);
    for (const alias of aliases) claim(alias, node);
  }
  // Insertion order keeps each group's IDs in result order; a repeated ID appears once.
  const groups = new Map<GroupNode, Set<string>>();
  const members = entries.map(({ id, node }) => {
    const root = rootOf(node);
    let ids = groups.get(root);
    if (ids === undefined) {
      ids = new Set();
      groups.set(root, ids);
    }
    ids.add(id);
    return { id, ids };
  });
  return {
    distinctCount: groups.size,
    sameAs: members.map(({ id, ids }) => {
      const others = [...ids].filter((other) => other !== id);
      return others.length > 0 ? others : undefined;
    }),
  };
}
