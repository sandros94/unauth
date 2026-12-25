import { subjectKey } from "../rules.ts";
import type { Branch, Permission, Rule } from "../types.ts";
import { remaining } from "./paths.ts";
import { malformed } from "./refuse.ts";

export interface Assignment {
  row: Rule;
  source: string;
  depth: number;
  starts: Set<Permission>;
}

export type Exclusions = Map<string, Map<Permission, number>>;
export type Sources = Map<string, string[]>;

/** Only the supplied links are independent of permission. Never retain this index across calls. */
export type LinkIndex = Map<NonNullable<Branch["links"]>, Sources>;

export function readLinks(links: Branch["links"], index?: LinkIndex): Sources | undefined {
  if (links === undefined) return undefined;
  if (!Array.isArray(links)) malformed("links");
  const known = index?.get(links);
  if (known) return known;

  const sources: Sources = new Map();
  for (const link of links) {
    if (!Array.isArray(link) || link.length !== 2) malformed("links");
    const member = subjectKey(link[0]);
    const source = subjectKey(link[1]);
    const list = sources.get(member);
    if (list) list.push(source);
    else sources.set(member, [source]);
  }
  index?.set(links, sources);
  return sources;
}

/** A cut at the assignment's place or deeper on this chain removes the vertex. */
export function applyExclusions(
  parents: Map<Permission, Permission[]>,
  target: Permission,
  scope: Set<Permission>,
  depth: number,
  local?: Map<Permission, number>,
  personal?: Map<Permission, number>,
): Set<Permission> {
  if (!local && !personal) return scope;
  const cut = new Set<Permission>();
  for (const [vertex, end] of local ?? []) if (end >= depth) cut.add(vertex);
  for (const [vertex, end] of personal ?? []) if (end >= depth) cut.add(vertex);
  return remaining(parents, target, scope, cut);
}

/** Follow only supplied links. At one depth every assignment faces the same cut at a given node. */
export function findLinked(
  subject: string,
  sources: Sources,
  assignments: Assignment[],
  search: {
    excluded: Exclusions;
    parents: Map<Permission, Permission[]>;
    target: Permission;
    scope: Set<Permission>;
    supplies: (assignment: Assignment, reachable: Set<Permission>) => boolean;
  },
): Rule | undefined {
  const { excluded, parents, target, scope, supplies } = search;
  const depths = new Map<number, Map<string, Assignment[]>>();
  for (const assignment of assignments) {
    if (assignment.starts.isDisjointFrom(scope)) continue;
    const depth = excluded.size ? assignment.depth : 0;
    let rows = depths.get(depth);
    if (!rows) {
      rows = new Map();
      depths.set(depth, rows);
    }
    const { source } = assignment;
    const list = rows.get(source);
    if (list) list.push(assignment);
    else rows.set(source, [assignment]);
  }

  for (const [depth, rows] of depths) {
    const visited = new Map<string, Set<Permission>[]>();
    const pending = [{ subject, scope }];
    for (const step of pending) {
      const current = step.subject;
      const next = applyExclusions(parents, target, step.scope, depth, excluded.get(current));
      if (!next.size) continue;

      // Traversing a cycle can only remove possibilities. A previously wider search
      // covers this continuation, but two incomparable routes must stay separate.
      const seen = visited.get(current);
      if (seen?.some((prior) => prior === next || next.isSubsetOf(prior))) continue;
      if (seen) seen.push(next);
      else visited.set(current, [next]);

      for (const assignment of rows.get(current) ?? []) {
        if (supplies(assignment, next)) return assignment.row;
      }
      for (const source of sources.get(current) ?? [])
        pending.push({ subject: source, scope: next });
    }
  }
  return undefined;
}
