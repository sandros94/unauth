import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { type Question, enter, readBranches } from "./_internal/branches.ts";
import { contributes, remaining } from "./_internal/paths.ts";
import { malformed } from "./_internal/refuse.ts";
import {
  type Assignment,
  type Exclusions,
  type LinkIndex,
  applyExclusions,
  findLinked,
} from "./_internal/routes.ts";
import { placeChain } from "./place.ts";
import { wanted } from "./question.ts";
import { checkSubject, instant } from "./rules.ts";
import type { Decision, Evidence, Permission, Rule } from "./types.ts";

/**
 * Bind a catalog, then supply evidence for one or more questions. No storage or membership lookup.
 * Each call reads the bound evidence at one instant and place. Keep it stable during the call.
 * Lists preserve order and duplicates. A refusal interrupts the call instead of returning partial results.
 * @throws `ERR_AUTHZ_CATALOG_INVALID` for an unprepared catalog.
 */
export function createReader(catalog: Catalog): {
  /** Include all applicable restrictions, even from groups that supply no assignments. */
  with<const T extends Evidence>(
    evidence: T,
  ): {
    /** Check one permission or get one boolean per permission. A list is not an AND or OR. */
    can: Check<boolean>;
    /** Include an original surviving assignment or a matching deny governing the whole question. */
    could: Check<Decision<T extends Evidence<infer TRule> ? TRule : Rule>>;
  };
};
export function createReader(catalog: Catalog) {
  indexOfCatalog(catalog);

  return {
    with(evidence: Evidence) {
      return {
        can(permissions: Permission | readonly Permission[], place?: string) {
          return ask(catalog, evidence, permissions, place, (decision) => decision.allowed);
        },
        could(permissions: Permission | readonly Permission[], place?: string) {
          return ask(catalog, evidence, permissions, place, (decision) => decision);
        },
      };
    },
  };
}

/** @throws `ERR_AUTHZ_QUESTION_INVALID`, `ERR_AUTHZ_PERMISSION_UNKNOWN`, `ERR_AUTHZ_PLACE_OUTSIDE`, `ERR_AUTHZ_ROLE_INVALID` or `ERR_AUTHZ_MALFORMED`. */
interface Check<T> {
  (permission: Permission, place?: string): T;
  (permissions: readonly Permission[], place?: string): T[];
  (permissions: Permission | readonly Permission[], place?: string): T | T[];
}

function ask<T>(
  catalog: Catalog,
  evidence: Evidence,
  permissions: Permission | readonly Permission[],
  place: string | undefined,
  select: (decision: Decision) => T,
): T | T[] {
  if (!Array.isArray(evidence?.rules)) malformed("rules");
  checkSubject(evidence.subject);
  const at = instant(evidence.at);
  let chain: Set<string> | undefined;
  let links: LinkIndex | undefined;

  function answer(permission: Permission): T {
    const scope = wanted(catalog, permission);
    chain ??= new Set<string>(placeChain(catalog, place));
    return select(decide(catalog, evidence, { target: permission, scope, chain, at, links }));
  }

  // The built-in predicate narrows mutable arrays only. `wanted` validates each permission.
  const isList: (value: typeof permissions) => value is readonly Permission[] = Array.isArray;
  if (!isList(permissions)) return answer(permissions);
  if (permissions.length > 1) links = new Map();
  const results: T[] = [];
  for (const permission of permissions) results.push(answer(permission));

  return results;
}

function decide(catalog: Catalog, evidence: Evidence, question: Question): Decision {
  const { subject } = evidence;
  const { target: permission, scope } = question;
  const { roles, parents } = indexOfCatalog(catalog);
  const root = readBranches(catalog, evidence, question);
  if (root.blocker) return { allowed: false, by: root.blocker };

  function supplies({ row, starts }: Assignment, reachable: Set<Permission>): boolean {
    if (starts.isDisjointFrom(reachable)) return false;
    const role = roles.get(row.value);
    return !role || contributes(parents, permission, reachable, role);
  }

  function find(
    layer: typeof root,
    common: Set<Permission>,
    excluded: Exclusions,
  ): Rule | undefined {
    const { assignments, sources } = layer;
    if (sources) {
      return findLinked(subject, sources, assignments, {
        excluded,
        parents,
        target: permission,
        scope: common,
        supplies,
      });
    }

    // With direct sources the route contains only the subject and the assignment's source.
    const personal = excluded.get(subject);
    for (const assignment of assignments) {
      const { row, depth } = assignment;
      const local = row.subject === subject ? undefined : excluded.get(row.subject);
      const reachable = applyExclusions(parents, permission, common, depth, local, personal);
      if (supplies(assignment, reachable)) return row;
    }
    return undefined;
  }

  const common = remaining(parents, permission, scope, root.denied);
  const by = find(root, common, root.excluded);
  if (by) return { allowed: true, by };
  if (!root.children.length) return { allowed: false };

  const pending = [{ layer: root, scope: common, excluded: root.excluded }];
  while (true) {
    const step = pending.pop();
    if (!step) return { allowed: false };
    for (const child of step.layer.children) {
      if (child.blocker) continue;
      const next = remaining(parents, permission, step.scope, child.denied);
      const excluded = enter(child, next, step.excluded);
      if (!excluded) continue;
      const row = find(child, next, excluded);
      if (row) return { allowed: true, by: row };
      if (child.children.length) pending.push({ layer: child, scope: next, excluded });
    }
  }
}
