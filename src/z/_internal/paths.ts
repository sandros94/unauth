import type { Permission } from "../types.ts";
import type { Role } from "./roles.ts";

/** Keep just the vertices that still have a path to the target after this cut. */
export function remaining(
  parents: Map<Permission, Permission[]>,
  target: Permission,
  scope: Set<Permission>,
  cut: Set<Permission>,
): Set<Permission> {
  if (cut.isDisjointFrom(scope)) return scope;
  const reached = new Set<Permission>();
  if (cut.has(target)) return reached;
  reached.add(target);
  for (const current of reached) {
    for (const source of parents.get(current) ?? []) {
      if (scope.has(source) && !cut.has(source)) reached.add(source);
    }
  }
  return reached;
}

/**
 * Walk the role DAG from the outside in. After a cut, every vertex on a surviving path
 * can still reach the target. Restricting the next search to those vertices is exact.
 * Different children inherit the same outer scope but never each other's cuts.
 */
export function contributes(
  parents: Map<Permission, Permission[]>,
  target: Permission,
  scope: Set<Permission>,
  root: Role,
): boolean {
  const pending = [{ role: root, scope }];
  const visited = new Map<Role, Set<Permission>[]>();
  for (const step of pending) {
    const { role } = step;
    if (role.direct.isDisjointFrom(step.scope)) continue;
    // A previous search of this role with every one of these vertices already covers
    // all these paths. Never union incomparable scopes: that could join two cut paths.
    const seen = visited.get(role);
    if (seen?.some((prior) => prior === step.scope || step.scope.isSubsetOf(prior))) continue;
    if (seen) seen.push(step.scope);
    else visited.set(role, [step.scope]);

    const next = remaining(parents, target, step.scope, role.cut);
    if (!role.starts.isDisjointFrom(next)) return true;
    if (next.size) {
      for (const input of role.inputs) pending.push({ role: input, scope: next });
    }
  }
  return false;
}
