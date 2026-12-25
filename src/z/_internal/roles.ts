import type { Permission } from "../types.ts";
import { invalidDeclaration, ordered } from "./declarations.ts";
import { isRoleName, readRoleEntry } from "./vocabulary.ts";

/** A role selects `direct` as a restriction. An assignment also needs the cuts on each input. */
export interface Role {
  direct: Set<Permission>;
  starts: Set<Permission>;
  inputs: Role[];
  cut: Set<Permission>;
}

export function prepareRoles(
  declarations: Map<string, string[]>,
  patterns: Map<string, Permission[]>,
): { roles: Map<string, Role>; names: Map<Permission, string[]> } {
  const references = new Map<string, string[]>();
  const definitions = new Map<string, Map<string, boolean>>();
  for (const [name, entries] of declarations) {
    if (!isRoleName(name)) invalidDeclaration("roles", "syntax", name);
    const at = `roles.${name}`;
    const dependencies: string[] = [];
    const definition = new Map<string, boolean>();
    for (const entry of entries) {
      const parsed = readRoleEntry(entry);
      if (!parsed) invalidDeclaration(at, "syntax", entry);
      const { value, subtract } = parsed;
      if (definition.has(value)) invalidDeclaration(at, "conflict", value);
      if (declarations.has(value)) dependencies.push(value);
      else if (!patterns.has(value)) invalidDeclaration(at, "unknown", value);
      definition.set(value, subtract);
    }
    references.set(name, dependencies);
    definitions.set(name, definition);
  }

  const roles = new Map<string, Role>();
  const names = new Map<Permission, string[]>();
  for (const name of ordered(references, "roles")) {
    const cut = new Set<Permission>();
    const starts = new Set<Permission>();
    const inputs: Role[] = [];
    for (const [value, subtract] of definitions.get(name) ?? []) {
      const role = roles.get(value);
      if (role && !subtract) inputs.push(role);
      else {
        const target = subtract ? cut : starts;
        for (const permission of role?.direct ?? patterns.get(value) ?? []) target.add(permission);
      }
    }
    for (const permission of cut) starts.delete(permission);

    // Only zero-edge paths can be flattened. A child's cut must stay with that child's paths.
    const direct = inputs.length ? new Set(starts) : starts;
    for (const input of inputs) {
      for (const permission of input.direct) {
        if (!cut.has(permission)) direct.add(permission);
      }
    }
    roles.set(name, { direct, starts, inputs, cut });
    for (const permission of direct) {
      const matches = names.get(permission);
      if (matches) matches.push(name);
      else names.set(permission, [name]);
    }
  }
  return { roles, names };
}
