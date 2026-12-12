import { compiledOf } from "./_internal/compiled.ts";
import { roleInvalid, roleNameMalformed } from "./_internal/errors.ts";
import { isRoleName, sortedUnique } from "./_internal/grammar.ts";
import { roleReader } from "./_internal/roles.ts";
import type { Catalog } from "./catalog.ts";
import type { StoredRole } from "./types.ts";

export interface ResolveRoleOptions {
  roles?: readonly StoredRole[];
}

export function resolveRole<TPermission extends string>(
  catalog: Catalog<TPermission>,
  name: string,
  options?: ResolveRoleOptions,
): TPermission[] {
  const compiled = compiledOf(catalog);
  if (!isRoleName(name)) throw roleNameMalformed(name);
  const reader = roleReader(compiled, options?.roles);
  if (!reader.exists(name)) {
    throw roleInvalid("The role is neither a preset nor a stored role handed in.", {
      role: name,
      reason: "unknown",
    });
  }
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a role gives only permissions the catalog declares
  return sortedUnique(reader.resolve(name).gives) as TPermission[];
}
