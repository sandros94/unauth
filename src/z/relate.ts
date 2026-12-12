import { compiledOf } from "./_internal/compiled.ts";
import { sortedUnique } from "./_internal/grammar.ts";
import {
  assertQuestionPermission,
  blocking,
  down,
  spellings,
  wanted,
} from "./_internal/permissions.ts";
import type { Catalog } from "./catalog.ts";

export interface RelatedValues {
  allow: string[];
  deny: string[];
  exclude: string[];
  presets: string[];
}

export function relatedValues<TPermission extends string>(
  catalog: Catalog<TPermission>,
  permission: NoInfer<TPermission>,
): RelatedValues {
  const compiled = compiledOf(catalog);
  const asked = assertQuestionPermission(compiled, permission);
  const satisfying = wanted(compiled, asked);
  const presets: string[] = [];
  for (const [name, role] of compiled.presets) {
    for (const given of role.gives) {
      if (satisfying.has(given)) {
        presets.push(name);
        break;
      }
    }
  }
  return {
    allow: spelled(satisfying),
    deny: spelled(blocking(compiled, asked)),
    exclude: spelled(down(compiled, asked)),
    presets: sortedUnique(presets),
  };
}

function spelled(permissions: Iterable<string>): string[] {
  const values: string[] = [];
  for (const permission of permissions) values.push(...spellings(permission));
  return sortedUnique(values);
}
