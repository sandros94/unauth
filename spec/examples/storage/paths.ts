import type { Catalog, Permission } from "unauth/z";

import type { Store } from "./schema.ts";

/** Rebuild the entire small catalog, including roles that depend on an edited role. */
export function rebuildPaths(db: Store, catalog: Catalog): void {
  const roles = new Map(Object.entries(catalog.roles ?? {}));
  if (catalog.permissions.length > 32 || roles.size > 32) {
    throw new RangeError("Use the reader above 32 permissions or 32 roles.");
  }

  const paths = new Map<string, Set<Path>>();
  let count = 0;

  for (const start of catalog.permissions) {
    const [resource, action] = start.split(":");
    const spellings = [start, `${resource}:*`, `*:${action}`, "*"];

    function extend(destination: Permission, prefix: Permission[]): void {
      if (++count > 2048) throw new RangeError("Use the reader above 2048 implication paths.");
      const path = { destination, steps: [...prefix, destination] };

      for (const value of spellings) {
        const matches = paths.get(value);
        if (matches) matches.add(path);
        else paths.set(value, new Set([path]));
      }

      for (const next of catalog.implies?.[destination] ?? []) {
        extend(next, path.steps);
      }
    }

    extend(start, []);
  }

  function resolve(value: string): Set<Path> {
    const known = paths.get(value);
    if (known) return known;
    const entries = roles.get(value);
    if (!entries) throw new Error(`Unknown catalog value: ${value}.`);

    const contributions = new Set<Path>();
    const cuts = new Set<Permission>();

    for (const entry of entries) {
      const subtract = entry.startsWith("-");

      for (const path of resolve(subtract ? entry.slice(1) : entry)) {
        if (!subtract) contributions.add(path);
        // A subtracted role selects only its surviving zero-edge paths.
        else if (path.steps.length === 1) cuts.add(path.destination);
      }
    }

    for (const path of contributions) {
      if (path.steps.some((step) => cuts.has(step))) contributions.delete(path);
    }

    paths.set(value, contributions);

    return contributions;
  }

  for (const name of roles.keys()) resolve(name);

  const insert = db.prepare("INSERT INTO paths (destination, value, steps) VALUES (?, ?, ?)");
  db.exec("SAVEPOINT rebuild");

  try {
    db.exec("DELETE FROM indexed_catalog; DELETE FROM paths");

    for (const [value, matches] of paths) {
      for (const { destination, steps } of matches) {
        insert.run(destination, value, JSON.stringify(steps));
      }
    }

    db.prepare("INSERT INTO indexed_catalog VALUES (?)").run(JSON.stringify(catalog));
    db.exec("RELEASE rebuild");
  } catch (error) {
    db.exec("ROLLBACK TO rebuild; RELEASE rebuild");
    throw error;
  }
}

interface Path {
  destination: Permission;
  steps: Permission[];
}
