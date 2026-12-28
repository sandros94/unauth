import { type Catalog, defineCatalog } from "unauth/z";
import { type Database, transaction } from "../../application/db.ts";
import { CAPABILITIES as cap } from "./authz.ts";

const subscriber = [cap.read];
const contributor = [...subscriber, cap.edit_posts, cap.delete_posts];
const author = [...contributor, cap.edit_published_posts, cap.publish_posts];
const editor = [...author, cap.edit_others_posts, cap.read_private_posts];
const defaults = new Map<string, readonly string[]>([
  ["subscriber", subscriber],
  ["contributor", contributor],
  ["author", author],
  ["editor", editor],
  ["administrator", ["*"]],
]);

export function siteRoles(db: Database) {
  db.exec("CREATE TABLE roles (name TEXT PRIMARY KEY, entries TEXT NOT NULL) STRICT");
  const save = db.prepare(`INSERT INTO roles VALUES (?, ?)
    ON CONFLICT(name) DO UPDATE SET entries = excluded.entries`);

  function load() {
    const roles = db
      .prepare("SELECT name, entries FROM roles")
      .all()
      .map(({ name, entries }) => {
        if (typeof name !== "string" || typeof entries !== "string")
          throw new Error("Invalid role row.");
        const values: unknown = JSON.parse(entries);
        if (
          !Array.isArray(values) ||
          !values.every((value): value is string => typeof value === "string")
        ) {
          throw new Error(`Invalid capabilities for ${name}.`);
        }
        return [name, values] as const;
      });
    return defineCatalog({
      permissions: Object.values(cap),
      places: false,
      roles: Object.fromEntries(roles),
    });
  }

  let catalog: Catalog = transaction(db, () => {
    for (const [name, entries] of defaults) save.run(name, JSON.stringify(entries));
    return load();
  });

  function addRole(name: string, entries: readonly string[]) {
    // Publish only after COMMIT, including any deferred constraint checks.
    catalog = transaction(db, () => {
      save.run(name, JSON.stringify(entries));
      return load();
    });
  }

  function addCap(name: string, capability: (typeof cap)[keyof typeof cap]) {
    const entries = catalog.roles?.[name];
    if (!entries || !Object.hasOwn(catalog.roles ?? {}, name)) throw new Error(`No role ${name}.`);
    if (!entries.includes(capability)) addRole(name, [...entries, capability]);
  }

  function resetRole(name: string) {
    const entries = defaults.get(name);
    if (!entries) throw new Error(`No default role ${name}.`);
    addRole(name, entries);
  }

  return {
    get catalog() {
      return catalog;
    },
    addRole,
    addCap,
    resetRole,
  };
}
