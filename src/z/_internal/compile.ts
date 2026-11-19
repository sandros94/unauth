import { type CompiledCatalog, type PlainCatalogData, addTo, compiledFrom } from "./compiled.ts";
import { catalogInvalid } from "./errors.ts";
import { catalogFingerprint } from "./fingerprint.ts";
import { isPermission } from "./grammar.ts";
import { closeImplications } from "./implications.ts";
import { resolvePresets } from "./presets.ts";
import { compileStructure } from "./structure.ts";

/**
 * Checks catalog data, checked for shape already, against every rule on catalogs and compiles it.
 * Throws `ERR_AUTHZ_CATALOG_INVALID` naming the first rule broken.
 */
export function compileCatalog(data: PlainCatalogData): CompiledCatalog {
  const permissions = new Set<string>();
  for (const permission of data.permissions) {
    if (!isPermission(permission)) throw invalid("token", "permissions", permission);
    if (permissions.has(permission)) throw invalid("duplicate", "permissions", permission);
    permissions.add(permission);
  }

  const direct = new Map<string, Set<string>>();
  for (const [from, targets] of Object.entries(data.implies ?? {})) {
    if (!permissions.has(from)) throw invalid("implication", "implies", from);
    for (const target of targets) {
      if (!permissions.has(target)) throw invalid("implication", `implies.${from}`, target);
      addTo(direct, from, target);
    }
  }

  const base = compiledFrom(data, {
    fingerprint: catalogFingerprint(data),
    implies: closeImplications(direct),
    presets: new Map(),
    structure: compileStructure(data.places),
  });
  return Object.freeze({ ...base, presets: resolvePresets(base, data.presets) });
}

const MESSAGES = {
  token: "The catalog names a permission that is not two tokens joined by a colon.",
  duplicate: "The catalog declares a permission twice.",
  implication: "An implication names a permission the catalog does not declare.",
} as const;

/**
 * A frozen copy of `input` when it is catalog data in shape: a plain object holding only the four
 * members the model defines, each list a list of strings and each map a plain object. Absent
 * `permissions` reads as none. Anything else is `ERR_AUTHZ_CATALOG_INVALID` (`shape`), with `at`
 * naming a member the model does not define. The values themselves are checked when the copy is
 * compiled.
 */
export function readCatalogData(input: unknown): PlainCatalogData {
  const data = plainObject(input, "catalog");
  for (const member of Object.keys(data)) {
    if (!MEMBERS.has(member)) throw shapeError(member);
  }
  const copy: {
    permissions: readonly string[];
    implies?: Readonly<Record<string, readonly string[]>>;
    presets?: Readonly<Record<string, readonly string[]>>;
    places?: false | Readonly<Record<string, readonly string[]>>;
  } = { permissions: data.permissions === undefined ? [] : list(data.permissions, "permissions") };
  if (data.implies !== undefined) copy.implies = listMap(data.implies, "implies");
  if (data.presets !== undefined) copy.presets = listMap(data.presets, "presets");
  if (data.places !== undefined) {
    copy.places = data.places === false ? false : listMap(data.places, "places");
  }
  return Object.freeze(copy);
}

function invalid(reason: keyof typeof MESSAGES, at: string, value: unknown) {
  return catalogInvalid(MESSAGES[reason], { reason, at, value });
}

const MEMBERS: ReadonlySet<string> = new Set(["permissions", "implies", "presets", "places"]);

function plainObject(value: unknown, at: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw shapeError(at);
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw shapeError(at);
  return Object.fromEntries(Object.entries(value));
}

function list(value: unknown, at: string): readonly string[] {
  if (!Array.isArray(value)) throw shapeError(at);
  const out: string[] = [];
  for (let index = 0; index < value.length; index++) {
    const item: unknown = value[index];
    if (typeof item !== "string") throw shapeError(at);
    out.push(item);
  }
  return Object.freeze(out);
}

function listMap(value: unknown, at: string): Readonly<Record<string, readonly string[]>> {
  const source = plainObject(value, at);
  return Object.freeze(
    Object.fromEntries(
      Object.entries(source).map(([name, items]) => [name, list(items, `${at}.${name}`)]),
    ),
  );
}

function shapeError(at: string) {
  return catalogInvalid("The catalog is not catalog data.", { reason: "shape", at });
}
