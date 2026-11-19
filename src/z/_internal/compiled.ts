import { catalogInvalid } from "./errors.ts";

/** Catalog data checked for shape: the members the model defines, lists of strings, nothing else. */
export interface PlainCatalogData {
  readonly permissions: readonly string[];
  readonly implies?: Readonly<Record<string, readonly string[]>>;
  readonly presets?: Readonly<Record<string, readonly string[]>>;
  readonly places?: false | Readonly<Record<string, readonly string[]>>;
}

/**
 * What a role resolves to: `gives`, the concrete permissions it gives (the model's `P`), and
 * `withholds`, what it still forbids to the roles that reference it (`E`). Only resolution reads
 * `withholds`: everything else reads `gives`.
 */
export interface ResolvedRole {
  readonly gives: ReadonlySet<string>;
  readonly withholds: ReadonlySet<string>;
}

/**
 * What a catalog says about places: `open`, nothing, so every canonical key fits; `none`, no
 * places, so only the root fits; `declared`, a structure, where `under` maps `"/"` or a level to
 * the levels that may sit directly under it and `anywhere` holds the levels that may sit under the
 * root and under every level.
 */
export type Structure =
  | { readonly kind: "open" }
  | { readonly kind: "none" }
  | {
      readonly kind: "declared";
      readonly levels: ReadonlySet<string>;
      readonly under: ReadonlyMap<string, ReadonlySet<string>>;
      readonly anywhere: ReadonlySet<string>;
    };

/**
 * A catalog checked and compiled: every lookup the engine makes, precomputed. Every set and map
 * is shared, never to be mutated.
 */
export interface CompiledCatalog {
  readonly fingerprint: string;
  /** Every declared permission. */
  readonly permissions: ReadonlySet<string>;
  /** The declared permissions by resource, for `resource:*`. */
  readonly byResource: ReadonlyMap<string, ReadonlySet<string>>;
  /** The declared permissions by action, for `*:action`. */
  readonly byAction: ReadonlyMap<string, ReadonlySet<string>>;
  /** For each declared permission that implies any, every permission it implies, transitively, itself left out. */
  readonly implies: ReadonlyMap<string, ReadonlySet<string>>;
  /** For each declared permission implied by any, every permission that implies it, transitively, itself left out. */
  readonly impliedBy: ReadonlyMap<string, ReadonlySet<string>>;
  /** Every preset, resolved. */
  readonly presets: ReadonlyMap<string, ResolvedRole>;
  /** Every preset's entries, as the catalog writes them. */
  readonly presetEntries: ReadonlyMap<string, readonly string[]>;
  readonly structure: Structure;
}

/** What only compiling a catalog computes: everything else of its compiled form follows from these and its data. */
export interface CompiledParts {
  readonly fingerprint: string;
  /** The implications closed, as {@link CompiledCatalog} holds them. */
  readonly implies: ReadonlyMap<string, ReadonlySet<string>>;
  readonly presets: ReadonlyMap<string, ResolvedRole>;
  readonly structure: Structure;
}

/**
 * The compiled form of catalog data from what compiling computed of it: the declared permissions
 * by resource and by action, what implies each permission and the entries of each preset are
 * built here, in the order the data and `parts` give. Nothing is checked.
 */
export function compiledFrom(data: PlainCatalogData, parts: CompiledParts): CompiledCatalog {
  const byResource = new Map<string, Set<string>>();
  const byAction = new Map<string, Set<string>>();
  for (const permission of data.permissions) {
    const colon = permission.indexOf(":");
    addTo(byResource, permission.slice(0, colon), permission);
    addTo(byAction, permission.slice(colon + 1), permission);
  }
  const impliedBy = new Map<string, Set<string>>();
  for (const [above, below] of parts.implies) {
    for (const permission of below) addTo(impliedBy, permission, above);
  }
  return Object.freeze({
    fingerprint: parts.fingerprint,
    permissions: new Set(data.permissions),
    byResource,
    byAction,
    implies: parts.implies,
    impliedBy,
    presets: parts.presets,
    presetEntries: new Map(Object.entries(data.presets ?? {})),
    structure: parts.structure,
  });
}

/** Adds `value` to the set under `key`, creating it. */
export function addTo(map: Map<string, Set<string>>, key: string, value: string): void {
  const set = map.get(key);
  if (set) set.add(value);
  else map.set(key, new Set([value]));
}

/** The public face of a catalog: its data and the fingerprint computed over it. */
export interface CatalogLike {
  readonly data: unknown;
  readonly fingerprint: unknown;
}

/**
 * The compiled form of a catalog, recorded when the catalog was made. Nothing is compiled here, so
 * no operation pays for a check or holds the code of one: a value that was not made as a catalog
 * is `ERR_AUTHZ_CATALOG_INVALID` (`shape`), whatever it holds.
 */
export function compiledOf(catalog: CatalogLike): CompiledCatalog {
  const known = compiled.get(catalog);
  if (known) return known;
  throw catalogInvalid("The catalog was neither defined nor unpacked.", {
    reason: "shape",
    at: "catalog",
  });
}

/** Records the compiled form of a catalog built from it, so {@link compiledOf} finds it at once. */
export function rememberCompiled(catalog: CatalogLike, result: CompiledCatalog): void {
  compiled.set(catalog, result);
}

const compiled = new WeakMap<object, CompiledCatalog>();
