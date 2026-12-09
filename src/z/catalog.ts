import { compileCatalog, readCatalogData } from "./_internal/compile.ts";
import { rememberCompiled } from "./_internal/compiled.ts";

/** A permission, or a wildcard over the declared ones: `report:*`, `*:read`, `*`. */
export type PermissionPattern<TPermission extends string = string> =
  | TPermission
  | "*"
  | (TPermission extends `${infer TResource}:${infer TAction}`
      ? `${TResource}:*` | `*:${TAction}`
      : never);

/** One entry of a role: a permission pattern, the name of a role, or either one excluded with `-`. */
export type RoleEntry<TPermission extends string = string, TRole extends string = string> =
  | PermissionPattern<TPermission>
  | TRole
  | `-${PermissionPattern<TPermission> | TRole}`;

/**
 * The vocabulary of an application, in the shape the model gives it: this object is what the
 * fingerprint is computed over, so it is the same data in every language.
 */
export interface CatalogData<TPermission extends string = string, TPreset extends string = string> {
  /** Every permission the application recognises, each `resource:action`. */
  permissions: readonly TPermission[];
  /** What a permission includes: `{ "report:write": ["report:read"] }`. */
  implies?: { readonly [K in NoInfer<TPermission>]?: readonly NoInfer<TPermission>[] };
  /**
   * Roles defined in code. An entry is a declared permission, a wildcard over declared ones, the
   * name of another preset, or any of those prefixed with `-` to exclude it.
   */
  presets?: {
    readonly [K in TPreset]: readonly RoleEntry<NoInfer<TPermission>, NoInfer<TPreset>>[];
  };
  /**
   * The structure of places, all or nothing.
   * - an object: which level may sit under which. The key is a level, `/` for the root, or `*` for
   *   the root and every level. A place that does not fit is refused.
   * - `false`: the application has no places, and every place but the root is refused.
   * - absent: places are not checked beyond their grammar.
   */
  places?: false | Record<string, readonly string[]>;
}

/**
 * A catalog the engine checked. Hand it as the first argument to every function of `unauth/z`.
 * `TPermission` and `TPreset` are the names it declares, for the compiler to check every question
 * against: a catalog from {@link defineCatalog} carries them, one from {@link readCatalog} has plain
 * strings.
 */
export interface Catalog<TPermission extends string = string, TPreset extends string = string> {
  readonly data: CatalogData;
  /** Equal for two catalogs that declare the same things. Grants carry it. */
  readonly fingerprint: string;
  /** The declared names, for the compiler only: never set on the object. */
  readonly [vocabulary]?: { readonly permission: TPermission; readonly preset: TPreset };
}

/**
 * The permissions a catalog declares: `type Permission = PermissionOf<typeof catalog>`. Catalog
 * data does not compile: check it first with {@link defineCatalog}.
 */
export type PermissionOf<TCatalog extends Catalog> =
  TCatalog extends Catalog<infer TPermission, infer _TPreset> ? TPermission : never;

/**
 * The presets a catalog declares: `type Preset = PresetOf<typeof catalog>`. Catalog data does not
 * compile: check it first with {@link defineCatalog}.
 */
export type PresetOf<TCatalog extends Catalog> =
  TCatalog extends Catalog<infer _TPermission, infer TPreset> ? TPreset : never;

/**
 * Checks a catalog and computes its fingerprint. The permissions and presets it declares are
 * captured as types: a misspelled permission does not compile, in the catalog's own entries or in
 * a question asked later.
 *
 * @throws `ERR_AUTHZ_CATALOG_INVALID` for a member the model does not define, a permission
 * declared twice, a resource, an action or a level that is not a lowercase token, a preset whose
 * name is not a role name, an implication between undeclared permissions or in a cycle, a preset
 * that does not resolve, or `places` that declare no level or put a level under one that sits
 * nowhere.
 *
 * @example
 * export const catalog = defineCatalog({
 *   permissions: ["report:read", "report:write", "access:manage"],
 *   implies: { "report:write": ["report:read"] },
 *   presets: { viewer: ["report:read"], owner: ["*"] },
 * });
 */
export function defineCatalog<
  const TPermission extends string,
  const TPreset extends string = never,
>(data: CatalogData<TPermission, TPreset>): Catalog<TPermission, TPreset> {
  return checkedCatalog(data);
}

/**
 * Checks catalog data whose shape you don't know yet, such as JSON from a file or a database, and
 * returns the catalog `defineCatalog` would. Its permissions and presets are typed as plain
 * strings, since nothing declares them at compile time.
 *
 * @throws `ERR_AUTHZ_CATALOG_INVALID` for anything `defineCatalog` refuses, and for `input` that
 * isn't an object of catalog members.
 *
 * @example
 * const catalog = readCatalog(JSON.parse(await readFile("catalog.json", "utf8")));
 */
export function readCatalog(input: unknown): Catalog {
  return checkedCatalog(input);
}

declare const vocabulary: unique symbol;

/** The catalog of `input`: a frozen copy, checked against every rule and compiled. */
function checkedCatalog(input: unknown): {
  readonly data: CatalogData;
  readonly fingerprint: string;
} {
  const data = readCatalogData(input);
  const compiled = compileCatalog(data);
  const catalog = Object.freeze({ data, fingerprint: compiled.fingerprint });
  rememberCompiled(catalog, compiled);

  return catalog;
}
