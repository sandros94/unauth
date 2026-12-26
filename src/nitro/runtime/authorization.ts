import { type Catalog, defineCatalog, hasPermission } from "../../z/catalog.ts";
import { createReader, type Reader } from "../../z/decision.ts";
import type { CatalogData, Permission } from "../../z/types.ts";

declare const checked: unique symbol;

/** A dynamic permission checked against a catalog without statically known names. */
export type CheckedPermission<P extends Permission = Permission> = P & { readonly [checked]: true };

// A template pattern admits an empty record. A literal key requires a member.
type Declared<P extends Permission> = P extends Permission
  ? {} extends Record<P, never>
    ? CheckedPermission<P>
    : P
  : never;

export type Name<C extends CatalogData> = Declared<C["permissions"][number]>;

/** Server reader for the application's declared permissions and place hierarchy. */
export type Authorization<C extends CatalogData> = Reader<
  ReturnType<typeof defineCatalog<C>>,
  Name<C>
> & {
  /** Check catalog membership before asking about a dynamic name. This does not check access. */
  isPermission(this: void, value: unknown): value is Name<C>;
};

/** Prepare the server catalog once, without reading a session or loading evidence. */
export function authorization<const C extends CatalogData>(data: C): Authorization<C>;
export function authorization(data: CatalogData) {
  return catalogReader(defineCatalog(data));
}

export function catalogReader(
  catalog: Catalog,
): Reader & { isPermission(value: unknown): boolean } {
  return {
    ...createReader(catalog),
    isPermission(value) {
      return hasPermission(catalog, value);
    },
  };
}
