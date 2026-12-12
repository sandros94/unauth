import { compileCatalog, readCatalogData } from "./_internal/compile.ts";
import { rememberCompiled } from "./_internal/compiled.ts";

export type PermissionPattern<TPermission extends string = string> =
  | TPermission
  | "*"
  | (TPermission extends `${infer TResource}:${infer TAction}`
      ? `${TResource}:*` | `*:${TAction}`
      : never);

export type RoleEntry<TPermission extends string = string, TRole extends string = string> =
  | PermissionPattern<TPermission>
  | TRole
  | `-${PermissionPattern<TPermission> | TRole}`;

export interface CatalogData<TPermission extends string = string, TPreset extends string = string> {
  permissions: readonly TPermission[];
  implies?: { readonly [K in NoInfer<TPermission>]?: readonly NoInfer<TPermission>[] };
  presets?: {
    readonly [K in TPreset]: readonly RoleEntry<NoInfer<TPermission>, NoInfer<TPreset>>[];
  };
  places?: false | Record<string, readonly string[]>;
}

export interface Catalog<TPermission extends string = string, TPreset extends string = string> {
  readonly data: CatalogData;
  readonly fingerprint: string;
  readonly [vocabulary]?: { readonly permission: TPermission; readonly preset: TPreset };
}

export type PermissionOf<TCatalog extends Catalog> =
  TCatalog extends Catalog<infer TPermission, infer _TPreset> ? TPermission : never;

export type PresetOf<TCatalog extends Catalog> =
  TCatalog extends Catalog<infer _TPermission, infer TPreset> ? TPreset : never;

export function defineCatalog<
  const TPermission extends string,
  const TPreset extends string = never,
>(data: CatalogData<TPermission, TPreset>): Catalog<TPermission, TPreset> {
  return checkedCatalog(data);
}

export function readCatalog(input: unknown): Catalog {
  return checkedCatalog(input);
}

declare const vocabulary: unique symbol;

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
