import { catalogInvalid } from "./errors.ts";

export interface PlainCatalogData {
  readonly permissions: readonly string[];
  readonly implies?: Readonly<Record<string, readonly string[]>>;
  readonly presets?: Readonly<Record<string, readonly string[]>>;
  readonly places?: false | Readonly<Record<string, readonly string[]>>;
}

export interface ResolvedRole {
  readonly gives: ReadonlySet<string>;
  readonly withholds: ReadonlySet<string>;
}

export type Structure =
  | { readonly kind: "open" }
  | { readonly kind: "none" }
  | {
      readonly kind: "declared";
      readonly levels: ReadonlySet<string>;
      readonly under: ReadonlyMap<string, ReadonlySet<string>>;
      readonly anywhere: ReadonlySet<string>;
    };

export interface CompiledCatalog {
  readonly fingerprint: string;
  readonly permissions: ReadonlySet<string>;
  readonly byResource: ReadonlyMap<string, ReadonlySet<string>>;
  readonly byAction: ReadonlyMap<string, ReadonlySet<string>>;
  readonly implies: ReadonlyMap<string, ReadonlySet<string>>;
  readonly impliedBy: ReadonlyMap<string, ReadonlySet<string>>;
  readonly presets: ReadonlyMap<string, ResolvedRole>;
  readonly presetEntries: ReadonlyMap<string, readonly string[]>;
  readonly structure: Structure;
}

export interface CompiledParts {
  readonly fingerprint: string;
  readonly implies: ReadonlyMap<string, ReadonlySet<string>>;
  readonly presets: ReadonlyMap<string, ResolvedRole>;
  readonly structure: Structure;
}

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

export function addTo(map: Map<string, Set<string>>, key: string, value: string): void {
  const set = map.get(key);
  if (set) set.add(value);
  else map.set(key, new Set([value]));
}

export interface CatalogLike {
  readonly data: unknown;
  readonly fingerprint: unknown;
}

export function compiledOf(catalog: CatalogLike): CompiledCatalog {
  const known = compiled.get(catalog);
  if (known) return known;
  throw catalogInvalid("The catalog was neither defined nor unpacked.", {
    reason: "shape",
    at: "catalog",
  });
}

export function rememberCompiled(catalog: CatalogLike, result: CompiledCatalog): void {
  compiled.set(catalog, result);
}

const compiled = new WeakMap<object, CompiledCatalog>();
