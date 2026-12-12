import { isRecord } from "../_internal/shared.ts";
import {
  type PlainCatalogData,
  type ResolvedRole,
  compiledFrom,
  rememberCompiled,
} from "./_internal/compiled.ts";
import { catalogInvalid } from "./_internal/errors.ts";
import { structureOf } from "./_internal/structure.ts";
import type { Catalog } from "./catalog.ts";

export interface PackedCatalog<
  TPermission extends string = string,
  TPreset extends string = string,
> {
  readonly v: 1;
  readonly ct: string;
  readonly pm: readonly TPermission[];
  readonly im?: readonly (readonly [number, ...number[]])[];
  readonly ps?: readonly (readonly [TPreset, ...(number | string)[]])[];
  readonly pl?: false | { readonly [parent: string]: readonly string[] };
  readonly ic?: readonly (readonly [number, ...number[]])[];
  readonly pr?: readonly (readonly [number, readonly number[], (readonly number[])?])[];
}

export function unpackCatalog<TPermission extends string, TPreset extends string = never>(
  packed: PackedCatalog<TPermission, TPreset>,
): Catalog<TPermission, TPreset> {
  const value: unknown = packed;
  if (!isRecord(value)) {
    throw catalogInvalid("The value is not a packed catalog.", { reason: "shape", at: "catalog" });
  }
  if (value.v !== REVISION) {
    throw catalogInvalid("The catalog is packed in another revision.", {
      reason: "shape",
      at: "v",
      value: value.v,
    });
  }
  const { pm, im, ps, pl, ic, pr } = packed;
  const named = (positions: readonly number[]) => positions.map((position) => at(pm, position));
  const data: {
    permissions: readonly string[];
    implies?: Readonly<Record<string, readonly string[]>>;
    presets?: Readonly<Record<string, readonly string[]>>;
    places?: false | Readonly<Record<string, readonly string[]>>;
  } = { permissions: Object.freeze([...pm]) };
  if (im) {
    data.implies = frozenLists(im.map(([from, ...to]) => [at(pm, from), named(to)]));
  }
  if (ps) {
    data.presets = frozenLists(
      ps.map(([name, ...entries]) => [
        name,
        entries.map((entry) => (typeof entry === "number" ? at(pm, entry) : entry)),
      ]),
    );
  }
  if (pl !== undefined) data.places = pl === false ? false : frozenLists(Object.entries(pl));
  Object.freeze(data);

  const presets = new Map<string, ResolvedRole>();
  for (const [index, gives, withholds] of pr ?? []) {
    const name = at(ps ?? [], index)[0];
    presets.set(name, { gives: new Set(named(gives)), withholds: new Set(named(withholds ?? [])) });
  }
  const compiled = compiledFrom(data satisfies PlainCatalogData, {
    fingerprint: packed.ct,
    implies: new Map(ic?.map(([from, ...to]) => [at(pm, from), new Set(named(to))])),
    presets,
    structure: structureOf(data.places),
  });
  const catalog: Catalog<TPermission, TPreset> = Object.freeze({ data, fingerprint: packed.ct });
  rememberCompiled(catalog, compiled);
  return catalog;
}

const REVISION: PackedCatalog["v"] = 1;

function at<T>(list: readonly T[], position: number): T {
  const value = list[position];
  if (value === undefined) {
    throw catalogInvalid("The packed catalog names a position its lists don't hold.", {
      reason: "shape",
      at: "catalog",
      value: position,
    });
  }

  return value;
}

function frozenLists(
  entries: readonly (readonly [string, readonly string[]])[],
): Readonly<Record<string, readonly string[]>> {
  return Object.freeze(
    Object.fromEntries(entries.map(([name, values]) => [name, Object.freeze([...values])])),
  );
}
