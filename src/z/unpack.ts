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

/**
 * A catalog with its compiled form, as plain data that survives JSON unchanged. A permission is
 * written once, in `pm`, and named everywhere else by its position there. Every name keyed by a
 * preset is written in a list, never as the key of an object, so that a preset named `__proto__`
 * survives being written as a JavaScript object literal.
 */
export interface PackedCatalog<
  TPermission extends string = string,
  TPreset extends string = string,
> {
  /** The revision of the packing. */
  readonly v: 1;
  /** The fingerprint of the catalog. */
  readonly ct: string;
  /** `permissions`, in the catalog's order. */
  readonly pm: readonly TPermission[];
  /** `implies`, member by member: the position of the permission, then the positions it lists. */
  readonly im?: readonly (readonly [number, ...number[]])[];
  /**
   * `presets`, preset by preset: its name, then its entries, an entry that is a declared
   * permission written as its position.
   */
  readonly ps?: readonly (readonly [TPreset, ...(number | string)[]])[];
  /** `places`, as the catalog writes them. */
  readonly pl?: false | { readonly [parent: string]: readonly string[] };
  /**
   * The implications closed: for each permission that implies any, its position, then the
   * positions of every permission it implies, directly or through a chain.
   */
  readonly ic?: readonly (readonly [number, ...number[]])[];
  /**
   * The presets resolved, in the order their resolution ended: the position of the preset in
   * `ps`, the positions of the permissions it gives, then of those it withholds when it withholds
   * any.
   */
  readonly pr?: readonly (readonly [number, readonly number[], (readonly number[])?])[];
}

/**
 * The catalog a packing holds, ready for every operation with nothing checked or computed: no
 * rule of the model, no fingerprint, no implication and no preset. The sets and maps a read looks
 * up are built from what the packing holds, and that is all.
 *
 * A packing is trusted as given. It is for a build to hand to its own runtime, in a module the
 * build generated, never for a value that arrived from outside: whoever writes it decides what
 * every role gives and so what every subject holds.
 *
 * The catalog's permissions and presets are typed from the packing's `pm` and `ps`, so a packing
 * written as a literal gives back the names it declares.
 *
 * Unpacking the same packing twice gives two catalogs.
 *
 * @throws `ERR_AUTHZ_CATALOG_INVALID` (`shape`) for a value that is not an object, or that does
 * not carry the revision of the packing this code reads.
 *
 * @example
 * // a module the build generated: export const packed = { v: 1, ct: "…", pm: [ … ] } as const;
 * import { packed } from "#build/unauth/catalog.mjs";
 * export const catalog = unpackCatalog(packed);
 */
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
