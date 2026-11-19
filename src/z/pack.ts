import { readCatalogData } from "./_internal/compile.ts";
import { compiledOf } from "./_internal/compiled.ts";
import type { Catalog } from "./catalog.ts";
import type { PackedCatalog } from "./unpack.ts";

/**
 * A catalog and its compiled form as plain data, for a build to write into a module it generates,
 * so that no cold start checks and compiles the catalog again: the runtime unpacks it. It
 * survives `JSON.stringify` and `JSON.parse` unchanged.
 *
 * What it returns is trusted as given when it is unpacked: write it where only the build writes,
 * never where a value from outside can take its place.
 *
 * @throws `ERR_AUTHZ_CATALOG_INVALID` for a catalog that breaks a rule, or whose fingerprint is
 * not the one its data gives.
 *
 * @example
 * const packed = packCatalog(catalog);
 * await writeFile(target, `export const packed = ${JSON.stringify(packed)} as const;\n`);
 */
export function packCatalog<TPermission extends string, TPreset extends string>(
  catalog: Catalog<TPermission, TPreset>,
): PackedCatalog<TPermission, TPreset> {
  const compiled = compiledOf(catalog);
  const data = readCatalogData(catalog.data);
  const positions = new Map(data.permissions.map((permission, position) => [permission, position]));
  const at = (permission: string) => positionOf(positions, permission);
  const packed: {
    -readonly [K in keyof PackedCatalog]: PackedCatalog[K];
  } = { v: 1, ct: compiled.fingerprint, pm: [...data.permissions] };
  if (data.implies) {
    packed.im = Object.entries(data.implies).map(([from, to]) => [at(from), ...to.map(at)]);
  }
  if (data.presets) {
    packed.ps = Object.entries(data.presets).map(([name, entries]) => [
      name,
      ...entries.map((entry) => positions.get(entry) ?? entry),
    ]);
  }
  if (data.places !== undefined) packed.pl = data.places;
  if (compiled.implies.size > 0) {
    packed.ic = [...compiled.implies].map(([from, to]) => [at(from), ...[...to].map(at)]);
  }
  if (compiled.presets.size > 0) {
    const order = new Map(
      Object.keys(data.presets ?? {}).map((name, position) => [name, position]),
    );
    packed.pr = [...compiled.presets].map(([name, { gives, withholds }]) => {
      const preset = positionOf(order, name);
      const given = [...gives].map(at);
      return withholds.size > 0 ? [preset, given, [...withholds].map(at)] : [preset, given];
    });
  }
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- written from a catalog of these permissions and presets
  return packed as PackedCatalog<TPermission, TPreset>;
}

function positionOf(positions: ReadonlyMap<string, number>, name: string): number {
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the compiled form names only what the data declares
  return positions.get(name) as number;
}
