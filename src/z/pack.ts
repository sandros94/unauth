import { readCatalogData } from "./_internal/compile.ts";
import { compiledOf } from "./_internal/compiled.ts";
import { catalogInvalid } from "./_internal/errors.ts";
import type { Catalog } from "./catalog.ts";
import type { PackedCatalog } from "./unpack.ts";

export function packCatalog(catalog: Catalog): PackedCatalog {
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
  return packed;
}

function positionOf(positions: ReadonlyMap<string, number>, name: string): number {
  const position = positions.get(name);
  if (position === undefined) {
    throw catalogInvalid("The catalog names something it doesn't declare.", {
      reason: "shape",
      at: "catalog",
      value: name,
    });
  }

  return position;
}
