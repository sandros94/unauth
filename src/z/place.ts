import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { malformed, refuse } from "./_internal/refuse.ts";
import { isWord } from "./_internal/vocabulary.ts";
import type { Level, PlaceKey, Value } from "./types.ts";

/**
 * Append one raw identifier to a canonical parent. Does not check a catalog's structure.
 * @throws `ERR_AUTHZ_MALFORMED` for a malformed parent, level or value.
 */
export function placeKey(parent: string, level: Level, value: Value): PlaceKey {
  checkKey(parent);
  if (typeof level !== "string" || !isWord(level)) malformed("level");
  if (typeof value !== "string" || !value || !value.isWellFormed()) malformed("value");
  const prefix = parent === "/" ? "" : parent;
  return `${prefix}/${level}=${encode(value)}`;
}

/**
 * Validate a target and return its exact lookup keys, nearest first, including the root.
 * @throws `ERR_AUTHZ_MALFORMED`, `ERR_AUTHZ_PLACE_OUTSIDE` or `ERR_AUTHZ_CATALOG_INVALID`.
 */
export function placeChain(catalog: Catalog, target: string = "/"): PlaceKey[] {
  indexOfCatalog(catalog);
  checkKey(target, catalog.places);
  const chain: PlaceKey[] = [];
  for (let end = target.length; end > 1; end = target.lastIndexOf("/", end - 1)) {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- each prefix ends at a checked segment boundary
    chain.push(target.slice(0, end) as PlaceKey);
  }
  chain.push("/");
  return chain;
}

function checkKey(key: string, places?: Catalog["places"]): asserts key is PlaceKey {
  if (key === "/") return;
  if (typeof key !== "string" || !key.startsWith("/")) malformed("place");
  let parent = "/";
  for (const segment of key.slice(1).split("/")) {
    const split = segment.indexOf("=");
    const level = segment.slice(0, split);
    const value = segment.slice(split + 1);
    if (split < 1 || !isWord(level) || !value) malformed("place");
    try {
      if (encode(decodeURIComponent(value)) !== value) malformed("place");
    } catch (error) {
      if (error instanceof URIError) malformed("place");
      throw error;
    }
    if (
      places === false ||
      (places &&
        !places["*"]?.includes(level) &&
        !(Object.hasOwn(places, parent) && places[parent]?.includes(level)))
    ) {
      refuse(
        "ERR_AUTHZ_PLACE_OUTSIDE",
        { place: key, level },
        `Level ${level} is outside the place structure under ${parent}.`,
      );
    }
    parent = level;
  }
}

// encodeURIComponent escapes some literal pchar octets. Slash and percent stay escaped.
function encode(value: string): string {
  return encodeURIComponent(value).replace(/%(?:24|26|2B|2C|3A|3B|3D|40)/g, decodeURIComponent);
}
