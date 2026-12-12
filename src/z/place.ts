import { compiledOf } from "./_internal/compiled.ts";
import { malformed } from "./_internal/errors.ts";
import { isToken } from "./_internal/grammar.ts";
import {
  assertKey,
  chainOf,
  covers,
  isCanonicalKey,
  readKey,
  segmentKey,
} from "./_internal/keys.ts";
import { assertFits, fits } from "./_internal/structure.ts";
import type { Catalog } from "./catalog.ts";

export type PlaceSegment = readonly [level: string, value: string];

export function placeKey(
  segments: Readonly<Record<string, string>> | readonly PlaceSegment[],
  options?: PlaceKeyOptions,
): string {
  let key = assertKey(options?.under ?? "/");
  const pairs: readonly unknown[] = Array.isArray(segments) ? segments : Object.entries(segments);
  for (const pair of pairs) {
    const [level, value]: readonly unknown[] = Array.isArray(pair) && pair.length === 2 ? pair : [];
    if (!isToken(level)) {
      throw malformed("The level of a place is not a token.", { what: "level", value: level });
    }
    key = segmentKey(key, level, value);
  }
  return key;
}

export interface PlaceKeyOptions {
  under?: string;
}

export function parsePlace(key: string): PlaceSegment[] {
  const segments = readKey(key);
  if (!segments)
    throw malformed("The key of the place is not canonical.", { what: "place", value: key });
  return segments;
}

export function placeChain(key: string): string[] {
  return chainOf(assertKey(key));
}

export function placeRange(key: string): { after: string; before: string } {
  const base = assertKey(key) === "/" ? "" : key;
  return { after: `${base}/`, before: `${base}0` };
}

export function placeFits(catalog: Catalog, key: string): boolean {
  return isCanonicalKey(key) && fits(compiledOf(catalog), key);
}

export function placeCovers(outer: string, inner: string): boolean {
  return covers(assertKey(outer), assertKey(inner));
}

export function assertPlace(catalog: Catalog, value: unknown): asserts value is string {
  assertFits(compiledOf(catalog), assertKey(value));
}
