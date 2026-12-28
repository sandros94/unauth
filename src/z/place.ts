import { isRecord } from "../_internal/shared.ts";
import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { malformed, refuse } from "./_internal/refuse.ts";
import { isWord } from "./_internal/vocabulary.ts";
import type { PlaceKey, Value } from "./types.ts";

const prepared = new WeakMap<PreparedPlace, { catalog: Catalog; keys?: Set<string> }>();

/** A checked target. Readers with a different catalog revalidate its key before use. */
export interface PreparedPlace {
  /** Canonical key for storage and rules. */
  readonly key: PlaceKey;
  /** Exact lookup keys, nearest first, including the root. */
  readonly chain: readonly PlaceKey[];
}

/** Prepare a target from ordered named segments, a stored key or a tagged template. */
export interface PlaceBuilder<C extends Catalog = Catalog> {
  /** One level per argument. A list repeats a recursive level, once per raw identifier. */
  <const T extends readonly Segment[], const Last extends Segment>(
    ...segments: Segments<C, T, Last>
  ): PreparedPlace;
  /** Check an existing canonical key. Use `/` for the root. */
  (key: string): PreparedPlace;
  /** Interpolate whole raw values. Level names and the hierarchy are checked at runtime. */
  (parts: TemplateStringsArray, ...values: Identifier[]): PreparedPlace;
}

/**
 * Prepare a place, or bind the catalog for calls and tagged templates. The application
 * verifies resource ancestry. An empty list contributes no segments at that level.
 * @throws `ERR_AUTHZ_MALFORMED`, `ERR_AUTHZ_PLACE_OUTSIDE` or `ERR_AUTHZ_CATALOG_INVALID`.
 */
export function place<
  C extends Catalog,
  const T extends readonly Segment[],
  const Last extends Segment,
>(catalog: C, ...segments: Segments<C, T, Last>): PreparedPlace;
export function place(catalog: Catalog, key: string): PreparedPlace;
export function place<C extends Catalog>(catalog: C): PlaceBuilder<C>;
export function place(catalog: Catalog, ...inputs: unknown[]): PreparedPlace | PlaceBuilder {
  indexOfCatalog(catalog);
  if (inputs.length) return preparePlace(catalog, inputs);
  return (...args: unknown[]) => preparePlace(catalog, args);
}

function preparePlace(catalog: Catalog, inputs: unknown[]): PreparedPlace {
  const first = inputs[0];
  const key =
    typeof first === "string" && inputs.length === 1 ? first : buildKey(inputs, catalog.places);
  checkKey(key, catalog.places);

  let chain: readonly PlaceKey[] | undefined;
  const target = Object.freeze({
    key,
    get chain() {
      return (chain ??= Object.freeze(coveringKeys(key)));
    },
  });
  prepared.set(target, { catalog });

  return target;
}

export function chainFor(catalog: Catalog, target: string | PreparedPlace = "/"): Set<string> {
  if (typeof target === "string") {
    checkKey(target, catalog.places);
    return new Set(coveringKeys(target));
  }

  const state = prepared.get(target);
  if (!state) malformed("place");
  // The catalog controls which keys are valid. Only the key determines its covering chain.
  if (state.catalog !== catalog) checkKey(target.key, catalog.places);
  return (state.keys ??= new Set(target.chain));
}

function coveringKeys(target: PlaceKey): PlaceKey[] {
  const chain: PlaceKey[] = [];
  for (let end = target.length; end > 1; end = target.lastIndexOf("/", end - 1)) {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- each prefix ends at a checked segment boundary
    chain.push(target.slice(0, end) as PlaceKey);
  }
  chain.push("/");
  return chain;
}

function buildKey(inputs: unknown[], places: Catalog["places"]): string {
  if (!inputs.length) malformed("place");
  const parts = inputs[0];
  if (Array.isArray(parts)) return taggedKey(places, parts, inputs);

  let key = "";
  for (const segment of inputs) {
    if (!isRecord(segment)) malformed("place");
    const names = Reflect.ownKeys(segment);
    const level = names[0];
    if (typeof level !== "string" || names.length !== 1) malformed("place");
    key = append(places, key, level, segment[level]);
  }

  return key || "/";
}

function taggedKey(places: Catalog["places"], parts: unknown[], inputs: unknown[]): string {
  if (!Object.hasOwn(parts, "raw") || parts.length !== inputs.length) malformed("place");
  const tail = parts.at(-1);
  if (typeof tail !== "string") malformed("place");
  if (parts.length === 1) return tail;
  if (tail && (!tail.startsWith("/") || tail === "/")) malformed("place");

  let key = "";
  for (let i = 0; i < parts.length - 1; i++) {
    const text = parts[i];
    if (typeof text !== "string" || !text.startsWith("/") || !text.endsWith("="))
      malformed("place");
    const slash = text.lastIndexOf("/");
    // An empty list must not turn a stray slash into a valid root key.
    if (text[slash - 1] === "/") malformed("place");
    key += text.slice(0, slash);
    key = append(places, key, text.slice(slash + 1, -1), inputs[i + 1]);
  }

  return key + tail || "/";
}

function append(places: Catalog["places"], key: string, level: string, value: unknown): string {
  if (!isWord(level)) malformed("level");
  if (!Array.isArray(value)) return `${key}/${level}=${encode(value)}`;

  // Even an empty list must name a valid, repeatable child of this parent.
  const start = key.lastIndexOf("/") + 1;
  const parent = key ? key.slice(start, key.indexOf("=", start)) : "/";
  checkLevel(places, parent, level, key || "/");
  checkLevel(places, level, level, key || "/");
  for (const id of value) key += `/${level}=${encode(id)}`;

  return key;
}

export function checkKey(key: string, places: Catalog["places"]): asserts key is PlaceKey {
  if (key === "/") return;
  if (typeof key !== "string" || !key.startsWith("/")) malformed("place");

  const segments = key.slice(1).split("/");
  for (const segment of segments) {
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
  }

  // Only a canonical key can be outside the declared structure.
  if (places === undefined) return;
  let parent = "/";
  for (const segment of segments) {
    const level = segment.slice(0, segment.indexOf("="));
    checkLevel(places, parent, level, key);
    parent = level;
  }
}

function checkLevel(places: Catalog["places"], parent: string, level: string, key: string) {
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
}

// encodeURIComponent escapes some literal pchar octets. Slash and percent stay escaped.
function encode(value: unknown): string {
  if (typeof value !== "string" || !value || !value.isWellFormed()) malformed("value");
  return encodeURIComponent(value).replace(/%(?:24|26|2B|2C|3A|3B|3D|40)/g, decodeURIComponent);
}

type Identifier = Value | readonly Value[];
type Segment = Readonly<Record<string, Identifier>>;
type Children<P, L> = L extends keyof P
  ? P[L] extends readonly (infer S extends string)[]
    ? S
    : never
  : never;
type Next<P, L> = P extends false
  ? never
  : P extends undefined
    ? string
    : Children<P, L> | Children<P, "*">;

// A possibly empty list leaves two possible parents. Offer only children valid under both.
type Missing<P, Parent, Child> = Parent extends string
  ? Child extends Next<P, Parent>
    ? never
    : Parent
  : never;
type Common<P, Parent, Child = Next<P, Parent>> = Child extends string
  ? [Missing<P, Parent, Child>] extends [never]
    ? Child
    : never
  : never;
type After<Parent, S> = S extends Segment
  ? S[keyof S] extends readonly []
    ? Parent
    : S[keyof S] extends string | readonly [string, ...string[]]
      ? keyof S
      : Parent | keyof S
  : never;

// Check each alternative separately, including variables with extra keys.
type Single<S> = S extends Segment
  ? { [K in keyof S]: keyof S extends K ? S : never }[keyof S]
  : never;
type Entry<P, K> = K extends string ? Record<K, K extends Next<P, K> ? Identifier : Value> : never;

type Allowed<P, T extends readonly Segment[], Parent = "/"> = T extends readonly [
  infer S extends Segment,
  ...infer Rest extends Segment[],
]
  ? [S] extends [Entry<P, Common<P, Parent>> & Single<S>]
    ? Allowed<P, Rest, After<Parent, S>>
    : never
  : Common<P, Parent>;

// Infer the completed prefix, then contextually type the argument being written.
type Segments<C extends Catalog, T extends readonly Segment[], Last extends Segment> = [
  ...T,
  Entry<C["places"], Allowed<C["places"], T>> & Last & Single<Last>,
];
