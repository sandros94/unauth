import { describe, expect, expectTypeOf, it } from "vitest";
import { compiledOf } from "../../src/z/_internal/compiled.ts";
import type { CompiledCatalog } from "../../src/z/_internal/compiled.ts";
import { type CatalogData, defineCatalog } from "../../src/z/catalog.ts";
import * as z from "../../src/z/grants.ts";
import { packCatalog } from "../../src/z/pack.ts";
import type { Statement } from "../../src/z/types.ts";
import { type PackedCatalog, unpackCatalog } from "../../src/z/unpack.ts";
import { refused } from "./_expect.ts";

const NOW = 1794214800;
const now = () => NOW * 1000;

const SMALL = { permissions: ["report:read", "report:write"] } satisfies CatalogData;

const PLACED = {
  permissions: ["report:list", "report:read", "report:write", "audit:delete", "chat:send"],
  implies: { "report:write": ["report:read"], "report:read": ["report:list"] },
  presets: {
    writer: ["viewer", "report:write"],
    viewer: ["report:read", "-report:list"],
    player: ["chat:*"],
    none: [],
  },
  places: { "/": ["org"], "org": ["unit", "area"], "*": ["doc"] },
} satisfies CatalogData;

const ACTIONS = ["list", "read", "write", "delete", "share", "export", "import", "audit", "admin"];
const LARGE: CatalogData = {
  permissions: Array.from({ length: 20 }, (_, index) => `res${index}`).flatMap((resource) => [
    ...ACTIONS.map((action) => `${resource}:${action}`),
    `${resource}:own`,
  ]),
  implies: Object.fromEntries(
    Array.from({ length: 20 }, (_, index) => `res${index}`).flatMap((resource) => [
      [`${resource}:own`, [`${resource}:admin`, `${resource}:delete`]],
      [`${resource}:admin`, [`${resource}:write`, `${resource}:share`]],
      [`${resource}:write`, [`${resource}:read`]],
      [`${resource}:read`, [`${resource}:list`]],
    ]),
  ),
  presets: {
    viewer: ["*:read", "*:list"],
    editor: ["viewer", "*:write", "-res0:write"],
    auditor: ["*:audit", "-editor"],
    owner: ["*"],
  },
  places: false,
};

const UUID = "3f2b6c1e-8a4d-4f7b-9c2e-5d1a0b7e6f34";
const PROTOTYPE_NAMES = {
  permissions: ["report:read", "report:write", "constructor:tostring"],
  implies: { "report:write": ["report:read"] },
  presets: {
    ["__proto__"]: ["report:read"],
    constructor: ["__proto__", "report:write", "-report:read"],
    toString: ["constructor:*"],
    hasOwnProperty: [],
    [UUID]: ["constructor", "-toString"],
  },
} satisfies CatalogData;

function throughJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function inOrder(value: unknown): unknown {
  if (value instanceof Map) return [...value].map(([key, item]) => [key, inOrder(item)]);
  if (value instanceof Set) return [...value];
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, inOrder(item)]));
  }
  return value;
}

function roundTrip(data: CatalogData) {
  const catalog = defineCatalog(data);
  const packed = packCatalog(catalog);
  const through = throughJson(packed);
  return { catalog, packed, through, unpacked: unpackCatalog(through) };
}

describe("a packed catalog through JSON", () => {
  it.each([
    ["a small catalog", SMALL],
    ["a catalog with implications, presets and a structure of places", PLACED],
    ["a catalog of 200 permissions", LARGE],
    ["a catalog whose presets are named __proto__, constructor and a UUID", PROTOTYPE_NAMES],
  ] as const)("%s comes back whole", (_name, data) => {
    const { catalog, packed, through, unpacked } = roundTrip(data);
    expect(through).toStrictEqual(packed);
    expect(unpacked.data).toEqual(catalog.data);
    expect(JSON.stringify(unpacked.data)).toBe(JSON.stringify(catalog.data));
    expect(unpacked.fingerprint).toBe(catalog.fingerprint);
    expect(Object.isFrozen(unpacked)).toBe(true);
    expect(Object.isFrozen(unpacked.data)).toBe(true);
    const members = Object.values(unpacked.data).filter((member) => member !== false);
    expect(members.every((member) => Object.isFrozen(member))).toBe(true);
    const lists = members.flatMap((member) => (Array.isArray(member) ? [] : Object.values(member)));
    expect(lists.every((list) => Object.isFrozen(list))).toBe(true);
  });

  it.each([
    ["a small catalog", SMALL],
    ["a catalog with implications, presets and a structure of places", PLACED],
    ["a catalog of 200 permissions", LARGE],
    ["a catalog whose presets are named __proto__, constructor and a UUID", PROTOTYPE_NAMES],
  ] as const)("%s compiles to the very form its definition gives, in order", (_name, data) => {
    const { catalog, unpacked } = roundTrip(data);
    const compiled: CompiledCatalog = compiledOf(unpacked);
    expect(inOrder(compiled)).toStrictEqual(inOrder(compiledOf(catalog)));
    expect(Object.isFrozen(compiled)).toBe(true);
  });

  it("keeps every preset whose name an object prototype carries", () => {
    const { unpacked } = roundTrip(PROTOTYPE_NAMES);
    const presets = unpacked.data.presets ?? {};
    expect(Object.getPrototypeOf(presets)).toBe(Object.prototype);
    expect(Object.hasOwn(presets, "__proto__")).toBe(true);
    expect(Object.entries(presets)).toEqual(Object.entries(PROTOTYPE_NAMES.presets));
    expect(Object.entries(presets)[0]).toEqual(["__proto__", ["report:read"]]);
  });

  it("answers for a role named __proto__ as the defined catalog does", () => {
    const { catalog, unpacked } = roundTrip(PROTOTYPE_NAMES);
    const statements: Statement[] = [
      { kind: "assign", subject: "ada", value: "__proto__" },
      { kind: "assign", subject: "ada", value: UUID, place: "/org=acme" },
    ];
    const grants = z.issueGrants(unpacked, { subject: "ada", statements }, { now });
    const fromDefined = z.issueGrants(catalog, { subject: "ada", statements }, { now });
    expect(JSON.stringify(grants)).toBe(JSON.stringify(fromDefined));
    for (const permission of ["report:read", "report:write", "constructor:tostring"] as const) {
      for (const place of ["/", "/org=acme"]) {
        const question = { permission, place };
        const expected = z.could(catalog, grants, question, { now });
        expect(z.could(unpacked, grants, question, { now })).toStrictEqual(expected);
      }
    }
    expect(z.rolesOf(unpacked, grants, { place: "/org=acme" }, { now })).toEqual([
      UUID,
      "__proto__",
    ]);
  });

  it("writes each permission once", () => {
    const { packed } = roundTrip(LARGE);
    const text = JSON.stringify(packed);
    for (const permission of LARGE.permissions) {
      expect(text.split(JSON.stringify(permission)).length - 1).toBe(1);
    }
  });

  it("types the catalog it unpacks from the packed literal a generated module holds", () => {
    const catalog = defineCatalog({
      permissions: ["report:read", "report:write"],
      presets: { viewer: ["report:read"], writer: ["viewer", "report:write"] },
    });
    const written = packCatalog(catalog);

    const literal = {
      ...written,
      pm: ["report:read", "report:write"],
      ps: [
        ["viewer", 0],
        ["writer", "viewer", 1],
      ],
    } as const;

    expect(literal).toStrictEqual(written);
    expectTypeOf(written).toEqualTypeOf<PackedCatalog>();
    expectTypeOf(unpackCatalog(literal)).toEqualTypeOf<typeof catalog>();
  });
});

describe("unpacking twice", () => {
  it("gives two catalogs that both answer", () => {
    const catalog = defineCatalog(PLACED);
    const packed = throughJson(packCatalog(catalog));
    const first = unpackCatalog(packed);
    const second = unpackCatalog(packed);
    expect(first).not.toBe(second);
    const grants = z.issueGrants(
      catalog,
      { subject: "ada", statements: [{ kind: "assign", subject: "ada", value: "writer" }] },
      { now },
    );
    const question = { permission: "report:read", place: "/org=acme" } as const;
    for (const unpacked of [first, second]) {
      expect(z.could(unpacked, grants, question, { now })).toMatchObject({ allowed: true });
      expect(z.diverged(unpacked, grants, { now })).toBeUndefined();
    }
  });
});

describe("unpackCatalog refuses what is not a packing it reads", () => {
  const packed = packCatalog(defineCatalog(SMALL));

  it.each([
    ["nothing", undefined],
    ["null", null],
    ["a string", JSON.stringify(packed)],
    ["a list", [packed]],
    ["an object without a revision", {}],
    ["a packing of another revision", { ...packed, v: 2 }],
    ["a packing whose revision is a string", { ...packed, v: "1" }],
    ["grants", { v: "1", ct: packed.ct, at: NOW }],
  ])("%s", (_name, value) => {
    const error = refused(() => unpackCatalog(value as unknown as PackedCatalog));
    expect(error.code).toBe("ERR_AUTHZ_CATALOG_INVALID");
    expect(error.cause).toMatchObject({ reason: "shape" });
  });
});
