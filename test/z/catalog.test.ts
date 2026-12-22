import { describe, expect, expectTypeOf, it } from "vitest";
import { isUnauthError } from "../../src/error.ts";
import { type CatalogData, defineCatalog, prepareCatalog } from "../../src/z/index.ts";

const permissions = ["r:abc", "r:jkl", "r:xyz"] as const;

describe("defineCatalog", () => {
  it("takes a snapshot of the declarations, not the application's other fields", () => {
    const data = {
      permissions: [...permissions],
      implies: { "r:abc": ["r:jkl", "r:xyz"], "r:jkl": ["r:xyz"] },
      roles: { alpha: ["beta", "-r:jkl"], beta: ["r:abc"] },
      places: { "/": ["a"], "a": ["a"], "*": ["b"] },
    } satisfies CatalogData;
    const expected = structuredClone(data);
    const catalog = defineCatalog({
      ...data,
      get custom() {
        throw new Error("not part of the model");
      },
    });
    data.permissions.pop();
    data.implies?.["r:abc"]?.pop();
    data.roles?.beta?.pop();
    data.places.a.pop();
    expect(JSON.parse(JSON.stringify(catalog))).toEqual(expected);
    expect(Object.isFrozen(catalog)).toBe(true);
    expect(Object.isFrozen(catalog.roles?.alpha)).toBe(true);
  });

  it("accepts readonly input and all three place policies", () => {
    expect(defineCatalog({ permissions }).places).toBeUndefined();
    expect(defineCatalog({ permissions: [], places: false }).places).toBe(false);
    expect(defineCatalog({ permissions, places: { "*": ["a"] } }).places).toEqual({ "*": ["a"] });
  });

  it("retains the declared hierarchy without promising duplicate or empty entries", () => {
    const catalog = defineCatalog({
      permissions,
      places: {
        "/": ["drive", "drive"],
        "drive": ["file", "folder"],
        "folder": ["folder", "file"],
        "file": [],
        "*": ["media"],
      },
    });
    expectTypeOf(catalog.places).toEqualTypeOf<{
      readonly "/": readonly "drive"[];
      readonly "drive": readonly ("file" | "folder")[];
      readonly "folder": readonly ("folder" | "file")[];
      readonly "*": readonly "media"[];
    }>();
    expect(catalog.places).toEqual({
      "/": ["drive"],
      "drive": ["file", "folder"],
      "folder": ["folder", "file"],
      "*": ["media"],
    });
    expectTypeOf(defineCatalog({ permissions, places: false }).places).toEqualTypeOf<false>();
    expectTypeOf(defineCatalog({ permissions }).places).toEqualTypeOf<undefined>();
    expectTypeOf(prepareCatalog(catalog).places).toEqualTypeOf<CatalogData["places"]>();
  });

  it("does not promise a parent entry if its child list could be empty", () => {
    function snapshot(children: readonly [] | readonly ["file"]) {
      return defineCatalog({ permissions, places: { "/": ["drive"], "drive": children } });
    }

    const drive = snapshot([]).places.drive;
    expectTypeOf(drive).toEqualTypeOf<readonly string[] | undefined>();
    expect(drive).toBeUndefined();
    expect(snapshot(["file"]).places.drive).toEqual(["file"]);
  });

  it("requires permissions when authoring a catalog", () => {
    // @ts-expect-error Use an explicit empty list in code.
    expect(() => defineCatalog({})).toThrow(/permissions/);
    // @ts-expect-error A role is not a permission.
    expect(() => defineCatalog({ permissions: ["alpha"] })).toThrow(/permissions/);
  });
});

describe("prepareCatalog", () => {
  it("reads omitted empty declarations and retains empty roles", () => {
    expect(prepareCatalog({}).permissions).toEqual([]);
    const catalog = prepareCatalog({ roles: { alpha: [] }, places: false });
    expect(catalog.roles).toEqual({ alpha: [] });
    expect(catalog.places).toBe(false);
  });

  it("treats prototype names as ordinary own names, even after a JSON round trip", () => {
    const catalog = defineCatalog({
      permissions,
      roles: { constructor: [], ["__proto__"]: ["constructor"], toString: ["__proto__"] },
    });
    const restored = prepareCatalog(JSON.parse(JSON.stringify(catalog)));
    expect(restored.roles?.["__proto__"]).toEqual(["constructor"]);
  });

  it("allows overlap from expansion, repetition and empty contributions", () => {
    expect(() =>
      defineCatalog({
        permissions,
        roles: {
          a: ["r:*", "-r:abc"],
          b: ["a", "a", "-*"],
          c: ["-b"],
        },
      }),
    ).not.toThrow();
  });

  it.each([
    [null, "shape"],
    [[], "shape"],
    [true, "shape"],
    [new Map(), "shape"],
    [{ permissions: null }, "shape"],
    [{ permissions: "r:abc" }, "shape"],
    [{ permissions: [42] }, "shape"],
    [{ permissions: Array.from({ length: 1 }) }, "shape"],
    [{ permissions: ["r:*"] }, "syntax"],
    [{ permissions: ["r:abc", "r:abc"] }, "duplicate"],
    [{ permissions, implies: { "r:abc": ["r:def"] } }, "unknown"],
    [{ permissions, implies: { "r:def": ["r:abc"] } }, "unknown"],
    [{ permissions, implies: { "r:*": ["r:abc"] } }, "syntax"],
    [{ permissions, implies: { "r:abc": ["*"] } }, "syntax"],
    [{ permissions, implies: { "r:abc": ["r:abc"] } }, "cycle"],
    [{ permissions, implies: { "r:abc": ["r:jkl"], "r:jkl": ["r:abc"] } }, "cycle"],
    [{ roles: [] }, "shape"],
    [{ roles: { alpha: null } }, "shape"],
    [{ roles: { "-alpha": [] } }, "syntax"],
    [{ roles: { alpha: ["-*:*"] } }, "syntax"],
    [{ roles: { alpha: ["constructor"] } }, "unknown"],
    [{ roles: { alpha: ["-beta"] } }, "unknown"],
    [{ permissions, roles: { alpha: ["-r:def"] } }, "unknown"],
    [{ permissions, roles: { alpha: ["*:def"] } }, "unknown"],
    [{ roles: { alpha: ["*"] } }, "unknown"],
    [{ roles: { alpha: ["-beta"], beta: ["alpha"] } }, "cycle"],
    [{ roles: { alpha: ["-alpha"] } }, "cycle"],
    [{ permissions, roles: { a: ["r:abc", "-r:abc"] } }, "conflict"],
    [{ permissions, roles: { a: ["-*", "*"] } }, "conflict"],
    [{ roles: { a: ["b", "-b"], b: [] } }, "conflict"],
    [{ places: true }, "shape"],
    [{ places: {} }, "empty"],
    [{ places: { "/": [] } }, "empty"],
    [{ places: { "/": ["A"] } }, "syntax"],
    [{ places: { A: ["a"] } }, "syntax"],
    [{ places: { "/": ["a"], "b": ["c"] } }, "unreachable"],
    [{ places: { a: ["b"], b: ["a"] } }, "unreachable"],
  ] as const)("refuses %j (%s)", (data, reason) => {
    let thrown: unknown;
    try {
      prepareCatalog(data);
    } catch (error) {
      thrown = error;
    }
    expect(isUnauthError(thrown, "ERR_AUTHZ_CATALOG_INVALID")).toBe(true);
    expect(thrown).toMatchObject({ status: 400, cause: { reason, at: expect.any(String) } });
  });
});
