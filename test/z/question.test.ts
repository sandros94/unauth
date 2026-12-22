import { describe, expect, it } from "vitest";
import { UnauthError } from "../../src/error.ts";
import {
  defineCatalog,
  placeChain,
  placeKey,
  prepareCatalog,
  relatedValues,
  resolveQuestion,
} from "../../src/z/index.ts";

const catalog = defineCatalog({
  permissions: ["r:abc", "r:jkl", "r:xyz", "r:klj", "t:xyz"],
  implies: { "r:abc": ["r:jkl", "r:xyz", "r:klj"], "r:jkl": ["r:xyz"] },
  roles: {
    alpha: ["r:abc", "-r:jkl"],
    beta: ["alpha", "t:xyz", "-r:klj"],
    gamma: ["t:xyz"],
    empty: ["alpha", "-r:abc"],
    ["__proto__"]: ["*:xyz"],
  },
  places: { "/": ["a"], "a": ["b"], "*": ["c"] },
});

describe("question lookup", () => {
  it("needs the same values for all three kinds, not descendants or siblings", () => {
    expect(relatedValues(catalog, "r:abc").toSorted()).toEqual(
      ["r:abc", "r:*", "*:abc", "*", "alpha", "beta"].toSorted(),
    );
    expect(relatedValues(catalog, "r:xyz").toSorted()).toEqual(
      [
        "r:abc",
        "r:jkl",
        "r:xyz",
        "r:*",
        "*:abc",
        "*:jkl",
        "*:xyz",
        "*",
        "alpha",
        "beta",
        "__proto__",
      ].toSorted(),
    );
  });

  it("keeps explicit arrows, role-local cuts and only the relevant vocabulary in JSON", () => {
    const question = resolveQuestion(catalog, "r:xyz");
    expect(question.permission).toBe("r:xyz");
    expect(question.values).toEqual(relatedValues(catalog, question.permission));
    const slice = prepareCatalog(JSON.parse(JSON.stringify(question)));
    expect(slice.implies).toEqual({ "r:abc": ["r:jkl", "r:xyz"], "r:jkl": ["r:xyz"] });
    expect(slice.roles).toEqual({
      alpha: ["r:abc", "-r:jkl"],
      beta: ["alpha"],
      ["__proto__"]: ["*:xyz"],
    });
    expect(slice.places).toBeUndefined();
    expect(relatedValues(slice, "r:xyz").toSorted()).toEqual(question.values.toSorted());
  });

  it("refuses unknown permissions, malformed questions and stale indexes", () => {
    expect(() => relatedValues(catalog, "r:other")).toThrow(/r:other/);
    expect(() => relatedValues(catalog, "r:*")).toThrow(/concrete/);
    expect(() => relatedValues(catalog, "R:a")).toThrow(/permission/);
    expect(() => relatedValues({ ...catalog, permissions: [] }, "r:abc")).toThrow(/catalog/);
  });
});

describe("place keys", () => {
  it("encodes only the octets outside the literal alphabet", () => {
    const value = "aAZ09-._~!$&'()*+,;=:@/ é?#%";
    const first = placeKey("/", "a", value);
    expect(first).toBe("/a=aAZ09-._~!$&'()*+,;=:@%2F%20%C3%A9%3F%23%25");
    const key = placeKey(first, "b", "x");
    expect(placeChain(catalog, key)).toEqual([key, first, "/"]);
    expect(placeChain(catalog, "/c=1/c=2")).toEqual(["/c=1/c=2", "/c=1", "/"]);
    expect(placeChain(catalog)).toEqual(["/"]);
  });

  it.each([
    "",
    "//",
    "/a=",
    "/a=x/",
    "/A=a",
    "/a=é",
    "/a=%2f",
    "/a=%41",
    "/a=%",
    "/a=%FF",
    "/a=%ED%A0%80",
    "/a=%3A",
    "/a=\ud800",
  ])('refuses "%s" instead of repairing it', (key) => {
    expect(() => placeChain(catalog, key)).toThrow(UnauthError);
    expect(() => placeKey(key, "a", "x")).toThrow(UnauthError);
  });

  it("distinguishes no structure, a closed structure and no places", () => {
    expect(placeChain(defineCatalog({ permissions: [] }), "/b=2")).toEqual(["/b=2", "/"]);
    expect(() => placeChain(catalog, "/b=2")).toThrow(/outside/);
    expect(() => placeChain(catalog, "/a=1/a=2")).toThrow(/outside/);
    expect(() => placeChain(defineCatalog({ permissions: [], places: false }), "/a=1")).toThrow(
      /outside/,
    );
    expect(() => placeKey("/", "a", "\ud800")).toThrow(/value/);
    expect(() => placeKey("/", "a", "")).toThrow(/value/);
    expect(() => placeKey("/", "A", "x")).toThrow(/level/);
  });
});
