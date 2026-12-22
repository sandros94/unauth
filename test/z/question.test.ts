import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { indexOfCatalog } from "../../src/z/catalog.ts";
import { UnauthError } from "../../src/error.ts";
import {
  defineCatalog,
  placeChain,
  placeKey,
  prepareCatalog,
  type Permission,
  read,
  related,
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

describe("related", () => {
  it("needs the same values for all three kinds, not descendants or siblings", () => {
    expect(related(catalog, "r:abc").values.toSorted()).toEqual(
      ["r:abc", "r:*", "*:abc", "*", "alpha", "beta"].toSorted(),
    );
    expect(related(catalog, "r:xyz").values.toSorted()).toEqual(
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
    const question = related(catalog, "r:xyz");
    expect(question.input).toBe("r:xyz");
    expectTypeOf(question.input).toEqualTypeOf<"r:xyz">();
    expect(question.values).toEqual(read(catalog).related(question.input).values);
    const slice = prepareCatalog(JSON.parse(JSON.stringify(question.catalog)));
    expect(slice.implies).toEqual({ "r:abc": ["r:jkl", "r:xyz"], "r:jkl": ["r:xyz"] });
    expect(slice.roles).toEqual({
      alpha: ["r:abc", "-r:jkl"],
      beta: ["alpha"],
      ["__proto__"]: ["*:xyz"],
    });
    expect(slice.places).toBeUndefined();
    expect(related(slice, "r:xyz").values.toSorted()).toEqual(question.values.toSorted());
  });

  it("preserves list shape and duplicates but selects shared values and permissions once", () => {
    const auth = read(catalog);
    const question = auth.related(["r:xyz", "r:abc", "r:xyz"]);
    const single = related(catalog, "r:xyz");
    const rule = { subject: "sam", kind: "assign", value: "r:xyz", id: 7 } as const;
    const access = auth.with({ subject: "sam", rules: [rule] });

    expectTypeOf(question.input).toEqualTypeOf<readonly ["r:xyz", "r:abc", "r:xyz"]>();
    expect(question.input).toEqual(["r:xyz", "r:abc", "r:xyz"]);
    expect(question.values.toSorted()).toEqual(single.values.toSorted());
    expect(question.catalog.permissions.toSorted()).toEqual(["r:abc", "r:jkl", "r:xyz"]);
    expectTypeOf(access.can(single)).toEqualTypeOf<boolean>();
    expectTypeOf(access.can(question)).toEqualTypeOf<boolean[]>();
    expect(access.can(single)).toBe(true);
    expect(access.can(question)).toEqual([true, false, true]);
    expect(access.could(question)[2]?.by?.id).toBe(7);
    expect(access.could(single).by).toBe(rule);
    expect(access.can(auth.related(["r:xyz"]))).toEqual([true]);
    expect(access.can(auth.related([]))).toEqual([]);
  });

  it("snapshots mutable inputs and projects the union without joining unrelated targets", () => {
    const input: Permission[] = ["t:xyz", "r:abc"];
    const question = related(catalog, input);
    input.reverse();
    input.push("r:klj");
    expect(question.input).toEqual(["t:xyz", "r:abc"]);
    expectTypeOf(question.input).toEqualTypeOf<readonly Permission[]>();
    expect(question.catalog.permissions.toSorted()).toEqual(["r:abc", "t:xyz"]);
    expect(question.catalog.implies).toBeUndefined();
    expect(question.catalog.roles?.beta).toEqual(["alpha", "t:xyz"]);
    const projected = prepareCatalog(question.catalog);
    const evidence = {
      subject: "sam",
      rules: [{ subject: "sam", kind: "assign", value: "gamma" }],
    } as const;
    expect(read(catalog).with(evidence).can(question)).toEqual([true, false]);
    expect(read(projected).with(evidence).can(question.input)).toEqual([true, false]);
  });

  it("keeps role cuts and restrictions on overlapping paths when selecting for a batch", () => {
    const data = defineCatalog({
      permissions: ["r:abc", "r:klj", "r:jkl", "r:xyz", "s:abc"],
      implies: { "r:abc": ["r:jkl"], "r:klj": ["r:jkl"], "r:jkl": ["r:xyz"] },
      roles: { alpha: ["r:abc", "-r:xyz"], beta: ["alpha", "r:klj", "s:abc"] },
    });
    const question = related(data, ["r:jkl", "r:xyz"]);
    const rules = [
      { subject: "sam", kind: "assign", value: "beta" },
      { subject: "sam", kind: "deny", value: "*:klj" },
      { subject: "sam", kind: "exclude", value: "s:*" },
    ] as const;
    const selected = rules.filter((rule) => question.values.includes(rule.value));
    expect(selected).toEqual([rules[0], rules[1]]);
    const evidence = { subject: "sam", rules: selected };
    // Only alpha can still supply r:jkl. Its cut prevents continuing to r:xyz.
    expect(read(data).with(evidence).can(question)).toEqual([true, false]);
    const projected = read(prepareCatalog(question.catalog));
    expect(projected.with(evidence).can(question.input)).toEqual([true, false]);
  });

  it("reuses permission work, never evidence, across calls and places", () => {
    const auth = read(catalog);
    const question = auth.related("r:xyz");
    const rules = [{ subject: "sam", kind: "assign", value: "r:jkl", place: "/a=1" } as const];
    const access = auth.with({ subject: "sam", rules });
    expect(question.values).toContain("r:jkl");
    const parents = vi.spyOn(indexOfCatalog(catalog).parents, "get");
    try {
      expect(access.can(question, "/a=1")).toBe(true);
      expect(access.can(question, "/a=2")).toBe(false);
      rules.pop();
      expect(access.could(question, "/a=1")).toEqual({ allowed: false });
      expect(parents).not.toHaveBeenCalled();
    } finally {
      parents.mockRestore();
    }
  });

  it("keeps per-target matches out of the portable projection", () => {
    const question = related(catalog, ["r:abc", "r:xyz", "r:abc"]);
    expect(question["~internal"].size).toBe(2);
    expect(question["~internal"].get("r:abc")?.scope).toEqual(new Set(["r:abc"]));
    expect(question["~internal"].get("r:xyz")?.matches.get("r:*")).toEqual(
      new Set(["r:abc", "r:jkl", "r:xyz"]),
    );
    expect(question.values).toBe(question.values);
    expect(question.catalog).toBe(question.catalog);
    expect(Object.keys(question)).toEqual(["input", "values", "catalog"]);
    const copy = structuredClone(question);
    expect(copy).not.toHaveProperty("~internal");
    expect(copy.catalog).toEqual(question.catalog);
    const access = read(catalog).with({ subject: "sam", rules: [] });
    expect(() => access.can(copy)).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_MALFORMED", cause: { field: "permission" } }),
    );
    expect(access.can(copy.input)).toEqual([false, false, false]);
  });

  it("does not project role definitions when selecting or answering locally", () => {
    const definition = ["r:abc", "-r:jkl"];
    const data = defineCatalog({ permissions: ["r:abc", "r:jkl"], roles: { alpha: definition } });
    let reads = 0;
    const observed = new Proxy(data, {
      get(target, key, receiver) {
        if (key === "roles") reads++;
        return Reflect.get(target, key, receiver);
      },
    });
    const auth = read(observed);
    const question = auth.related("r:abc");
    const access = auth.with({
      subject: "sam",
      rules: [{ subject: "sam", kind: "assign", value: "alpha" }],
    });
    expect(question.values).toContain("alpha");
    expect(access.can(question)).toBe(true);
    expect(reads).toBe(0);
    expect(question.catalog.roles).toEqual({ alpha: ["r:abc"] });
    expect(reads).toBeGreaterThan(0);
  });

  it("refuses unknown permissions, malformed questions and stale indexes", () => {
    const missing = expect.objectContaining({
      code: "ERR_AUTHZ_QUESTION_INVALID",
      cause: { reason: "missing" },
    });
    for (const invalid of [null, undefined, {}, new Set(["r:abc"])]) {
      // @ts-expect-error a question must supply a permission or a list of permissions
      expect(() => related(catalog, invalid)).toThrow(missing);
    }
    expect(() => related(catalog, "r:other")).toThrow(/r:other/);
    expect(() => read(catalog).related(["r:abc", "r:other"])).toThrow(/r:other/);
    expect(() => related(catalog, "r:*")).toThrow(/concrete/);
    expect(() => related(catalog, "R:a")).toThrow(/permission/);
    expect(() => related({ ...catalog, permissions: [] }, "r:abc")).toThrow(/catalog/);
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
