import { describe, expect, it } from "vitest";
import { digest, verify } from "../../src/z/digest.ts";
import { defineCatalog, prepareCatalog } from "../../src/z/index.ts";

const catalog = defineCatalog({
  permissions: ["r:xyz", "r:abc", "r:jkl"],
  roles: { empty: [], beta: ["r:jkl", "alpha"], alpha: ["r:abc", "-r:xyz"] },
  places: { "a": ["c", "a"], "/": ["b", "a"] },
  implies: { "r:jkl": ["r:xyz"], "r:abc": ["r:xyz", "r:jkl"] },
});

// SHA-256 of independently serialized, sorted declarations, not the prepared indexes.
const compact = "qVBJ9drH5_PO-X2ckQ09M6aNN_7KW6SGvimR359yDnM";
const sections = [
  "QiYCDq7Ld7uyKzMHTCGQlYI15mXTJ3Z-9jTEnasoltw",
  "Shi5PQq1ibUlCIiIP14i-HYDeI3XTcl6BFmtCOqEJaQ",
  "OugNe5SG1PuCWk7NcbpXNuJvY_-qsz9GDh_oZzwKLC0",
  "PiHibNWG-i-R9snV3VnzGvmL-IcXS2BNqQGdiGnQEAY",
].join(".");

describe("digest", () => {
  it("ignores declaration order, repeated entries, empty child lists and application fields", async () => {
    const restored = prepareCatalog({
      permissions: ["r:abc", "r:jkl", "r:xyz"],
      implies: { "r:abc": ["r:jkl", "r:xyz", "r:jkl"], "r:jkl": ["r:xyz"], "r:xyz": [] },
      roles: { alpha: ["-r:xyz", "r:abc"], beta: ["alpha", "alpha", "r:jkl"], empty: [] },
      places: { "/": ["a", "b", "b"], "a": ["a", "c"], "b": [] },
      release: 42,
    });
    const before = JSON.stringify(catalog);
    for (const input of [catalog, restored, prepareCatalog(JSON.parse(before))]) {
      expect(await digest(input)).toBe(compact);
      expect(await digest(input, { sections: true })).toBe(sections);
    }
    expect(JSON.stringify(catalog)).toBe(before);
  });

  it("distinguishes no declarations, root only and an empty role", async () => {
    const empty = "RBNvo1WzZ4oRRq0W9-hknpT7T8If536DEMBg9hyq_4o";
    expect(await digest(prepareCatalog({}))).toBe(empty);
    expect(await digest(defineCatalog({ permissions: [], roles: {}, implies: {} }))).toBe(empty);
    expect(await digest(prepareCatalog({ places: false }))).toBe(
      "RTQXFMydx3cHUXsdF9eXxjJEqEXQjbD04K_0phx0p1w",
    );
    expect(await digest(prepareCatalog({ roles: { empty: [] } }))).toBe(
      "XFIeFfwrr6la5L4EXAYFnuDeSazIlarb9MUmMxwvAxQ",
    );
  });

  it("keeps prototype names as ordinary declaration keys", async () => {
    const a = prepareCatalog({ roles: { constructor: [], ["__proto__"]: ["constructor"] } });
    const b = prepareCatalog({ roles: { constructor: [] } });
    expect(await digest(a)).not.toBe(await digest(b));
  });

  it("refuses unprepared declarations", async () => {
    await expect(digest({ ...catalog })).rejects.toMatchObject({
      code: "ERR_AUTHZ_CATALOG_INVALID",
      cause: { at: "catalog", reason: "shape" },
      status: 400,
    });
  });
});

describe("verify", () => {
  it("reports both digests without guessing a section from a compact comparison", async () => {
    expect(await verify(catalog, compact)).toStrictEqual({
      matches: true,
      expected: compact,
      actual: compact,
    });
    const next = defineCatalog({ ...catalog, roles: { ...catalog.roles, gamma: [] } });
    expect(await verify(next, compact)).toStrictEqual({
      matches: false,
      expected: compact,
      actual: await digest(next),
    });
  });

  it("names changed declarations, not the permissions or roles affected by them", async () => {
    expect(await verify(catalog, sections)).toStrictEqual({
      matches: true,
      expected: sections,
      actual: sections,
      changed: [],
    });
    const previous = defineCatalog({ permissions: ["r:abc"], roles: { alpha: ["r:*"] } });
    const next = defineCatalog({ ...previous, permissions: ["r:abc", "r:jkl"] });
    const expected = await digest(previous, { sections: true });
    expect(await verify(next, expected)).toStrictEqual({
      matches: false,
      expected,
      actual: await digest(next, { sections: true }),
      changed: ["permissions"],
    });
  });

  it("detects a removed shortcut even when permission reachability is unchanged", async () => {
    const chain = defineCatalog({
      ...catalog,
      implies: { "r:abc": ["r:jkl"], "r:jkl": ["r:xyz"] },
    });
    expect((await verify(chain, sections)).changed).toEqual(["implies"]);
    const changed = defineCatalog({ ...chain, roles: {}, places: false });
    expect((await verify(changed, sections)).changed).toEqual(["implies", "roles", "places"]);
  });

  it.each([
    "",
    "not a digest",
    compact + "=",
    compact.slice(0, -1) + "B",
    `${compact}.${compact}`,
    sections + ".",
    sections.replace(".", "+"),
  ])("refuses a malformed baseline %j", async (expected) => {
    await expect(verify(catalog, expected)).rejects.toMatchObject({
      code: "ERR_AUTHZ_MALFORMED",
      cause: { field: "digest" },
      status: 400,
    });
  });
});
