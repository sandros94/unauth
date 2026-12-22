import { expect, it, vi } from "vitest";
import { read, defineCatalog, type Permission } from "../../../src/z/index.ts";
import { indexOfCatalog } from "../../../src/z/catalog.ts";

it("keeps incomparable scopes separate even when they have the same size", () => {
  const catalog = defineCatalog({
    permissions: ["r:abc", "r:jkl", "r:klj", "r:xyz"],
    implies: { "r:abc": ["r:jkl", "r:klj"], "r:jkl": ["r:xyz"], "r:klj": ["r:xyz"] },
    roles: {
      base: ["r:abc", "-r:klj"],
      left: ["base", "-r:jkl"],
      right: ["base", "-r:klj"],
      both: ["left", "right"],
    },
  });
  const row = { subject: "s", kind: "assign", value: "left" } as const;
  const auth = read(catalog);
  expect(auth.with({ subject: "u", rules: [row] }).can("r:xyz")).toBe(false);
  expect(auth.with({ subject: "u", rules: [{ ...row, value: "both" }] }).can("r:xyz")).toBe(true);
});

it("does not repeat a shared role search for equivalent surviving permission sets", () => {
  const layers = 8;
  const permissions: Permission[] = ["r:abc", "r:xyz"];
  const implies: Record<Permission, Permission[]> = { "r:abc": ["r:xyz"] };
  const roles: Record<string, string[]> = { base: ["r:abc", "-r:xyz"] };
  let previous = ["base"];
  for (let i = 0; i < layers; i++) {
    const side: Permission = `r:side${i}`;
    permissions.push(side);
    implies[side] = ["r:xyz"];
    roles[`a${i}`] = [...previous, `-${side}`];
    roles[`b${i}`] = [...previous, `-${side}`];
    previous = [`a${i}`, `b${i}`];
  }
  roles.top = previous;
  const catalog = defineCatalog({ permissions, implies, roles });
  const reads = vi.spyOn(indexOfCatalog(catalog).parents, "get");
  const row = { subject: "s", kind: "assign", value: "top" } as const;

  expect(
    read(catalog)
      .with({ subject: "u", rules: [row] })
      .can("r:xyz"),
  ).toBe(false);
  // One initial traversal and at most one per role on this graph, not one per route to it.
  expect(reads.mock.calls.length).toBeLessThanOrEqual(
    (1 + Object.keys(roles).length) * permissions.length,
  );
});
