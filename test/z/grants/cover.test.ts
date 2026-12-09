import { describe, expect, it } from "vitest";
import { defineCatalog } from "../../../src/z/catalog.ts";
import { could, issueGrants } from "../../../src/z/grants.ts";
import type { Statement } from "../../../src/z/types.ts";

const MONDAY = 1794214800;
const ACME = "/org=acme";
const DOCS = "/org=acme/project=docs";
const GLOBEX = "/org=globex";
const catalog = defineCatalog({
  permissions: ["report:read"],
  presets: { viewer: ["report:read"] },
  places: { "/": ["org"], "org": ["project"] },
});
const views: Statement = { kind: "assign", subject: "ann", value: "viewer", place: ACME };
const read = { subject: "ann", statements: [views] };
const now = () => MONDAY * 1000;
const everywhere = issueGrants(catalog, read, { now });
const acme = issueGrants(catalog, read, { bases: [ACME], now });
const globex = issueGrants(catalog, read, { bases: [GLOBEX], now });

describe("could, on the places grants cover", () => {
  it("covers every place when they were issued for the root", () => {
    for (const place of ["/", ACME, DOCS, GLOBEX]) expect(coveredAt(everywhere, place)).toBe(true);
  });

  it("covers a base and what lies under it, nothing above or beside", () => {
    expect(coveredAt(acme, ACME)).toBe(true);
    expect(coveredAt(acme, DOCS)).toBe(true);
    expect(coveredAt(acme, "/")).toBe(false);
    expect(coveredAt(acme, GLOBEX)).toBe(false);
  });

  it("covers what any of several sets covers", () => {
    expect(coveredAt([acme, globex], GLOBEX)).toBe(true);
    expect(coveredAt([acme, globex], DOCS)).toBe(true);
    expect(coveredAt([acme, globex], "/")).toBe(false);
    expect(coveredAt([], ACME)).toBe(false);
  });
});

function coveredAt(grants: unknown, place: string): boolean {
  return could(catalog, grants, { permission: "report:read", place }, { now }).covered;
}
