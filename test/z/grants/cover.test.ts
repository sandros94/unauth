import { describe, expect, it } from "vitest";
import { defineCatalog } from "../../../src/z/catalog.ts";
import { could, grantsCover, issueGrants } from "../../../src/z/grants.ts";
import type { Statement } from "../../../src/z/types.ts";
import { refused } from "../_expect.ts";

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

describe("whether grants cover a place", () => {
  it("covers every place when they were issued for the root", () => {
    for (const place of ["/", ACME, DOCS, GLOBEX])
      expect(grantsCover(everywhere, place)).toBe(true);
  });

  it("covers a base and what lies under it, nothing above or beside", () => {
    expect(grantsCover(acme, ACME)).toBe(true);
    expect(grantsCover(acme, DOCS)).toBe(true);
    expect(grantsCover(acme, "/")).toBe(false);
    expect(grantsCover(acme, GLOBEX)).toBe(false);
  });

  it("covers what any of several sets covers", () => {
    expect(grantsCover([acme, globex], GLOBEX)).toBe(true);
    expect(grantsCover([acme, globex], DOCS)).toBe(true);
    expect(grantsCover([acme, globex], "/")).toBe(false);
    expect(grantsCover([], ACME)).toBe(false);
  });

  it("tells what a read tells of the same place", () => {
    for (const [grants, place] of [
      [acme, DOCS],
      [acme, GLOBEX],
      [[acme, globex], GLOBEX],
    ] as const) {
      const { covered } = could(catalog, grants, { permission: "report:read", place }, { now });
      expect(grantsCover(grants, place)).toBe(covered);
    }
  });

  it("reads no clock: grants a read refuses for their time still cover", () => {
    const question = { permission: "report:read", place: DOCS } as const;
    const early = { now: () => (MONDAY - 60) * 1000 };
    const late = { now: () => (MONDAY + 3600) * 1000, maxAge: 60 };
    expect(refused(() => could(catalog, acme, question, early)).code).toBe("ERR_AUTHZ_GRANTS_TIME");
    expect(refused(() => could(catalog, acme, question, late)).code).toBe("ERR_AUTHZ_GRANTS_TIME");
    expect(grantsCover(acme, DOCS)).toBe(true);
  });

  it("refuses grants that are not in their form, as a read does", () => {
    for (const grants of [null, "grants", { ...acme, bs: "/org=acme" }, { ...acme, bs: ["org"] }]) {
      expect(refused(() => grantsCover(grants, ACME))).toMatchObject({
        code: "ERR_AUTHZ_MALFORMED",
      });
    }
    expect(refused(() => grantsCover({ ...acme, v: "2" }, ACME))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_FORMAT",
    });
  });

  it("refuses a place that is not a canonical key", () => {
    expect(refused(() => grantsCover(acme, "/org=acme/"))).toMatchObject({
      code: "ERR_AUTHZ_MALFORMED",
    });
  });
});
