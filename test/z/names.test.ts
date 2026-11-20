import { describe, expect, expectTypeOf, it } from "vitest";
import { isRoleName, isToken, readEntry } from "../../src/z/_internal/grammar.ts";
import { ask } from "../../src/z/ask.ts";
import { type PresetOf, defineAuthz } from "../../src/z/authz.ts";
import { type CatalogData, defineCatalog } from "../../src/z/catalog.ts";
import { assertGrants, could, issueGrants, rolesOf } from "../../src/z/grants.ts";
import { placeKey } from "../../src/z/place.ts";
import { resolveRole } from "../../src/z/roles.ts";
import type { Statement, StoredRole } from "../../src/z/types.ts";
import { validateRole, validateStatement } from "../../src/z/validate.ts";
import { refused } from "./_expect.ts";

const MONDAY = 1794214800;
const now = () => MONDAY * 1000;
const UUID = "3f2a9c1e-7b4d-4e8a-9f60-2c5d8e1b7a43";
const LONG = `r${"x".repeat(39)}`;

const ROLE_NAMES = [
  UUID,
  UUID.toUpperCase(),
  "3f2a-x",
  "7a",
  "1-",
  "_internal",
  "a",
  "X",
  "Editor",
];
const NOT_ROLE_NAMES = ["7", "0", "007", "-viewer", "-7a", "", "viewer:all", "two words", "café"];

describe("role names (Section 7.1, Appendix C)", () => {
  it("are ASCII letters of either case, digits, `-` and `_`, of any length", () => {
    for (const name of [...ROLE_NAMES, `a${"Z".repeat(500)}`]) expect(isRoleName(name)).toBe(true);
  });

  it("never start with `-`, are never digits alone, never empty, never hold another character", () => {
    for (const name of [...NOT_ROLE_NAMES, 7, null, undefined, "a\u0000", "a.b"]) {
      expect(isRoleName(name)).toBe(false);
    }
  });

  it("read as a role entry, and with `-` as the exclusion of one", () => {
    expect(readEntry(UUID)).toEqual({ exclude: false, kind: "role", name: UUID });
    expect(readEntry("-7a")).toEqual({ exclude: true, kind: "role", name: "7a" });
    expect(readEntry("Editor")).toEqual({ exclude: false, kind: "role", name: "Editor" });
    for (const entry of ["7", "-7", "--viewer", "-", "-two words"]) {
      expect(readEntry(entry)).toBeUndefined();
    }
  });
});

describe("tokens (Section 5, Appendix C)", () => {
  it("have no bound on their length", () => {
    expect(isToken(LONG)).toBe(true);
    expect(isToken("a".repeat(1000))).toBe(true);
  });

  it("still start with a lowercase letter and hold only lowercase letters, digits, `-` and `_`", () => {
    for (const token of ["Report", "7a", "_a", "-a", "a b", "", "café"]) {
      expect(isToken(token)).toBe(false);
    }
  });

  it("of forty characters are a resource, an action and a level", () => {
    const catalog = defineCatalog({ permissions: [`${LONG}:${LONG}`], places: { "/": [LONG] } });
    const place = placeKey({ [LONG]: "a" });
    expect(place).toBe(`/${LONG}=a`);
    const read = { subject: "ann", statements: [allow("ann", `${LONG}:*`, place)] };
    expect(ask(catalog, read, { permission: `${LONG}:${LONG}`, place }, { now }).allowed).toBe(
      true,
    );
  });
});

describe("presets named as the application chooses (Section 5, 7.1)", () => {
  it("are accepted under any role name, and type-check wherever `editor` does", () => {
    const authz = defineAuthz({
      permissions: ["report:read", "report:write"],
      presets: {
        "Editor": ["report:write", "viewer"],
        "viewer": ["report:read"],
        "3f2a-x": ["Editor"],
        [UUID]: ["-Editor", "*"],
      },
    });
    expectTypeOf<PresetOf<typeof authz>>().toEqualTypeOf<
      "Editor" | "viewer" | "3f2a-x" | typeof UUID
    >();
    expect(authz.resolveRole("Editor")).toEqual(["report:read", "report:write"]);
    expect(authz.resolveRole("3f2a-x")).toEqual(["report:read", "report:write"]);
    expect(authz.resolveRole(UUID)).toEqual([]);
  });

  it.each(NOT_ROLE_NAMES)("are refused under %j, which is not a role name", (name) => {
    const data = { permissions: ["report:read"], presets: { [name]: ["report:read"] } };
    expect(refused(() => defineCatalog(data))).toMatchObject({
      code: "ERR_AUTHZ_CATALOG_INVALID",
      cause: { at: "presets", value: name },
    });
  });

  it("take a name of digits after `-` in an entry as the exclusion of a role, never of a position", () => {
    const data: CatalogData = {
      permissions: ["report:read"],
      presets: { "7a": ["report:read"], "lead": ["report:read", "-7a"] },
    };
    expect(resolveRole(defineCatalog(data), "lead")).toEqual([]);
  });
});

describe("names are compared byte by byte (Section 7.1)", () => {
  const catalog = defineCatalog({
    permissions: ["report:read", "report:write"],
    presets: { editor: ["report:write"], Editor: ["report:read"] },
  });
  const assigned = (role: string) => ({
    subject: "ann",
    statements: [{ kind: "assign", subject: "ann", value: role } satisfies Statement],
  });

  it("so `Editor` and `editor` are two roles: one gives nothing of the other", () => {
    expect(ask(catalog, assigned("Editor"), { permission: "report:write" }, { now }).allowed).toBe(
      false,
    );
    expect(ask(catalog, assigned("Editor"), { permission: "report:read" }, { now }).allowed).toBe(
      true,
    );
    expect(ask(catalog, assigned("editor"), { permission: "report:read" }, { now }).allowed).toBe(
      false,
    );
  });

  it("asked of grants as of the statements", () => {
    for (const presets of [[], ["presets"] as const]) {
      const grants = issueGrants(catalog, assigned("Editor"), { now, omit: presets });
      expect(could(catalog, grants, { permission: "report:write" }, { now }).allowed).toBe(false);
      expect(could(catalog, grants, { permission: "report:read" }, { now }).allowed).toBe(true);
      expect(rolesOf(catalog, grants, undefined, { now })).toEqual(["Editor"]);
    }
  });

  it("so a stored role in another case than a preset is another role", () => {
    const roles: StoredRole[] = [{ name: "EDITOR", entries: ["report:read"] }];
    const read = { ...assigned("EDITOR"), roles };
    expect(ask(catalog, read, { permission: "report:write" }, { now }).allowed).toBe(false);
    expect(
      validateStatement(catalog, assigned("EDITOR").statements[0], { roles, now }).issues,
    ).toEqual([]);
    expect(
      validateStatement(catalog, assigned("EDITOR").statements[0], { now }).issues,
    ).toMatchObject([{ code: "ERR_AUTHZ_ROLE_INVALID", path: ["value"] }]);
  });
});

describe("stored roles named as the application chooses (Section 7.1, 10)", () => {
  const catalog = defineCatalog({ permissions: ["report:read", "report:write"] });

  it.each(ROLE_NAMES)("validate under %j", (name) => {
    const role: StoredRole = { name, entries: ["report:read"] };
    expect(validateRole(catalog, role).issues).toEqual([]);
    expect(
      validateStatement(
        catalog,
        { kind: "assign", subject: "ann", value: name },
        {
          roles: [role],
          now,
        },
      ).issues,
    ).toEqual([]);
  });

  it.each(NOT_ROLE_NAMES)("are refused under %j", (name) => {
    expect(validateRole(catalog, { name, entries: ["report:read"] }).issues).toMatchObject([
      { code: "ERR_AUTHZ_MALFORMED", path: ["name"], cause: { what: "role", value: name } },
    ]);
    expect(
      validateStatement(catalog, { kind: "assign", subject: "ann", value: name }, { now }).issues,
    ).toMatchObject([{ code: "ERR_AUTHZ_MALFORMED", path: ["value"] }]);
  });

  it("reference one another by any role name", () => {
    const roles: StoredRole[] = [
      { name: UUID, entries: ["report:read"] },
      { name: "3f2a-x", entries: [UUID, "report:write"] },
    ];
    expect(
      validateRole(catalog, { name: "Lead", entries: ["3f2a-x", `-${UUID}`] }, { roles }).issues,
    ).toEqual([]);
    expect(resolveRole(catalog, "3f2a-x", { roles })).toEqual(["report:read", "report:write"]);
  });

  it("are not resolved under a name that is not a role name, even when one is handed in", () => {
    for (const name of [...NOT_ROLE_NAMES, 7, null, undefined]) {
      const roles = [{ name, entries: ["report:read"] }] as StoredRole[];
      const error = refused(() => resolveRole(catalog, name as string, { roles }));
      expect(error).toMatchObject({
        code: "ERR_AUTHZ_MALFORMED",
        cause: { what: "role", value: name },
      });
    }
    expect(refused(() => resolveRole(catalog, "nobody"))).toMatchObject({
      code: "ERR_AUTHZ_ROLE_INVALID",
      cause: { reason: "unknown" },
    });
  });

  it("travel in grants under their name, and are read back from them", () => {
    const roles: StoredRole[] = [
      { name: UUID, entries: ["report:read"] },
      { name: "7a", entries: [UUID, "report:write"] },
    ];
    const read = {
      subject: "ann",
      statements: [{ kind: "assign", subject: "ann", value: "7a" } satisfies Statement],
      roles,
    };
    const grants = issueGrants(catalog, read, { now });
    expect(grants.sr).toEqual({ [UUID]: [0], "7a": [UUID, 1] });
    expect(grants.nt).toEqual({ "7a": { a: [[]] } });
    expect(() => assertGrants(catalog, grants, { now })).not.toThrow();
    expect(could(catalog, grants, { permission: "report:write" }, { now })).toMatchObject({
      allowed: true,
      by: { kind: "assign", value: "7a" },
    });
    expect(rolesOf(catalog, grants, undefined, { now })).toEqual(["7a"]);
  });

  it("keep a stored role named `__proto__` as data, issued and read", () => {
    const roles: StoredRole[] = [{ name: "__proto__", entries: ["report:read"] }];
    const read = {
      subject: "ann",
      statements: [{ kind: "assign", subject: "ann", value: "__proto__" } satisfies Statement],
      roles,
    };
    expect(validateRole(catalog, roles[0]).issues).toEqual([]);
    expect(ask(catalog, read, { permission: "report:read" }, { now }).allowed).toBe(true);
    const grants = issueGrants(catalog, read, { now });
    expect(Object.keys(grants.nt)).toEqual(["__proto__"]);
    expect(Object.getPrototypeOf(grants.nt)).toBe(Object.prototype);
    const carried: unknown = JSON.parse(JSON.stringify(grants));
    expect(() => assertGrants(catalog, carried, { now })).not.toThrow();
    expect(could(catalog, carried, { permission: "report:read" }, { now }).allowed).toBe(true);
    expect(rolesOf(catalog, carried, undefined, { now })).toEqual(["__proto__"]);
    expect(Object.prototype).not.toHaveProperty("a");
  });
});

describe("in grants holding a permission table (Section 8.4)", () => {
  const catalog = defineCatalog({ permissions: ["report:read", "report:write"] });
  const base = {
    v: "1",
    ct: catalog.fingerprint,
    at: MONDAY,
    pm: ["report:read", "report:write"],
    sr: { "7a": [1] },
  };

  it("an entry named by digits is a position, and `7a` beside it a role", () => {
    const grants = { ...base, nt: { "0": { a: [[]] }, "7a": { a: [[]] } } };
    expect(() => assertGrants(catalog, grants, { now })).not.toThrow();
    expect(could(catalog, grants, { permission: "report:read" }, { now })).toMatchObject({
      allowed: true,
      by: { kind: "allow", value: "report:read" },
    });
    expect(could(catalog, grants, { permission: "report:write" }, { now })).toMatchObject({
      allowed: true,
      by: { kind: "assign", value: "7a" },
    });
    expect(rolesOf(catalog, grants, undefined, { now })).toEqual(["7a"]);
  });

  it("a stored role named by digits alone is refused once an entry is found under its name", () => {
    const grants = { ...base, sr: { "1": [1] }, nt: { "1": { a: [[]] } } };
    for (const run of [
      () => assertGrants(catalog, grants, { now }),
      () => could(catalog, grants, { permission: "report:read" }, { now }),
      () => rolesOf(catalog, grants, undefined, { now }),
    ]) {
      expect(refused(run)).toMatchObject({ code: "ERR_AUTHZ_MALFORMED" });
    }
  });

  it("`-` and digits in a definition excludes a position, `-7a` a role", () => {
    const grants = {
      ...base,
      sr: { "7a": [1], "lead": ["report:*", "-0"], "senior": ["report:*", "-7a"] },
      nt: { lead: { a: [[]] }, senior: { a: [[]] } },
    };
    expect(() => assertGrants(catalog, grants, { now })).not.toThrow();
    expect(could(catalog, grants, { permission: "report:read" }, { now })).toMatchObject({
      allowed: true,
      by: { kind: "assign", value: "senior" },
    });
    expect(could(catalog, grants, { permission: "report:write" }, { now })).toMatchObject({
      allowed: true,
      by: { kind: "assign", value: "lead" },
    });
  });
});

function allow(subject: string, value: string, place?: string): Statement {
  return place === undefined
    ? { kind: "allow", subject, value }
    : { kind: "allow", subject, value, place };
}
