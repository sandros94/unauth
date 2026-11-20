import { afterEach, describe, expect, it, vi } from "vitest";
import { ask } from "../../src/z/ask.ts";
import { defineCatalog } from "../../src/z/catalog.ts";
import { assertGrants, could, issueGrants, rolesOf } from "../../src/z/grants.ts";
import type { Statement } from "../../src/z/types.ts";
import { validateStatement } from "../../src/z/validate.ts";
import { refused } from "./_expect.ts";

const MONDAY = 1794214800;
const FRIDAY = 1794528000;
const catalog = defineCatalog({
  permissions: ["report:read", "report:write"],
  presets: { viewer: ["report:read"] },
});
const question = { permission: "report:read" } as const;

function at(seconds: number) {
  return { now: () => seconds * 1000 };
}

function deny(expiresAt: unknown): Statement {
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a row as a store may hand it over
  return { kind: "deny", subject: "ann", value: "report:read", expiresAt } as Statement;
}

const reads: Statement = { kind: "allow", subject: "ann", value: "report:read" };

afterEach(() => {
  vi.restoreAllMocks();
});

describe("a time is a NumericDate (Section 2)", () => {
  it("ends a statement whose end holds a fraction at that very instant", () => {
    const read = { subject: "ann", statements: [reads, deny(FRIDAY + 0.5)] };
    expect(ask(catalog, read, question, at(FRIDAY)).allowed).toBe(false);
    expect(ask(catalog, read, question, at(FRIDAY + 1)).allowed).toBe(true);
  });

  it("reads grants whose items end with a fraction, issued or written by hand, alike", () => {
    const read = { subject: "ann", statements: [reads, deny(FRIDAY + 0.5)] };
    const grants = issueGrants(catalog, read, at(MONDAY));
    expect(grants.nt["report:read"]?.d).toEqual([[null, FRIDAY + 0.5]]);
    expect(() => assertGrants(catalog, grants, at(MONDAY))).not.toThrow();
    expect(could(catalog, grants, question, at(FRIDAY))).toMatchObject({
      allowed: false,
      by: { kind: "deny", expiresAt: FRIDAY + 0.5 },
    });
    expect(could(catalog, grants, question, at(FRIDAY + 1)).allowed).toBe(true);
    const viewer = { ...grants, nt: { viewer: { a: [[null, FRIDAY + 0.25]] } } };
    expect(rolesOf(catalog, viewer, undefined, at(FRIDAY))).toEqual(["viewer"]);
    expect(rolesOf(catalog, viewer, undefined, at(FRIDAY + 1))).toEqual([]);
  });

  it("reads grants issued at a time that holds a fraction from the next second on", () => {
    const grants = {
      v: "1",
      ct: catalog.fingerprint,
      at: MONDAY + 0.5,
      nt: { viewer: { a: [[]] } },
    };
    expect(refused(() => could(catalog, grants, question, at(MONDAY)))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "future" },
    });
    expect(could(catalog, grants, question, at(MONDAY + 1)).allowed).toBe(true);
    expect(() => assertGrants(catalog, grants, at(MONDAY + 1))).not.toThrow();
  });

  it("takes a time before 1970 and one past the year 9999 as times", () => {
    const old = { subject: "ann", statements: [reads, deny(-1)] };
    expect(ask(catalog, old, question, at(MONDAY)).allowed).toBe(true);
    expect(validateStatement(catalog, deny(-1), at(MONDAY)).issues).toMatchObject([
      { code: "ERR_AUTHZ_STATEMENT_ENDED", path: ["expiresAt"] },
    ]);
    const far = { subject: "ann", statements: [reads, deny(253402300800)] };
    expect(ask(catalog, far, question, at(MONDAY)).allowed).toBe(false);
    expect(validateStatement(catalog, deny(253402300800), at(MONDAY)).issues).toEqual([]);
  });

  it("cannot tell an end counted in milliseconds: it is a time of a far future", () => {
    const read = { subject: "ann", statements: [reads, deny(FRIDAY * 1000)] };
    expect(ask(catalog, read, question, at(FRIDAY + 1)).allowed).toBe(false);
    expect(validateStatement(catalog, deny(FRIDAY * 1000), at(MONDAY)).issues).toEqual([]);
  });

  it("refuses an end that is not a finite number, asked, issued and validated", () => {
    for (const end of ["1794528000", null, Number.NaN, Number.POSITIVE_INFINITY, {}, [FRIDAY]]) {
      const read = { subject: "ann", statements: [reads, deny(end)] };
      expect(refused(() => ask(catalog, read, question, at(MONDAY)))).toMatchObject({
        code: "ERR_AUTHZ_MALFORMED",
        cause: { what: "time" },
      });
      expect(refused(() => issueGrants(catalog, read, at(MONDAY)))).toMatchObject({
        code: "ERR_AUTHZ_MALFORMED",
      });
      expect(validateStatement(catalog, deny(end), at(MONDAY)).issues).toMatchObject([
        { code: "ERR_AUTHZ_MALFORMED", path: ["expiresAt"], cause: { what: "time" } },
      ]);
    }
  });

  it("refuses grants whose time of issue or an end read is not a finite number", () => {
    const base = { v: "1", ct: catalog.fingerprint, at: MONDAY, nt: { viewer: { a: [[]] } } };
    for (const time of ["1794214800", null, Number.NaN, Number.NEGATIVE_INFINITY]) {
      for (const grants of [
        { ...base, at: time },
        { ...base, nt: { viewer: { a: [[null, time]] } } },
      ]) {
        if (time === null && grants.at === MONDAY) continue;
        expect(refused(() => could(catalog, grants, question, at(MONDAY)))).toMatchObject({
          code: "ERR_AUTHZ_MALFORMED",
        });
        expect(refused(() => assertGrants(catalog, grants, at(MONDAY)))).toMatchObject({
          code: "ERR_AUTHZ_MALFORMED",
        });
      }
    }
  });

  it("asks at the time the clock reads in milliseconds, between two seconds too", () => {
    const read = { subject: "ann", statements: [reads, deny(MONDAY + 0.5)] };
    expect(ask(catalog, read, question, at(MONDAY + 0.25)).allowed).toBe(false);
    expect(ask(catalog, read, question, at(MONDAY + 0.5)).allowed).toBe(true);
    expect(ask(catalog, read, question, { now: () => MONDAY * 1000 + 999 }).allowed).toBe(true);
  });

  it("issues at the time the clock reads, and reads grants between two seconds", () => {
    const statements = [reads, deny(MONDAY + 1.5)];
    const grants = issueGrants(catalog, { subject: "ann", statements }, at(MONDAY + 0.25));
    expect(grants.at).toBe(MONDAY + 0.25);
    expect(refused(() => could(catalog, grants, question, at(MONDAY)))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "future" },
    });
    expect(could(catalog, grants, question, at(MONDAY + 0.25)).allowed).toBe(false);
    expect(could(catalog, grants, question, at(MONDAY + 1.25)).allowed).toBe(false);
    expect(could(catalog, grants, question, at(MONDAY + 1.5)).allowed).toBe(true);
    expect(could(catalog, grants, question, { ...at(MONDAY + 2), maxAge: 2 }).allowed).toBe(true);
    expect(
      refused(() => could(catalog, grants, question, { ...at(MONDAY + 2.25), maxAge: 2 })),
    ).toMatchObject({ code: "ERR_AUTHZ_GRANTS_TIME", cause: { reason: "old" } });
  });

  it("reads its own clock at the milliseconds the language offers (Section 7)", () => {
    vi.spyOn(Date, "now").mockReturnValue(MONDAY * 1000 + 250);
    const grants = issueGrants(catalog, { subject: "ann", statements: [reads] });
    expect(grants.at).toBe(MONDAY + 0.25);
    expect(could(catalog, grants, question).allowed).toBe(true);
    expect(refused(() => could(catalog, { ...grants, at: MONDAY + 0.5 }, question))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "future" },
    });
    const read = (end: number) => ({ subject: "ann", statements: [reads, deny(end)] });
    expect(ask(catalog, read(MONDAY + 0.5), question).allowed).toBe(false);
    expect(ask(catalog, read(MONDAY + 0.25), question).allowed).toBe(true);
    expect(validateStatement(catalog, deny(MONDAY + 0.5)).issues).toEqual([]);
    expect(validateStatement(catalog, deny(MONDAY + 0.25)).issues.map(({ code }) => code)).toEqual([
      "ERR_AUTHZ_STATEMENT_ENDED",
    ]);
  });

  it("validates a statement at the time the clock reads, between two seconds too", () => {
    const ending = deny(MONDAY + 0.5);
    expect(validateStatement(catalog, ending, at(MONDAY + 0.25)).issues).toEqual([]);
    for (const time of [MONDAY + 0.5, MONDAY + 0.75]) {
      expect(validateStatement(catalog, ending, at(time)).issues.map(({ code }) => code)).toEqual([
        "ERR_AUTHZ_STATEMENT_ENDED",
      ]);
    }
  });
});
