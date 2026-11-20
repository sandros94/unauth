import type { Duration } from "unjwt/session";
import { describe, expect, expectTypeOf, it } from "vitest";
import { UnauthError } from "../../../src/error.ts";
import { type AskOptions, ask } from "../../../src/z/ask.ts";
import { defineAuthz } from "../../../src/z/authz.ts";
import { defineCatalog } from "../../../src/z/catalog.ts";
import {
  type AssertGrantsOptions,
  type CouldOptions,
  type DivergedOptions,
  type IssueGrantsOptions,
  type RolesOfOptions,
  assertGrants,
  could,
  diverged,
  issueGrants,
  rolesOf,
} from "../../../src/z/grants.ts";
import type { Statement } from "../../../src/z/types.ts";
import type { ValidateRoleOptions, ValidateStatementOptions } from "../../../src/z/validate.ts";
import { refused } from "../_expect.ts";

const MONDAY = 1794214800;
const FIFTEEN_MINUTES = 900;
const BOUND = MONDAY + FIFTEEN_MINUTES;
const catalog = defineCatalog({
  permissions: ["report:read", "report:write"],
  implies: { "report:write": ["report:read"] },
  presets: { viewer: ["report:read"] },
});
const annViews: Statement = { kind: "assign", subject: "ann", value: "viewer", place: "/org=acme" };
const issued = issueGrants(
  catalog,
  { subject: "ann", statements: [annViews] },
  { now: () => MONDAY * 1000 },
);
const question = { permission: "report:read", place: "/org=acme" } as const;

function at(seconds: number, options?: { maxAge?: number; clockTolerance?: number }) {
  return { now: () => seconds * 1000, ...options };
}

const reads: [string, (options: CouldOptions) => unknown][] = [
  ["could", (options) => could(catalog, issued, question, options)],
  ["diverged", (options) => diverged(catalog, issued, options)],
  ["assertGrants", (options) => assertGrants(catalog, issued, options)],
  ["rolesOf", (options) => rolesOf(catalog, issued, { place: "/org=acme" }, options)],
];

describe("a maximum age goes wherever a clock tolerance does (Section 8.3)", () => {
  it("is an option of the four reads of grants and of nothing else", () => {
    type Has<T> = "maxAge" extends keyof T ? true : false;
    expectTypeOf<Has<CouldOptions>>().toEqualTypeOf<true>();
    expectTypeOf<Has<DivergedOptions>>().toEqualTypeOf<true>();
    expectTypeOf<Has<AssertGrantsOptions>>().toEqualTypeOf<true>();
    expectTypeOf<Has<RolesOfOptions>>().toEqualTypeOf<true>();
    expectTypeOf<Has<AskOptions>>().toEqualTypeOf<false>();
    expectTypeOf<Has<IssueGrantsOptions>>().toEqualTypeOf<false>();
    expectTypeOf<Has<ValidateStatementOptions>>().toEqualTypeOf<false>();
    expectTypeOf<Has<ValidateRoleOptions>>().toEqualTypeOf<false>();
    expectTypeOf<CouldOptions["maxAge"]>().toEqualTypeOf<Duration | undefined>();
  });

  it("changes nothing when smuggled into `ask` or `issueGrants`", () => {
    const read = { subject: "ann", statements: [annViews] };
    const smuggled = (seconds: number) => at(seconds, { maxAge: 1 }) as AskOptions;
    expect(ask(catalog, read, question, smuggled(MONDAY + 3600)).allowed).toBe(true);
    expect(issueGrants(catalog, read, smuggled(MONDAY + 3600))).toStrictEqual(
      issueGrants(catalog, read, at(MONDAY + 3600)),
    );
  });
});

describe("grants older than the maximum age are refused as too old (Section 8.3, 8.5)", () => {
  it.each(reads)("%s answers a second before the bound", (_, run) => {
    expect(() => run(at(BOUND - 1, { maxAge: FIFTEEN_MINUTES }))).not.toThrow();
  });

  it.each(reads)("%s refuses at the bound and after it", (_, run) => {
    for (const time of [BOUND, BOUND + 1, BOUND + 86400 * 365]) {
      const error = refused(() => run(at(time, { maxAge: FIFTEEN_MINUTES })));
      expect(error).toBeInstanceOf(UnauthError);
      expect(error).toMatchObject({ code: "ERR_AUTHZ_GRANTS_TIME", status: 401 });
      expect(error.message).toBe("The grants are too old.");
      expect(error.cause).toEqual({ reason: "old" });
    }
  });

  it.each(reads)("%s moves the bound later by the clock tolerance", (_, run) => {
    const options = { maxAge: FIFTEEN_MINUTES, clockTolerance: 30 };
    expect(() => run(at(BOUND, options))).not.toThrow();
    expect(() => run(at(BOUND + 29, options))).not.toThrow();
    expect(refused(() => run(at(BOUND + 30, options)))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "old" },
    });
  });

  it.each(reads)("%s never refuses for age without a maximum age", (_, run) => {
    expect(() => run(at(MONDAY + 86400 * 365 * 10))).not.toThrow();
    expect(() => run(at(MONDAY + 86400 * 365 * 10, { clockTolerance: 30 }))).not.toThrow();
  });

  it.each(reads)("%s refuses at the time of issue under a maximum age of 0", (_, run) => {
    expect(refused(() => run(at(MONDAY, { maxAge: 0 })))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "old" },
    });
    expect(() => run(at(MONDAY, { maxAge: 0, clockTolerance: 1 }))).not.toThrow();
  });

  it("answers as the grants hold until the bound, after a revocation written since", () => {
    const read = { subject: "ann", statements: [] };
    expect(ask(catalog, read, question, at(BOUND - 1)).allowed).toBe(false);
    expect(could(catalog, issued, question, at(BOUND - 1, { maxAge: FIFTEEN_MINUTES }))).toEqual({
      allowed: true,
      covered: true,
      by: { kind: "assign", value: "viewer", place: "/org=acme" },
    });
    const again = issueGrants(catalog, read, at(BOUND));
    expect(could(catalog, again, question, at(BOUND, { maxAge: FIFTEEN_MINUTES })).allowed).toBe(
      false,
    );
  });

  it("counts the age from a time of issue that holds a fraction", () => {
    const half = { ...issued, at: MONDAY + 0.5 };
    const options = { maxAge: FIFTEEN_MINUTES };
    expect(could(catalog, half, question, at(BOUND, options)).allowed).toBe(true);
    expect(refused(() => could(catalog, half, question, at(BOUND + 1, options)))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "old" },
    });
  });

  it("does not round away a fraction that keeps the grants within their age", () => {
    const cases = [
      { issuedAt: 2 ** 31 - FIFTEEN_MINUTES + 2 ** -22, maxAge: FIFTEEN_MINUTES, read: 2 ** 31 },
      { issuedAt: 1 + 2 ** -52, maxAge: 1, read: 2 },
      { issuedAt: 2 ** 53, maxAge: 1, read: 2 ** 53 },
    ];
    for (const { issuedAt, maxAge, read } of cases) {
      const set = { ...issued, at: issuedAt };
      const options = at(read, { maxAge });
      expect(could(catalog, set, question, options).allowed).toBe(true);
      expect(rolesOf(catalog, set, question, options)).toEqual(["viewer"]);
      expect(diverged(catalog, set, options)).toBeUndefined();
      expect(() => assertGrants(catalog, set, options)).not.toThrow();
    }
  });
});

describe("the order of the refusals of one set (Section 8.3)", () => {
  it("refuses another format before it looks at the age", () => {
    const other = { ...issued, v: "2" };
    expect(refused(() => could(catalog, other, question, at(BOUND, { maxAge: 1 })))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_FORMAT",
    });
  });

  it("refuses grants issued in the future before it looks at the age", () => {
    expect(
      refused(() => could(catalog, issued, question, at(MONDAY - 1, { maxAge: 0 }))),
    ).toMatchObject({ code: "ERR_AUTHZ_GRANTS_TIME", cause: { reason: "future" } });
    expect(
      refused(() => assertGrants(catalog, issued, at(MONDAY - 1, { maxAge: 0 }))),
    ).toMatchObject({ code: "ERR_AUTHZ_GRANTS_TIME", cause: { reason: "future" } });
  });

  it("refuses too old before it reads the entries", () => {
    const broken = { ...issued, nt: { viewer: "not an entry" } };
    expect(refused(() => could(catalog, broken, question, at(BOUND)))).toMatchObject({
      code: "ERR_AUTHZ_MALFORMED",
    });
    expect(
      refused(() => could(catalog, broken, question, at(BOUND, { maxAge: FIFTEEN_MINUTES }))),
    ).toMatchObject({ code: "ERR_AUTHZ_GRANTS_TIME", cause: { reason: "old" } });
  });
});

describe("sets read together under a maximum age (Section 8.3)", () => {
  const globex = issueGrants(
    catalog,
    { subject: "ann", statements: [{ ...annViews, place: "/org=globex" }] },
    { bases: ["/org=globex"], now: () => (MONDAY + 600) * 1000 },
  );
  const acme = issueGrants(
    catalog,
    { subject: "ann", statements: [annViews] },
    { bases: ["/org=acme"], now: () => MONDAY * 1000 },
  );
  const both = [acme, globex];
  const options = { maxAge: FIFTEEN_MINUTES };

  it("refuses when one set is too old, though another covers the target", () => {
    const globexQuestion = { permission: "report:read", place: "/org=globex" } as const;
    expect(could(catalog, both, globexQuestion, at(BOUND - 1, options)).allowed).toBe(true);
    expect(refused(() => could(catalog, both, globexQuestion, at(BOUND, options)))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "old" },
    });
    expect(refused(() => diverged(catalog, both, at(BOUND, options)))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "old" },
    });
    expect(
      refused(() => rolesOf(catalog, both, { place: "/org=globex" }, at(BOUND, options))),
    ).toMatchObject({ code: "ERR_AUTHZ_GRANTS_TIME", cause: { reason: "old" } });
  });

  it("answers once the older set is issued again", () => {
    const fresh = issueGrants(
      catalog,
      { subject: "ann", statements: [annViews] },
      { bases: ["/org=acme"], now: () => BOUND * 1000 },
    );
    expect(could(catalog, [fresh, globex], question, at(BOUND, options)).allowed).toBe(true);
  });
});

describe("a maximum age that is not a non-negative duration in whole seconds", () => {
  const bad: unknown[] = [
    -1,
    -0.5,
    0.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    "soon",
    "-15m",
    "0",
    "0m",
    "1.5h",
    "",
    null,
    900n,
    {},
    [900],
    true,
  ];

  it.each(reads)("is a configuration that cannot work for %s", (_, run) => {
    for (const maxAge of bad) {
      const options = { now: () => MONDAY * 1000, maxAge } as CouldOptions;
      const error = refused(() => run(options));
      expect(error).toMatchObject({ code: "ERR_UNAUTH_CONFIG_INVALID", status: 500 });
    }
  });

  it("names the option and the value refused", () => {
    const options = { maxAge: "soon" } as unknown as CouldOptions;
    expect(refused(() => could(catalog, issued, question, options)).message).toBe(
      '[unauth/z] maxAge needs a non-negative duration in whole seconds, such as 300 or "5m", got "soon".',
    );
  });

  it("takes a duration, read as its count of seconds", () => {
    for (const maxAge of [900, "900", "900s", "15m"] as const) {
      const before = { now: () => (BOUND - 1) * 1000, maxAge };
      expect(could(catalog, issued, question, before).allowed).toBe(true);
      const reached = { now: () => BOUND * 1000, maxAge };
      expect(refused(() => could(catalog, issued, question, reached))).toMatchObject({
        code: "ERR_AUTHZ_GRANTS_TIME",
        cause: { reason: "old" },
      });
      expect(refused(() => diverged(catalog, issued, reached))).toMatchObject({
        code: "ERR_AUTHZ_GRANTS_TIME",
        cause: { reason: "old" },
      });
    }
    expectTypeOf<DivergedOptions["maxAge"]>().toEqualTypeOf<Duration | undefined>();
    expectTypeOf<AssertGrantsOptions["maxAge"]>().toEqualTypeOf<Duration | undefined>();
    expectTypeOf<RolesOfOptions["maxAge"]>().toEqualTypeOf<Duration | undefined>();
  });

  it("takes 0, a whole number and absent", () => {
    for (const maxAge of [0, 900, undefined]) {
      const options =
        maxAge === undefined
          ? at(MONDAY - 1, { clockTolerance: 1 })
          : at(MONDAY - 1, { maxAge, clockTolerance: 1 });
      expect(() => could(catalog, issued, question, options)).not.toThrow();
    }
  });
});

describe("the bound engine", () => {
  it("passes the maximum age to the reads as the functions do", () => {
    const authz = defineAuthz(catalog);
    const options = at(BOUND, { maxAge: FIFTEEN_MINUTES });
    expect(refused(() => authz.could(issued, question, options))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "old" },
    });
    expect(refused(() => authz.diverged(issued, options))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "old" },
    });
    expect(refused(() => authz.rolesOf(issued, undefined, options))).toMatchObject({
      code: "ERR_AUTHZ_GRANTS_TIME",
      cause: { reason: "old" },
    });
    expect(
      authz.rolesOf(issued, { place: "/org=acme" }, at(BOUND - 1, { maxAge: FIFTEEN_MINUTES })),
    ).toEqual(["viewer"]);
  });
});
