import { describe, expect, it, vi } from "vitest";
import {
  type Permission,
  type Rule,
  read,
  defineCatalog,
  validateRule,
} from "../../src/z/index.ts";

const catalog = defineCatalog({
  permissions: ["r:abc", "r:jkl", "r:klj", "r:xyz", "t:abc"],
  implies: { "r:abc": ["r:jkl"], "r:jkl": ["r:xyz"], "r:klj": ["r:jkl"] },
  roles: {
    alpha: ["r:abc", "-r:xyz"],
    beta: ["r:klj"],
    both: ["alpha", "beta"],
    outer: ["both", "-r:jkl"],
    separate: ["r:xyz", "-alpha"],
    empty: [],
    ["__proto__"]: ["r:abc"],
  },
});
const assign = { subject: "h", kind: "assign", value: "r:abc" } as const;
const exclude = { subject: "u", kind: "exclude", value: "r:jkl" } as const;
const deny = { subject: "s", kind: "deny", value: "r:jkl" } as const;
const at = 10.25;

function check(rules: Rule[], place = "/"): boolean {
  return read(catalog).with({ subject: "u", rules, at }).can("r:xyz", place);
}

describe("rule decisions", () => {
  it("needs a surviving path and reports an original witness, never a synthetic grant", () => {
    const row = {
      ...assign,
      id: 17,
      get extra() {
        throw new Error("not evidence");
      },
    };
    const evidence = { subject: "u", rules: [row] };
    const decision = read(catalog).with(evidence).could("r:xyz");
    expect(decision.allowed).toBe(true);
    expect(decision.by).toBe(row);
    expect(decision.by?.id).toBe(17);
    expect(read(catalog).with({ subject: "u", rules: [] }).could("r:xyz")).toEqual({
      allowed: false,
    });
    const blocker = { ...deny, value: "*" };
    expect(
      read(catalog)
        .with({ subject: "u", rules: [row, blocker] })
        .could("r:xyz").by,
    ).toBe(blocker);
    expect(
      read(catalog)
        .with({ subject: "u", rules: [deny, row] })
        .could("r:xyz"),
    ).toEqual({
      allowed: false,
    });
  });

  it("retains the parent, direct shortcuts and independent starts", () => {
    const evidence = { subject: "u", rules: [assign, deny] };
    expect(read(catalog).with(evidence).can("r:abc")).toBe(true);
    expect(read(catalog).with(evidence).can("r:xyz")).toBe(false);
    const shortcut = defineCatalog({
      ...catalog,
      implies: { ...catalog.implies, "r:abc": ["r:jkl", "r:xyz"] },
    });
    expect(read(shortcut).with(evidence).can("r:xyz")).toBe(true);
    expect(check([deny, { ...assign, value: "*:xyz" }])).toBe(true);
    expect(check([deny, { ...assign, value: "r:*" }])).toBe(true);
  });

  it("applies a personal exclusion across contributions, not across narrower places", () => {
    const x = { ...exclude, place: "/p=1" } as const;
    const deep = { ...assign, place: "/p=1/f=2" } as const;
    expect(check([assign, x], "/p=10")).toBe(true);
    expect(check([assign, x], "/p=1")).toBe(false);
    expect(check([assign, x, deep], deep.place)).toBe(true);
    expect(check([deep, { ...x, kind: "deny" }], deep.place)).toBe(false);
    expect(check([assign, { ...x, subject: "h" }], "/p=1")).toBe(false);
    expect(check([assign, { ...x, subject: "s" }], "/p=1")).toBe(true);
  });

  it("never splices one role's prefix onto another's suffix", () => {
    const both = { ...assign, value: "both" };
    expect(check([both])).toBe(true);
    expect(check([both, { ...deny, value: "beta" }])).toBe(false);
    expect(check([{ ...assign, value: "outer" }])).toBe(false);
    expect(
      check([
        { ...assign, value: "separate" },
        { ...deny, value: "alpha" },
      ]),
    ).toBe(true);
    expect(check([{ ...assign, value: "__proto__" }])).toBe(true);
    expect(check([{ ...assign, value: "empty" }])).toBe(false);
  });

  it("visits a shared role independently when its parents have different cuts", () => {
    const shared = defineCatalog({
      permissions: ["r:abc", "r:jkl", "r:klj", "r:xyz"],
      implies: { "r:abc": ["r:jkl", "r:klj"], "r:jkl": ["r:xyz"], "r:klj": ["r:xyz"] },
      roles: { base: ["r:abc"], a: ["base", "-r:jkl"], b: ["base", "-r:klj"], both: ["a", "b"] },
    });
    const row = { ...assign, value: "both" };
    for (const value of ["r:jkl", "r:klj"]) {
      expect(
        read(shared)
          .with({ subject: "u", rules: [row, { ...deny, value }] })
          .can("r:xyz"),
      ).toBe(true);
    }
  });

  it("handles deep role and implication chains without expanding every path", () => {
    const permissions: Permission[] = [];
    const implies: Record<Permission, Permission[]> = {};
    const roles: Record<string, string[]> = {};
    for (let i = 0; i < 10_000; i++) {
      permissions.push(`r:p${i}`);
      if (i) implies[`r:p${i}`] = [`r:p${i - 1}`];
      roles[`a${i}`] = [i ? `a${i - 1}` : "r:p9999"];
    }
    const deep = defineCatalog({ permissions, implies, roles });
    expect(
      read(deep)
        .with({ subject: "u", rules: [{ ...assign, value: "a9999" }] })
        .can("r:p0"),
    ).toBe(true);
  });

  it("evaluates independent windows at one fractional instant", () => {
    expect(check([{ ...assign, notBefore: 10.5 }])).toBe(false);
    expect(
      check([
        { ...assign, expiresAt: at },
        { ...assign, notBefore: at },
      ]),
    ).toBe(true);
    expect(check([assign, { ...deny, expiresAt: at }])).toBe(true);
    expect(check([assign, { ...deny, notBefore: at }])).toBe(false);
    const clock = vi.spyOn(Date, "now").mockReturnValueOnce(10250).mockReturnValue(20250);
    try {
      expect(
        read(catalog)
          .with({ subject: "u", rules: [assign, { ...deny, notBefore: at, expiresAt: 20 }] })
          .can("r:xyz"),
      ).toBe(false);
      expect(clock).toHaveBeenCalledTimes(1);
    } finally {
      clock.mockRestore();
    }
  });

  it.each(["assign", "exclude", "deny"] as const)(
    "refuses an encountered missing role in %s",
    (kind) => {
      expect(() =>
        check([assign, { ...deny, value: "*" }, { ...assign, kind, value: "constructor" }]),
      ).toThrow(expect.objectContaining({ code: "ERR_AUTHZ_ROLE_INVALID" }));
    },
  );

  it("treats an undefined place as omission for validation, decisions and snapshots", () => {
    const auth = read(catalog);
    const rule = { ...assign, place: undefined };
    const grants = auth.issue({ subject: "u", rules: [rule] });

    expect(() => validateRule(catalog, rule)).not.toThrow();
    expect(check([rule], "/a=1")).toBe(true);
    expect(grants).toEqual(auth.issue({ subject: "u", rules: [assign] }));
  });

  it("reads the place first and leaves unrelated evidence alone", () => {
    expect(check([assign, { ...deny, value: "r:old" }])).toBe(true);
    expect(check([assign, { ...deny, value: "t:abc", expiresAt: Number.NaN }])).toBe(true);
    expect(check([assign, { ...deny, place: "/a=%61", value: "missing" }])).toBe(true);
    // @ts-expect-error a stored row must still have a text place
    expect(() => check([{ ...assign, place: null }])).toThrow(/place/);
    expect(() => check([{ ...assign, notBefore: Number.NaN }])).toThrow(/notBefore/);
    expect(() => check([{ ...assign, subject: "" }])).toThrow(/subject/);
    // @ts-expect-error not a rule
    expect(() => check([1])).toThrow(/rule/);
  });

  it("validates what will be written, even when it would be inactive or inert on read", () => {
    expect(() =>
      validateRule(catalog, { ...assign, notBefore: 20, custom: true }, { at }),
    ).not.toThrow();
    expect(() => validateRule(catalog, { ...assign, expiresAt: at }, { at })).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_RULE_ENDED" }),
    );
    expect(() => validateRule(catalog, { ...deny, value: "t:*" })).not.toThrow();
    expect(() => validateRule(catalog, { ...deny, value: "z:*" })).toThrow(/z:\*/);
    expect(() => validateRule(catalog, { ...deny, value: "-alpha" })).toThrow(/value/);
    expect(() => validateRule(catalog, { ...deny, value: "unknown" })).toThrow(/unknown/);
    expect(() => validateRule(catalog, { ...deny, place: "/a=%61" })).toThrow(/place/);
    // @ts-expect-error not a rule kind
    expect(() => validateRule(catalog, { ...assign, kind: "allow" })).toThrow(/kind/);
  });
});
