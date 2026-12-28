import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { indexOfCatalog } from "../../src/z/catalog.ts";
import {
  defineCatalog,
  type Branch,
  type Decision,
  type Evidence,
  type Grants,
  type MixedEvidence,
  type Rule,
  prepareCatalog,
  read,
  validateGrants,
} from "../../src/z/index.ts";

const A = "r:abc";
const B = "r:jkl";
const C = "r:xyz";
const X = "/a=1";
const Y = "/a=10";
const catalog = defineCatalog({
  permissions: [A, B, C],
  implies: { [A]: [B], [B]: [C] },
  roles: { writer: [A], paused: [] },
});
const auth = read(catalog);
const assign = { subject: 42, kind: "assign", value: "*" } as const;
const evidence = { subject: "42", rules: [assign] };

function transport(grants: Grants): Grants {
  const parsed: unknown = JSON.parse(JSON.stringify(grants));
  validateGrants(parsed);
  return parsed;
}

describe("grant snapshots", () => {
  it("writes subject strings without changing link indices or the subject binding", () => {
    const input = {
      subject: 42,
      links: [
        ["42", -0],
        ["0", -7],
        ["-7", "007"],
      ],
      rules: [{ ...assign, subject: "007" }],
    } as const;
    const grants = transport(auth.issue(input));

    expect(grants.s).toEqual(["007", "0", "-7"]);
    expect(grants.b[0]?.l).toEqual([
      [0, 2],
      [2, 3],
      [3, 1],
    ]);
    expect(auth.with({ subject: "42", grants }).can(A)).toBe(true);
    const earlier = transport({ ...grants, s: ["007", 0, -7] });
    expect(auth.with({ subject: 42, grants: earlier }).can(A)).toBe(true);
  });

  it("reads independently specified layers, subject positions and fractional windows", () => {
    const grants = transport({
      v: 1,
      s: ["desk"],
      k: [A, B, C],
      b: [
        {
          r: {
            "/": [
              [0, 0, 1],
              [1, 2, 0, 4.5, 3.25],
            ],
          },
          l: [[0, 1]],
        },
        { r: { [X]: [[2, 1, 1, 2.5]] }, b: [0] },
      ],
      c: [[[2], X]],
    });

    const check = (at: number) => auth.with({ subject: "sam", grants, at }).can(C, X);
    expect([2, 2.5, 3.25, 4.5].map(check)).toEqual([false, true, false, true]);
    expect(auth.with({ subject: "sam", grants }).can(C, Y)).toBeUndefined();
  });

  it("keeps exact questions separate from lookups, denials and missing evidence", () => {
    const question = auth.related([B, C]);
    const grants = transport(
      auth.issue(
        { ...evidence, rules: [assign, { ...assign, kind: "deny", value: C }] },
        question.input,
      ),
    );
    const access = auth.with({ subject: 42, grants });
    expectTypeOf(access.can(A)).toEqualTypeOf<boolean | undefined>();
    expectTypeOf(access.can([A])).toEqualTypeOf<(boolean | undefined)[]>();
    expectTypeOf(access.could(B)?.by).toEqualTypeOf<Rule | undefined>();
    expect(access.can(A)).toBeUndefined();
    expect(access.could(A)).toBeUndefined();
    expect(access.can(question)).toEqual([true, false]);
    expect(access.can(auth.related([C, A, B, C]))).toEqual([false, undefined, true, false]);
    expect(access.could(C)).toMatchObject({ allowed: false, by: { kind: "deny", value: C } });
    expect(access.can([])).toEqual([]);
    expect(() => access.can("r:unknown")).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_PERMISSION_UNKNOWN" }),
    );
    expect(auth.with({ subject: 42, grants: auth.issue(evidence, []) }).can(A)).toBeUndefined();
    expect(
      auth.with({ subject: 42, grants: auth.issue({ subject: 42, rules: [] }, A) }).can(A),
    ).toBe(false);
  });

  it("pairs each exact target or subtree with its own permissions", () => {
    const grants = transport(
      auth.issue(evidence, [
        { permissions: [B, C], target: X },
        { permissions: A, subtree: Y },
        { permissions: C, target: "/" },
      ]),
    );
    const access = auth.with({ subject: 42, grants });
    expect(access.can([A, B, C])).toEqual([undefined, undefined, true]);
    expect(access.can([A, B, C], auth.place(X))).toEqual([undefined, true, true]);
    expect(access.can([A, B, C], `${X}/b=2`)).toEqual([undefined, undefined, undefined]);
    expect(access.can([A, B, C], Y)).toEqual([true, undefined, undefined]);
    expect(access.can([A, B, C], `${Y}/b=2`)).toEqual([true, undefined, undefined]);
    expect(access.can(A, "/a=100")).toBeUndefined();
    expect(() => access.can(A, "/a=")).toThrow(/place/);
  });

  it("freezes supplied facts, not the current role, vocabulary or clock", () => {
    const rules: Rule[] = [
      { ...assign, value: "writer", expiresAt: 4.25 },
      { ...assign, value: "*", notBefore: 10.5 },
      { ...assign, kind: "deny", value: "paused" },
    ];
    const grants = transport(auth.issue({ ...evidence, rules, at: 8 }));
    rules.splice(0);
    const next = read(
      defineCatalog({ permissions: [A, B, C, "r:new"], roles: { writer: [C], paused: [A] } }),
    );
    expect(auth.with({ subject: 42, grants, at: 4 }).can(A)).toBe(true);
    expect(next.with({ subject: 42, grants, at: 4 }).can([A, C])).toEqual([false, true]);
    expect(auth.with({ subject: 42, grants, at: 4.25 }).can(C)).toBe(false);
    expect(next.with({ subject: 42, grants, at: 10.5 }).can([A, "r:new"])).toEqual([false, true]);
    const named = transport(auth.issue(evidence, catalog.permissions));
    expect(next.with({ subject: 42, grants: named }).can("r:new")).toBeUndefined();
    const deleted = read(defineCatalog({ permissions: [A, B, C] }));
    expect(() => deleted.with({ subject: 42, grants }).can(C)).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_ROLE_INVALID" }),
    );
  });

  it("pairs a catalog projection with the rules selected for its question", () => {
    const question = auth.related(C);
    const projected = read(prepareCatalog(question.catalog));
    const rules = [
      assign,
      { ...assign, kind: "deny", value: "paused", place: X, expiresAt: 1 },
    ] as const;
    const grants = auth.issue({ ...evidence, rules }, C);
    const binding = { subject: 42, at: 2 };

    for (const input of [
      { ...binding, rules },
      { ...binding, grants },
    ]) {
      expect(auth.with(input).can(C, X)).toBe(true);
      expect(projected.with(input).can(C, Y)).toBe(true);
      expect(() => projected.with(input).can(C, X)).toThrow(
        expect.objectContaining({ code: "ERR_AUTHZ_ROLE_INVALID" }),
      );
    }

    const selected = rules.filter((row) => question.values.includes(row.value));
    const snapshot = auth.issue({ ...evidence, rules: selected }, C);
    expect(projected.with({ ...binding, grants: snapshot }).can(C, X)).toBe(true);
  });

  it("does not filter by the catalog, time or declared coverage when issuing", () => {
    const grants = transport(
      auth.issue(
        {
          subject: 42,
          rules: [
            { ...assign, value: "r:new", place: X },
            { ...assign, value: A, place: Y },
          ],
        },
        [{ permissions: C, target: X }],
      ),
    );
    const next = read(defineCatalog({ permissions: [C, "r:new"], implies: { "r:new": [C] } }));
    expect(next.with({ subject: 42, grants }).can(C, X)).toBe(true);
    expect(JSON.stringify(grants)).toContain(Y);
  });

  it("preserves links, independent branches, outer restrictions and original assignment depth", () => {
    const team = { ...assign, subject: "staff", value: "writer" } as const;
    const rules = [
      team,
      { ...team, subject: "desk", kind: "exclude", value: B, place: X },
    ] as const;
    const links = [
      [42, "desk"],
      ["desk", "staff"],
      ["staff", 42],
    ] as const;
    const branch = { rules, links };
    const base = {
      subject: "42",
      rules: [],
      branches: [branch, { rules: [team], links: [] }],
    } as const;
    function check(input: Evidence, target: string = X) {
      return auth.with({ subject: 42, grants: transport(auth.issue(input)) }).can(C, target);
    }
    expect(check(base)).toBe(false);
    expect(check({ ...base, branches: [branch, { rules: [team] }] })).toBe(true);
    expect(
      check({ ...base, branches: [{ rules, links: [...links, [42, "staff"], ["42", "staff"]] }] }),
    ).toBe(true);
    const narrower = { ...team, place: `${X}/b=2` } as const;
    const restored = { ...base, branches: [{ rules: [...rules, narrower], links }] };
    expect(check(restored)).toBe(false);
    expect(check(restored, narrower.place)).toBe(true);
    const support = { rules: [team], links: [[42, "staff"]] } as const;
    const deny = { ...assign, kind: "deny", value: B } as const;
    const siblings = [{ rules: [deny], branches: [support] }, support];
    expect(check({ ...base, branches: siblings })).toBe(true);
    expect(check({ ...base, rules: [deny], branches: siblings })).toBe(false);
  });

  it("transports model fields only and explains with a reconstructed rule", () => {
    const rule = {
      ...assign,
      subject: "ops",
      value: "writer",
      place: X,
      expiresAt: 10,
      notBefore: 0,
      get privateNote(): never {
        throw Error("read metadata");
      },
    } as const;
    const grants = transport(auth.issue({ ...evidence, rules: [rule] }));
    const access = auth.with({ subject: 42, grants, at: 1 });
    expect(access.could(C, X)).toEqual({
      allowed: true,
      by: {
        kind: "assign",
        subject: "ops",
        value: "writer",
        place: X,
        notBefore: 0,
        expiresAt: 10,
      },
    });
    expect(JSON.stringify(grants)).not.toContain('"42"');
  });

  it("checks grant validity separately from rule time and samples one instant for a batch", () => {
    const grants = { ...auth.issue(evidence), iat: 25, nbf: 10, exp: 11 };
    const access = auth.with({ subject: 42, grants });
    const clock = vi.spyOn(Date, "now").mockReturnValueOnce(10000).mockReturnValue(11000);
    try {
      expect(access.can([A, B, C])).toEqual([true, true, true]);
      expect(clock).toHaveBeenCalledTimes(1);
    } finally {
      clock.mockRestore();
    }
    for (const at of [9.99, 11])
      expect(() => auth.with({ subject: 42, grants, at }).can(A)).toThrow(
        expect.objectContaining({ code: "ERR_AUTHZ_GRANTS_INACTIVE", status: 400 }),
      );
  });

  it("indexes shared branches without expanding paths or nesting JSON", () => {
    let branch: Branch = { rules: [assign] };
    for (let n = 0; n < 10000; n++) branch = { rules: [], branches: [branch, branch] };
    const grants = transport(auth.issue({ subject: 42, ...branch }));
    expect(grants.b).toHaveLength(10001);
    expect(auth.with({ subject: 42, grants }).can(A)).toBe(true);
  });

  it("validates uncovered questions without walking their implication paths", () => {
    const access = auth.with({ subject: 42, grants: auth.issue(evidence, A) });
    const question = auth.related(C);
    const parents = vi.spyOn(indexOfCatalog(catalog).parents, "get");
    try {
      expect(access.can(C)).toBeUndefined();
      expect(access.could(question)).toBeUndefined();
      expect(() => access.can("r:unknown")).toThrow(/r:unknown/);
      expect(() => access.can(C, "/a=")).toThrow(/place/);
      expect(parents).not.toHaveBeenCalled();
    } finally {
      parents.mockRestore();
    }
  });

  it("does not unpack a sibling place or a snapshot outside coverage", () => {
    const snapshot = auth.issue(evidence, A);
    const grants = {
      ...snapshot,
      b: [
        {
          r: {
            get [X](): never {
              throw Error("read sibling");
            },
            "/": [[0, 0, 0]],
          },
        },
      ],
    } as const;
    const access = auth.with({ subject: 42, grants });
    expect(access.can(A, Y)).toBe(true);
    expect(access.can(C, X)).toBeUndefined();
    expect(() => validateGrants(grants)).toThrow(/read sibling/);
  });

  it("keeps grant restrictions local and enclosing restrictions common", () => {
    const deny = { ...assign, kind: "deny", value: C } as const;
    const tenant = { grants: transport(auth.issue({ ...evidence, rules: [assign, deny] })) };
    const live = { ...assign, value: A, id: "support" };
    const support = { rules: [live] };
    const root = { subject: 42, rules: [], branches: [tenant, support] } satisfies MixedEvidence;
    const access = auth.with(root);
    expectTypeOf(access.can(C)).toEqualTypeOf<boolean | undefined>();
    expectTypeOf(access.could([A, C])).toEqualTypeOf<(Decision | undefined)[]>();
    expect(access.could(C)?.by).toBe(live);
    expect(auth.with({ ...root, branches: [tenant] }).could(C)).toEqual({ allowed: false });
    expect(auth.with({ ...root, rules: [deny] }).could(C)?.by).toBe(deny);
    expect(auth.with({ ...root, branches: [support, tenant] }).can(C)).toBe(true);
    // @ts-expect-error a snapshot must not be reissued without its bounds
    expect(() => auth.issue(root)).toThrow(/grants/);
  });

  it("applies outer cuts to original routes in shared, nested snapshots", () => {
    const team = { ...assign, subject: "staff", value: A, place: X } as const;
    const cut = { ...team, subject: "desk", kind: "exclude", value: B } as const;
    const grants = transport(
      auth.issue({
        subject: 42,
        rules: [],
        branches: [
          {
            rules: [team],
            links: [
              [42, "desk"],
              ["desk", "staff"],
            ],
          },
        ],
      }),
    );
    const blocked = { rules: [cut], branches: [{ grants }] };
    const root = { subject: "42", rules: [], branches: [blocked] };
    expect(auth.with(root).can(C, X)).toBe(false);
    const shared = { ...root, branches: [blocked, { grants }] };
    expect(auth.with(shared).could(C, X)).toEqual({ allowed: true, by: team });
    expect(auth.with({ ...shared, rules: [cut] }).can(C, X)).toBe(false);
    expect(auth.with({ ...shared, rules: [{ ...cut, place: "/" }] }).can(C, X)).toBe(true);
  });

  it("requires every branch to cover each question even if a sibling or parent decides it", () => {
    const first = { grants: auth.issue(evidence, [A, B]) };
    const second = { grants: auth.issue(evidence, [{ permissions: [B, C], target: X }]) };
    const input: MixedEvidence = {
      subject: 42,
      rules: [assign],
      branches: [first, { rules: [], branches: [second] }],
    };
    const access = auth.with(input);
    const q = auth.related([B, A, C, B]);
    expectTypeOf(access.can(q)).toEqualTypeOf<(boolean | undefined)[]>();
    expect(access.can(q, auth.place(X))).toEqual([true, undefined, undefined, true]);
    expect(access.can(q, Y)).toEqual([undefined, undefined, undefined, undefined]);
    expect(access.could(A, X)).toBeUndefined();
    input.rules = [{ ...assign, kind: "deny" }];
    expect(access.can(q, X)).toEqual([false, undefined, undefined, false]);
  });

  it("does not hide refusals behind an uncovered sibling or a local decision", () => {
    const missing = { grants: auth.issue(evidence, []) };
    const inactive = { grants: { ...auth.issue(evidence), exp: 12 } };
    const deleted = {
      grants: auth.issue({ ...evidence, rules: [{ ...assign, value: "writer" }] }),
    };
    const next = read(defineCatalog({ permissions: [A] }));
    for (const branches of [
      [missing, inactive],
      [inactive, missing],
    ]) {
      expect(() => auth.with({ ...evidence, branches, at: 12 }).can(A)).toThrow(
        expect.objectContaining({ code: "ERR_AUTHZ_GRANTS_INACTIVE" }),
      );
    }
    expect(() => next.with({ ...evidence, branches: [missing, deleted] }).can(A)).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_ROLE_INVALID" }),
    );
  });

  it("opens each shared grant once per call, never across places or instants", () => {
    const source = auth.issue({ ...evidence, rules: [{ ...assign, expiresAt: 12 }] });
    const rows = vi.fn(() => source.b[0]!.r);
    const grants = {
      ...source,
      b: [
        {
          get r() {
            return rows();
          },
        },
      ],
    };
    const input = { subject: 42, rules: [], at: 11, branches: [{ grants }, { grants }] };
    const access = auth.with(input);
    expect(access.can([A, B, C])).toEqual([true, true, true]);
    const first = rows.mock.calls.length;
    expect(first).toBeGreaterThan(0);
    input.at = 12;
    input.branches.pop();
    expect(access.can(C, X)).toBe(false);
    expect(rows).toHaveBeenCalledTimes(first * 2);
  });

  it("refuses ambiguous combinations instead of dropping restrictions", () => {
    const grants = auth.issue(evidence);
    const mixed = { ...evidence, grants };
    // @ts-expect-error a snapshot is not another list of rules
    expect(() => auth.with(mixed).can(A)).toThrow(/grants/);
    // @ts-expect-error only the outer question may bind the subject
    expect(() => auth.with({ ...evidence, branches: [{ subject: 7, grants }] }).can(A)).toThrow(
      /subject/,
    );
    // @ts-expect-error only the outer question may set the clock
    expect(() => auth.with({ ...evidence, branches: [{ at: 2, grants }] }).can(A)).toThrow(/at/);
    // @ts-expect-error grants carry their own contributing routes
    expect(() => auth.with({ ...evidence, branches: [{ grants, links: [] }] }).can(A)).toThrow(
      /grants/,
    );
    // @ts-expect-error a nested grant must not disappear behind a local rule list
    expect(() => auth.with({ ...evidence, branches: [{ rules: [], grants }] }).can(A)).toThrow(
      /grants/,
    );
  });

  it("refuses malformed wire data and invalid references, not a negative answer", () => {
    const data = auth.issue(evidence);
    const bad = expect.objectContaining({ code: "ERR_AUTHZ_MALFORMED", status: 400 });
    for (const patch of [
      { v: 2 },
      { b: [] },
      { s: [null] },
      { k: ["*:*"], b: [{ r: {} }] },
      { iat: Infinity },
      { exp: null },
      { nbf: NaN },
      { c: null },
      { c: [[[0]]] },
      { c: [[[-1]]] },
      { c: [[[0], X, 0]] },
      { c: [[[0], null]] },
      { b: [{ r: {}, b: [0] }] },
      { b: [{ r: {} }, { r: {} }] },
      { b: [{ r: {}, l: [[0, 1]] }] },
      ...[
        [0],
        [0, 9, 0],
        [0, 0, -1],
        [0, 0, 1],
        [9, 0, 0],
        [0, 0, 0, null],
        [0, 0, 0, null, null],
        [0, 0, 0, 0, 0, 0],
      ].map((row) => ({ b: [{ r: { "/": [row] } }] })),
    ]) {
      const grants = { ...data, ...patch };
      expect(() => validateGrants(grants)).toThrow(bad);
      // @ts-expect-error malformed payloads can arrive from JavaScript
      expect(() => auth.with({ subject: 42, grants }).can(A)).toThrow(bad);
    }
    const away = { ...data, b: [{ r: { [X]: [[9, 0, 0]] } }] } as const;
    expect(() => validateGrants(away)).toThrow(bad);
    expect(auth.with({ subject: 42, grants: away }).can(A, Y)).toBe(false);
  });

  it("refuses invalid evidence even if it would not answer the declared question", () => {
    const cycle: Evidence = { subject: 42, rules: [], branches: [] };
    const child = { rules: [], branches: [{ rules: [] }] };
    child.branches.push(child);
    cycle.branches = [child];
    expect(() => auth.issue(cycle)).toThrow(/branches/);
    expect(() => auth.issue({ ...evidence, rules: [{ ...assign, value: "deleted" }] }, [])).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_ROLE_INVALID" }),
    );
    expect(() => auth.issue({ ...evidence, rules: [{ ...assign, expiresAt: NaN }] })).toThrow(
      /expiresAt/,
    );
    expect(() => auth.issue(evidence, "r:unknown")).toThrow(/r:unknown/);
    expect(() => auth.issue(evidence, "r:*")).toThrow(/wildcard/);
    expect(() => auth.issue(evidence, [{ permissions: A, target: "/a=" }])).toThrow(/place/);
    // @ts-expect-error a lookup list is not a permission request
    expect(() => auth.issue(evidence, auth.related(B).values)).toThrow(/wildcard/);
  });
});
