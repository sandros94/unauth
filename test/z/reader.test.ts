import { describe, expect, expectTypeOf, it, vi } from "vitest";
import {
  type Branch,
  type Check,
  type Decision,
  type Evidence,
  type EvidenceQuery,
  type PreparedPlace,
  type Rule,
  type Time,
  defineCatalog,
  read,
  validateRule,
} from "../../src/z/index.ts";

const catalog = defineCatalog({ permissions: ["r:abc", "r:xyz"] });
const assign = { subject: "team", kind: "assign", value: "r:abc", id: 1 } as const;
const deny = { subject: "sam", kind: "deny", value: "r:xyz", id: 2 } as const;
const links = [["sam", "team"]] as const;

describe("read", () => {
  it("lets applications extend an evidence query without losing the question's result shape", () => {
    interface MenuQuery extends EvidenceQuery {
      subject: number;
      sessionId: string;
      target: PreparedPlace;
      at: Time;
    }

    const auth = read(catalog);
    const root = { subject: "sam", question: auth.related("r:abc") } satisfies EvidenceQuery;
    const menu = {
      subject: 42,
      sessionId: "s1",
      question: auth.related(["r:abc", "r:xyz"]),
      target: auth.place({ menu: "X" }),
      at: 1.5,
    } satisfies MenuQuery;
    const queries: readonly EvidenceQuery[] = [root, menu];
    expect(queries.map((query) => query.target?.key ?? "/")).toEqual(["/", "/menu=X"]);

    const access = auth.with({ subject: menu.subject, at: menu.at, rules: [assign] });
    const allowed = access.can(menu.question, menu.target);
    expectTypeOf(allowed).toEqualTypeOf<boolean[]>();
    expect(allowed).toEqual([true, false]);
  });

  it("keeps independent bindings and returns results in order, including duplicates", () => {
    const auth = read(catalog);
    const team: Branch<typeof assign> = { rules: [assign], links };
    const sam = auth.with({ subject: "sam", rules: [deny], branches: [team] });
    const other = auth.with({ subject: "other", rules: [], branches: [team] });
    const permissions = ["r:xyz", "r:abc", "r:xyz"] as const;

    const { can, could } = sam;
    expectTypeOf(can).toEqualTypeOf<Check<boolean>>();
    expectTypeOf(could).toEqualTypeOf<Check<Decision<typeof assign | typeof deny>>>();
    const allowed = can(permissions);
    const decisions = could(permissions);
    expectTypeOf(allowed).toEqualTypeOf<boolean[]>();
    expectTypeOf(decisions).toEqualTypeOf<Decision<typeof assign | typeof deny>[]>();
    expect(allowed).toEqual([false, true, false]);
    expect(decisions.map((decision) => decision.allowed)).toEqual(allowed);
    expect(decisions[0]?.by).toBe(deny);
    expect(decisions[1]?.by).toBe(assign);
    expect(decisions[2]?.by).toBe(deny);
    expect(other.can("r:abc")).toBe(false);
    expect(sam.can("r:abc")).toBe(true);
    expect(sam.could("r:xyz").by).toBe(deny);
  });

  it("reads safe integers as decimal subject strings without rewriting the deciding rule", () => {
    const auth = read(catalog);
    for (const [id, text] of [
      [42, "42"],
      [0, "0"],
      [-0, "0"],
      [Number.MIN_SAFE_INTEGER, "-9007199254740991"],
      [Number.MAX_SAFE_INTEGER, "9007199254740991"],
    ] as const) {
      const row = Object.freeze({ ...assign, subject: id });
      validateRule(catalog, row);
      const decision = auth.with({ subject: text, rules: [row], links: [] }).could("r:abc");
      expectTypeOf(decision.by).toEqualTypeOf<typeof row | undefined>();
      expect(decision.allowed).toBe(true);
      expect(decision.by).toBe(row);
      expect(decision.by?.subject).toBe(id);
      expect(
        auth.with({ subject: id, rules: [{ ...row, subject: text }], links: [] }).can("r:abc"),
      ).toBe(true);
    }
    const blocker = { ...deny, subject: 0 } as const;
    expect(auth.with({ subject: "0", rules: [blocker] }).could("r:xyz").by).toBe(blocker);
  });

  it("does not parse or trim subject strings", () => {
    const auth = read(catalog);
    for (const [subject, other] of [
      ["042", 42],
      ["42.0", 42],
      ["+42", 42],
      [" 42", 42],
      ["4.2e1", 42],
      ["-0", 0],
      ["9007199254740993", "9007199254740992"],
    ] as const) {
      const rules = [{ ...assign, subject }];
      expect(auth.with({ subject, rules, links: [] }).can("r:abc")).toBe(true);
      expect(auth.with({ subject: other, rules, links: [] }).can("r:abc")).toBe(false);
    }
  });

  it("matches personal and source exclusions on direct routes", () => {
    const auth = read(catalog);
    const row = { ...assign, subject: 7 };
    for (const subject of ["42", "7", "07"]) {
      const rules = [row, { ...assign, kind: "exclude", subject }] as const;
      expect(auth.with({ subject: 42, rules }).can("r:abc")).toBe(subject === "07");
    }
  });

  it("joins mixed link endpoints and cuts only the affected route across branches", () => {
    const auth = read(catalog);
    const question = auth.related(["r:abc", "r:xyz"]);
    const row = { ...assign, subject: 9 } as const;
    const via = [
      ["42", 7],
      ["7", "9"],
    ] as const;
    const direct = [42, 9] as const;
    const cut = { ...assign, subject: 7, kind: "exclude" } as const;
    const branch = { rules: [row], links: via };
    const evidence = { subject: 42, rules: [cut], branches: [branch] };
    expect(auth.with({ ...evidence, rules: [] }).can(question)).toEqual([true, false]);
    expect(auth.with(evidence).can(question)).toEqual([false, false]);
    const both = auth.with({ ...evidence, branches: [{ ...branch, links: [...via, direct] }] });
    expect(both.could(question)[0]?.by).toBe(row);
  });

  it("refuses invalid subjects wherever read, without coercing other input types", () => {
    const auth = read(catalog);
    const invalid = expect.objectContaining({
      code: "ERR_AUTHZ_MALFORMED",
      cause: { field: "subject" },
      status: 400,
    });
    for (const subject of [1.5, NaN, Infinity, -Infinity, 2 ** 53, -(2 ** 53), ""]) {
      const row = { ...assign, subject };
      expect(() => validateRule(catalog, row)).toThrow(invalid);
      expect(() => auth.with({ subject, rules: [] }).can("r:abc")).toThrow(invalid);
      expect(() => auth.with({ subject: "sam", rules: [row] }).could("r:abc")).toThrow(invalid);
      for (const pair of [
        [subject, "team"],
        ["sam", subject],
      ] as const) {
        expect(() =>
          auth.with({ subject: "sam", rules: [assign], links: [pair] }).can("r:abc"),
        ).toThrow(invalid);
      }
    }
    for (const subject of [true, null, 42n, { toString: () => "42" }]) {
      // @ts-expect-error only strings and numbers are subject inputs
      expect(() => auth.with({ subject, rules: [] }).can("r:abc")).toThrow(invalid);
    }
  });

  it("evaluates a batch at one place and instant, sampling again on the next call", () => {
    const rule = { ...assign, place: "/p=1", expiresAt: 2 } as const;
    const evidence = { subject: "sam", rules: [rule], links } satisfies Evidence;
    const clock = vi.spyOn(Date, "now").mockReturnValueOnce(1250).mockReturnValue(2000);
    try {
      const access = read(catalog).with(evidence);
      expect(access.can(["r:abc", "r:abc"], "/p=1")).toEqual([true, true]);
      expect(access.could("r:abc", "/p=1")).toEqual({ allowed: false });
      const fixed = read(catalog).with({ ...evidence, at: 1.25 });
      expect(fixed.can("r:abc")).toBe(false);
      expect(fixed.could(["r:abc"], "/p=1")[0]?.by).toBe(rule);
      expect(clock).toHaveBeenCalledTimes(2);
    } finally {
      clock.mockRestore();
    }
  });

  it("rereads changed links, branches and rules between calls", () => {
    const edges: [string, string][] = [["sam", "team"]];
    const branches: Branch[] = [{ rules: [assign], links: edges }];
    const rules: Rule[] = [];
    const access = read(catalog).with({ subject: "sam", rules, branches });

    expect(access.can(["r:abc", "r:xyz"])).toEqual([true, false]);
    edges.pop();
    expect(access.can(["r:abc", "r:xyz"])).toEqual([false, false]);
    branches.push({ rules: [assign] });
    expect(access.could("r:abc").by).toBe(assign);
    rules.push({ ...deny, value: "r:abc" });
    expect(access.can("r:abc")).toBe(false);
  });

  it("indexes the same links once per batch, not once per permission or binding", () => {
    let visits = 0;
    const pair = new Proxy(links[0], {
      get(target, key, receiver) {
        if (key === "0") visits++;
        return Reflect.get(target, key, receiver);
      },
    });
    const access = read(catalog).with({ subject: "sam", rules: [assign], links: [pair] });

    expect(access.can(["r:abc", "r:xyz", "r:abc"])).toEqual([true, false, true]);
    expect(visits).toBe(1);
    expect(access.could("r:abc").by).toBe(assign);
    expect(visits).toBe(2);
  });

  it("distinguishes no questions from a missing permission", () => {
    const access = read(catalog).with({ subject: "sam", rules: [assign] });
    expect(access.can([])).toEqual([]);
    expect(access.could([])).toEqual([]);
    const missing = expect.objectContaining({
      code: "ERR_AUTHZ_QUESTION_INVALID",
      cause: { reason: "missing" },
    });
    // @ts-expect-error a scalar call needs a permission
    expect(() => access.can()).toThrow(missing);
    const sparse = ["r:abc" as const];
    sparse.length = 2;
    expect(() => access.could(sparse)).toThrow(missing);
  });

  it("does not hide a later refusal behind an earlier result", () => {
    const access = read(catalog).with({ subject: "sam", rules: [assign, deny] });
    expect(() => access.can(["r:xyz", "r:unknown"])).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_PERMISSION_UNKNOWN" }),
    );
    expect(() => access.could(["r:abc", "r:*"])).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_QUESTION_INVALID" }),
    );
  });
});
