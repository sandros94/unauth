import { describe, expect, expectTypeOf, it, vi } from "vitest";
import {
  type Branch,
  type Decision,
  type Evidence,
  type Rule,
  defineCatalog,
  read,
} from "../../src/z/index.ts";

const catalog = defineCatalog({ permissions: ["r:abc", "r:xyz"] });
const assign = { subject: "team", kind: "assign", value: "r:abc", id: 1 } as const;
const deny = { subject: "sam", kind: "deny", value: "r:xyz", id: 2 } as const;
const links = [["sam", "team"]] as const;

describe("read", () => {
  it("keeps independent bindings and returns results in order, including duplicates", () => {
    const auth = read(catalog);
    const team: Branch<typeof assign> = { rules: [assign], links };
    const sam = auth.with({ subject: "sam", rules: [deny], branches: [team] });
    const other = auth.with({ subject: "other", rules: [], branches: [team] });
    const permissions = ["r:xyz", "r:abc", "r:xyz"] as const;

    const allowed = sam.can(permissions);
    const decisions = sam.could(permissions);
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
