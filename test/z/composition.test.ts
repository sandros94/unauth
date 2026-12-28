import { describe, expect, it, vi } from "vitest";
import { indexOfCatalog } from "../../src/z/catalog.ts";
import {
  type Branch,
  read,
  defineCatalog,
  prepareCatalog,
  related,
  type Rule,
  type Evidence,
} from "../../src/z/index.ts";

const catalog = defineCatalog({
  permissions: ["r:abc", "r:jkl", "r:klj", "r:xyz", "event:edit"],
  implies: { "r:abc": ["r:jkl", "r:klj"], "r:jkl": ["r:xyz"], "r:klj": ["r:xyz"] },
  roles: { left: ["r:abc", "-r:klj"], right: ["r:abc", "-r:jkl"], editor: ["event:edit"] },
});
const via = [
  ["Sam", "Middle"],
  ["Middle", "Origin"],
] as const;
const direct = [["Sam", "Origin"]] as const;
const offer = { kind: "assign", subject: "Origin", value: "left" } as const;
const exclude = { kind: "exclude", subject: "Middle", value: "r:jkl" } as const;
const deny = { ...exclude, kind: "deny" } as const;
const event = "/company=a/event=1";
const personal = { kind: "assign", subject: "Lee", value: "editor", place: "/company=a" } as const;
const team = { ...personal, subject: "Team", place: event } as const;
const pause = {
  kind: "deny",
  subject: "Suspended",
  value: "event:edit",
  place: "/company=a",
} as const;
const tenant = { rules: [personal, team, pause] };
const support = { rules: [{ ...personal, subject: "Support", id: 7 } as const] };

describe("can", () => {
  it("keeps independent routes to the same assignment, but does not infer a direct route", () => {
    const rules = [offer, exclude];
    const sam = { subject: "Sam", rules, links: via };
    const both = { ...sam, links: [...via, ...direct] };

    expect(read(catalog).with(sam).can("r:xyz")).toBe(false);
    expect(read(catalog).with(sam).can("r:abc")).toBe(true);
    expect(read(catalog).with(both).can("r:xyz")).toBe(true);
    expect(
      read(catalog)
        .with({ ...both, rules: [offer, deny] })
        .can("r:xyz"),
    ).toBe(false);
    expect(
      read(catalog)
        .with({ ...sam, rules: [offer], links: [] })
        .can("r:xyz"),
    ).toBe(false);
    expect(read(catalog).with({ subject: "Sam", rules }).can("r:xyz")).toBe(true);
  });

  it("does not mix cuts from opposite arms at a shared source", () => {
    const links = [...via, ["Sam", "Other"], ["Other", "Origin"]] as const;
    const other = { ...exclude, subject: "Other", value: "r:klj" };
    const evidence = { subject: "Sam", links, rules: [exclude, other, offer] };
    const projected = prepareCatalog(JSON.parse(JSON.stringify(related(catalog, "r:xyz").catalog)));

    for (const vocabulary of [catalog, projected]) {
      expect(read(vocabulary).with(evidence).can("r:xyz")).toBe(true);
      expect(
        read(vocabulary)
          .with({ ...evidence, links: links.toReversed() })
          .can("r:xyz"),
      ).toBe(true);
      expect(
        read(vocabulary)
          .with({ ...evidence, rules: [exclude, other, offer, { ...exclude, subject: "Sam" }] })
          .can("r:xyz"),
      ).toBe(false);
    }
  });

  it("does not join parts of different routes to make a surviving path", () => {
    const chain = defineCatalog({
      permissions: ["r:abc", "r:jkl", "r:klj", "r:xyz"],
      implies: { "r:abc": ["r:jkl"], "r:jkl": ["r:klj"], "r:klj": ["r:xyz"] },
    });
    const links = [...via, ["Sam", "Other"], ["Other", "Origin"]] as const;
    const rules = [
      { ...offer, value: "r:abc" },
      exclude,
      { ...exclude, subject: "Other", value: "r:klj" },
    ];

    expect(read(chain).with({ subject: "Sam", links, rules }).can("r:xyz")).toBe(false);
  });

  it("uses the original assignment depth even through an enclosing exclusion", () => {
    const narrow = { ...offer, place: event } as const;
    const rules = [{ ...exclude, place: "/company=a" } as const];
    const wide = { subject: "Sam", rules, branches: [{ rules: [offer], links: via }] };
    const restored = { ...wide, branches: [{ rules: [offer, narrow], links: via }] };

    expect(read(catalog).with(wide).can("r:xyz", event)).toBe(false);
    expect(read(catalog).with(restored).could("r:xyz", event).by).toBe(narrow);
    expect(
      read(catalog)
        .with({ ...restored, rules: [deny] })
        .can("r:xyz", event),
    ).toBe(false);
  });

  it("allows finite routes through cycles without inventing support or bypassing cuts", () => {
    const links = [
      ...via,
      ...via,
      ["Origin", "Middle"],
      ["Middle", "Sam"],
      ["Sam", "Sam"],
    ] as const;
    const sam = { subject: "Sam", links };

    expect(
      read(catalog)
        .with({ ...sam, rules: [] })
        .can("r:xyz"),
    ).toBe(false);
    expect(
      read(catalog)
        .with({ ...sam, rules: [offer] })
        .can("r:xyz"),
    ).toBe(true);
    expect(
      read(catalog)
        .with({ ...sam, rules: [offer, exclude] })
        .can("r:xyz"),
    ).toBe(false);
    expect(
      read(catalog)
        .with({
          ...sam,
          rules: [offer],
          links: [
            ["Middle", "Origin"],
            ["Origin", "Middle"],
          ],
        })
        .can("r:xyz"),
    ).toBe(false);
  });

  it("keeps a tenant pause binding without giving the tenant control over Support", () => {
    const lee = { subject: "Lee", rules: [], branches: [tenant] };
    const dual = { ...lee, branches: [tenant, support] };
    const stop = { ...pause, subject: "Lee", place: event } as const;

    expect(read(catalog).with(lee).can("event:edit", event)).toBe(false);
    expect(read(catalog).with(dual).could("event:edit", event).by).toBe(support.rules[0]);
    expect(
      read(catalog)
        .with({ ...dual, rules: [stop] })
        .can("event:edit", event),
    ).toBe(false);
    expect(
      read(catalog)
        .with({ ...dual, branches: [support, tenant] })
        .can("event:edit", event),
    ).toBe(true);
    expect(
      read(catalog)
        .with({ ...lee, branches: [{ rules: [personal, team] }] })
        .can("event:edit", event),
    ).toBe(true);
  });

  it("binds each use of a shared branch to its own enclosing restrictions", () => {
    const inner = { rules: [offer], links: via };
    const stopped = { rules: [deny], branches: [inner] };
    const open = { rules: [], branches: [inner] };
    const sam = { subject: "Sam", rules: [], branches: [stopped, open] };

    expect(read(catalog).with(sam).can("r:xyz")).toBe(true);
    expect(
      read(catalog)
        .with({ ...sam, branches: [stopped] })
        .can("r:xyz"),
    ).toBe(false);
    expect(
      read(catalog)
        .with({ ...sam, rules: [exclude] })
        .can("r:xyz"),
    ).toBe(false);
  });

  it("handles deep links and nested branches without recursive calls", () => {
    const links: [string, string][] = [];
    for (let i = 0; i < 10000; i++) links.push([String(i), String(i + 1)]);
    let input: Branch = { rules: [{ ...offer, subject: "10000" }], links };
    for (let i = 0; i < 10000; i++) input = { rules: [], branches: [input] };

    expect(
      read(catalog)
        .with({ subject: "0", rules: [], branches: [input] })
        .can("r:xyz"),
    ).toBe(true);
  });

  it("skips shared subtrees with no candidate assignments after checking their evidence", () => {
    let shared: Branch = { rules: [deny, personal] };
    for (let i = 0; i < 6; i++) {
      shared = {
        rules: [],
        branches: ["a", "b"].map((prefix) => ({
          rules: [{ ...exclude, subject: `${prefix}${i}` }],
          branches: [shared],
        })),
      };
    }

    const auth = read(catalog);
    const question = auth.related("r:xyz");
    const input = { subject: "Sam", rules: [], branches: [shared] };
    const lookups = vi.spyOn(indexOfCatalog(catalog).parents, "get");
    try {
      expect(auth.with(input).can(question)).toBe(false);
      expect(lookups.mock.calls.length).toBeLessThan(10);
    } finally {
      lookups.mockRestore();
    }

    expect(auth.with(input).can("event:edit", event)).toBe(true);
    const missing = { rules: [{ ...deny, value: "missing" }] };
    expect(() => auth.with({ ...input, branches: [shared, missing] }).can(question)).toThrow(
      expect.objectContaining({ code: "ERR_AUTHZ_ROLE_INVALID" }),
    );
  });

  it("reuses the same shared branch under equivalent cuts", () => {
    let lookups = 0;
    const row = {
      ...offer,
      get value() {
        lookups++;
        return "left";
      },
    };
    let input: Branch = { rules: [row] };
    for (let i = 0; i < 10; i++) {
      input = {
        rules: [],
        branches: [
          { rules: [deny], branches: [input] },
          { rules: [deny], branches: [input] },
        ],
      };
    }

    expect(
      read(catalog)
        .with({ subject: "Sam", rules: [], branches: [input] })
        .can("r:xyz"),
    ).toBe(false);
    expect(lookups).toBeLessThan(10);
  });

  it("reuses a shared source without pooling the exclusions on different routes", () => {
    const links: [string, string][] = [];
    for (let i = 0; i < 10; i++) {
      links.push([String(i), `a${i}`], [String(i), `b${i}`]);
      links.push([`a${i}`, String(i + 1)], [`b${i}`, String(i + 1)]);
    }
    let lookups = 0;
    const last = {
      ...offer,
      subject: "10",
      get value() {
        lookups++;
        return "left";
      },
    };
    const rules = [last, { ...exclude, subject: "a0" }, { ...exclude, subject: "b0" }];
    const evidence = { subject: "0", rules, links };

    expect(read(catalog).with(evidence).can("r:xyz")).toBe(false);
    expect(lookups).toBeLessThan(10);
    links.push(["0", "10"]);
    expect(read(catalog).with(evidence).could("r:xyz").by).toBe(last);
  });

  it("keeps a shared assignment when only one enclosing exclusion reaches its depth", () => {
    const row = { ...offer, place: event } as const;
    const shared = { rules: [row], links: via };
    const broad = { rules: [exclude], branches: [shared] };
    const narrow = { rules: [{ ...exclude, place: event } as const], branches: [shared] };
    const sam = { subject: "Sam", rules: [] };
    for (const branches of [
      [broad, narrow],
      [narrow, broad],
    ]) {
      expect(
        read(catalog)
          .with({ ...sam, branches })
          .could("r:xyz", event).by,
      ).toBe(row);
    }
    expect(
      read(catalog)
        .with({ ...sam, branches: [narrow] })
        .can("r:xyz", event),
    ).toBe(false);
  });

  it("keeps links with the assignments they describe", () => {
    const first = { rules: [offer], links: [["Middle", "Origin"]] as const };
    const second = { rules: [], links: [["Sam", "Middle"]] as const };
    const sam = { subject: "Sam", rules: [], branches: [first, second] };

    expect(read(catalog).with(sam).can("r:xyz")).toBe(false);
    expect(
      read(catalog)
        .with({ ...sam, branches: [{ ...first, links: via }] })
        .can("r:xyz"),
    ).toBe(true);
  });

  it("uses a single instant across branches and checks restrictions without assignments", () => {
    const clock = vi.spyOn(Date, "now").mockReturnValueOnce(1250).mockReturnValue(2000);
    try {
      const timed = { ...pause, notBefore: 1.25, expiresAt: 2 };
      const lee = { subject: "Lee", rules: [timed], branches: [support] };
      expect(read(catalog).with(lee).can("event:edit", event)).toBe(false);
      expect(
        read(catalog)
          .with({ ...lee, at: 2 })
          .can("event:edit", event),
      ).toBe(true);
      expect(clock).toHaveBeenCalledTimes(1);
    } finally {
      clock.mockRestore();
    }
  });
});

describe("could", () => {
  it("reports only a whole-policy direct deny as the deciding restriction", () => {
    const lee = { subject: "Lee", rules: [], branches: [tenant] };
    expect(read(catalog).with(lee).could("event:edit", event)).toEqual({ allowed: false });
    expect(
      read(catalog)
        .with({ ...lee, rules: [pause] })
        .could("event:edit", event).by,
    ).toBe(pause);
    const roster = { subject: "Lee", rules: [pause], links: [], branches: [support] };
    expect(read(catalog).with(roster).could("event:edit", event)).toEqual({
      allowed: false,
      by: pause,
    });
    const result = read(catalog)
      .with({ ...lee, branches: [support] })
      .could("event:edit", event);
    expect(result.by?.id).toBe(7);
  });

  it("retains application fields when branches have different rule shapes", () => {
    const result = read(catalog)
      .with({
        subject: "Lee",
        rules: [],
        branches: [
          { rules: [{ ...pause, id: 1 }] },
          { rules: [{ ...personal, id: 2, note: "direct" }] },
        ],
      })
      .could("event:edit", event);
    const id: number | undefined = result.by?.id;
    expect(id).toBe(2);
    expect(result.by?.kind === "assign" && result.by.note).toBe("direct");
  });

  it("does not let a successful sibling or common denial hide a required refusal", () => {
    const bad = { rules: [{ ...pause, value: "missing" }] };
    for (const rules of [[], [pause]]) {
      const evidence = { subject: "Lee", rules, branches: [support, bad] };
      expect(() => read(catalog).with(evidence).could("event:edit", event)).toThrow(
        expect.objectContaining({ code: "ERR_AUTHZ_ROLE_INVALID", cause: { name: "missing" } }),
      );
    }
  });

  it("refuses malformed topology and nested overrides", () => {
    const cycle: { rules: Rule[]; branches: unknown[] } = { rules: [], branches: [] };
    cycle.branches.push(cycle);
    for (const [extra, field] of [
      [{ branches: null }, "branches"],
      [{ branches: [null] }, "branches"],
      [{ branches: [cycle] }, "branches"],
      [{ branches: [{}] }, "rules"],
      [{ branches: [{ ...tenant, subject: "other" }] }, "subject"],
      [{ branches: [{ ...tenant, at: 0 }] }, "at"],
      [{ links: null }, "links"],
      [{ links: [["Lee"]] }, "links"],
      [{ links: [["Lee", "", 1]] }, "links"],
      [{ links: [["Lee", ""]] }, "subject"],
    ] as const) {
      const evidence = {
        subject: "Lee",
        rules: [personal],
        ...extra,
      } as unknown as Evidence;
      expect(() => read(catalog).with(evidence).could("event:edit", event)).toThrow(
        expect.objectContaining({ code: "ERR_AUTHZ_MALFORMED", cause: { field }, status: 400 }),
      );
    }
  });
});
