import { defineCatalog, read, type Permission, type Rule } from "unauth/z";
import { describe, expect, it } from "vitest";

import { askInSql } from "./ask.ts";
import { rebuildPaths } from "./paths.ts";
import { createStore } from "./schema.ts";
import { insertRule, prepareQuestion, readForQuestion } from "./statements.ts";

const declarations = {
  permissions: ["post:publish", "post:write", "post:read", "post:preview", "file:read"],
  implies: {
    "post:publish": ["post:write", "post:preview"],
    "post:write": ["post:read"],
  },
  roles: { publisher: ["post:publish"], editor: ["post:*", "-post:publish"] },
  places: { "/": ["org"], "org": ["doc"] },
} as const;
const catalog = defineCatalog(declarations);
const input = {
  subject: "alice",
  permission: "post:write",
  place: "/org=a/doc=b",
  at: 10,
} as const;
const publisher: Rule = { kind: "assign", subject: "team", value: "publisher" };
const personal: Rule = {
  kind: "assign",
  subject: "alice",
  value: "post:write",
  place: input.place,
};
const exclusion: Rule = { kind: "exclude", subject: "team", value: "post:write", place: "/org=a" };
const suspension: Rule = { kind: "deny", subject: "suspended", value: "editor" };

describe("indexed decisions", () => {
  it.each<[string, Permission, Rule[], boolean]>([
    ["nothing assigned", "post:write", [], false],
    ["group assignment", "post:write", [publisher], true],
    ["another group", "post:write", [{ ...publisher, subject: "staff" }], false],
    ["similar place", "post:write", [{ ...publisher, place: "/org=aa" }], false],
    ["source exclusion", "post:read", [publisher, exclusion], false],
    [
      "independent source",
      "post:write",
      [publisher, exclusion, { ...personal, place: "/org=a" }],
      true,
    ],
    ["personal exclusion", "post:write", [publisher, { ...exclusion, subject: "alice" }], false],
    ["narrower assignment", "post:write", [{ ...publisher, place: input.place }, exclusion], true],
    ["deny from a group with no assignments", "post:write", [personal, suspension], false],
    ["role subtraction", "post:publish", [publisher, suspension], true],
    [
      "deny does not follow implications",
      "post:write",
      [personal, { ...suspension, value: "publisher" }],
      true,
    ],
    ["wildcard starts separately", "post:read", [{ ...publisher, value: "*" }, exclusion], true],
    [
      "role exclusion cuts the start",
      "post:read",
      [publisher, { ...exclusion, value: "publisher" }],
      false,
    ],
  ])("%s", (_, permission, rules, expected) => {
    using db = createTeamStore();
    rebuildPaths(db, catalog);
    for (const rule of rules) insertRule(db, catalog, rule, { at: 0 });

    const query = prepareQuestion(catalog, { ...input, permission });
    const evidence = readForQuestion(db, query);

    expect(read(catalog).with(evidence).can(query.question, query.target)).toBe(expected);
    expect(askInSql(db, query)).toBe(expected);
  });

  it("keeps independent intervals and filters by subject, chain, value and instant", () => {
    using db = createTeamStore();
    const first = { ...personal, notBefore: 9.5, expiresAt: 10.25 };
    const second = { ...personal, notBefore: 10.25, expiresAt: 10.75 };
    const rules: Rule[] = [
      first,
      second,
      { ...suspension, subject: "Alice" },
      { ...publisher, place: "/org=A" },
      { ...exclusion, value: "post:preview" },
    ];
    for (const rule of rules) insertRule(db, catalog, rule, { at: 0 });
    rebuildPaths(db, catalog);

    for (const [at, live] of [
      [9, []],
      [9.5, [first]],
      [10.25, [second]],
      [10.75, []],
    ] as const) {
      const query = prepareQuestion(catalog, { ...input, at });
      const evidence = readForQuestion(db, query);

      expect(evidence).toEqual({ subject: "alice", at, rules: live });
      expect(read(catalog).with(evidence).can(query.question, query.target)).toBe(live.length > 0);
      expect(askInSql(db, query)).toBe(live.length > 0);
    }
  });

  it("preserves alternate arrows and applies subtractions only to their own role paths", () => {
    using db = createTeamStore();
    const diamond = defineCatalog({
      ...declarations,
      implies: { ...declarations.implies, "post:preview": ["post:read"] },
      roles: {
        ...declarations.roles,
        limited: ["publisher", "-post:write"],
        review: ["limited", "post:write"],
        contributor: ["post:*", "-publisher"],
      },
    });
    const shortcut = defineCatalog({
      ...diamond,
      implies: { ...diamond.implies, "post:publish": ["post:write", "post:preview", "post:read"] },
    });
    const previewBan = { ...suspension, value: "*:preview" };

    for (const [current, value, restrictions, expected] of [
      [diamond, "publisher", [exclusion], true],
      [diamond, "publisher", [exclusion, previewBan], false],
      [shortcut, "publisher", [exclusion, previewBan], true],
      [diamond, "limited", [], true],
      [diamond, "limited", [previewBan], false],
      [diamond, "review", [previewBan], true],
      [diamond, "contributor", [previewBan, exclusion], true],
    ] as const) {
      db.exec("DELETE FROM rules");
      rebuildPaths(db, current);
      for (const rule of [{ ...publisher, value }, ...restrictions]) {
        insertRule(db, current, rule, { at: 0 });
      }

      const query = prepareQuestion(current, { ...input, permission: "post:read" });
      const evidence = readForQuestion(db, query);

      expect(read(current).with(evidence).can(query.question, query.target)).toBe(expected);
      expect(askInSql(db, query)).toBe(expected);
    }
  });

  it("falls back to the current catalog after edits to an assignment or restriction dependency", () => {
    using db = createTeamStore();
    const roles = { ...declarations.roles, desk: ["base"], base: ["file:read"], hold: [] };
    const original = defineCatalog({ ...declarations, roles });
    const promoted = defineCatalog({ ...original, roles: { ...roles, base: ["publisher"] } });
    const revised = defineCatalog({
      ...promoted,
      roles: { ...promoted.roles, publisher: ["file:read"] },
    });
    const suspended = defineCatalog({ ...promoted, roles: { ...promoted.roles, hold: ["desk"] } });
    insertRule(db, original, { ...publisher, value: "desk" }, { at: 0 });
    insertRule(db, original, { ...suspension, value: "hold" }, { at: 0 });

    for (const [current, values, expected] of [
      [original, [], false],
      [promoted, ["desk"], true],
      [revised, [], false],
      [promoted, ["desk"], true],
      [suspended, ["desk", "hold"], false],
    ] as const) {
      const query = prepareQuestion(current, input);
      const sql = askInSql(db, query);
      const evidence = readForQuestion(db, query);

      expect(sql).toBeUndefined();
      expect(new Set(evidence.rules.map((rule) => rule.value))).toEqual(new Set(values));
      expect(sql ?? read(current).with(evidence).can(query.question, query.target)).toBe(expected);

      rebuildPaths(db, current);
      expect(askInSql(db, query)).toBe(expected);
    }
  });

  it("refuses an oversized path index without publishing partial answers", () => {
    using db = createTeamStore();
    rebuildPaths(db, catalog);
    const permissions = Array.from({ length: 12 }, (_, i): Permission => `post:step${i}`);
    const implies = Object.fromEntries(
      permissions.map((name, i) => [name, permissions.slice(i + 1)]),
    );
    const dense = defineCatalog({ permissions, implies });

    expect(() => rebuildPaths(db, dense)).toThrow(RangeError);
    expect(
      askInSql(db, prepareQuestion(dense, { ...input, permission: "post:step0" })),
    ).toBeUndefined();
    expect(askInSql(db, prepareQuestion(catalog, input))).toBe(false);
  });

  it("compares every subset of seven rules at expiry and before it with the unfiltered reader", () => {
    using db = createTeamStore();
    rebuildPaths(db, catalog);
    const rows: Rule[] = [
      publisher,
      { kind: "assign", subject: "alice", value: "editor", place: "/org=a" },
      { kind: "assign", subject: "team", value: "*:publish", place: input.place },
      { ...exclusion, value: "post:preview" },
      { kind: "exclude", subject: "alice", value: "post:*", expiresAt: 11 },
      { kind: "deny", subject: "team", value: "*:read", place: input.place, expiresAt: 11 },
      { kind: "deny", subject: "alice", value: "post:preview" },
    ];
    const reader = read(catalog);

    for (let mask = 0; mask < 2 ** rows.length; mask++) {
      db.exec("DELETE FROM rules");
      const rules = rows.filter((_, i) => mask & (1 << i));
      for (const rule of rules) insertRule(db, catalog, rule, { at: 0 });

      for (const at of [10, 11]) {
        const all = reader.with({ subject: input.subject, rules, at });

        for (const permission of catalog.permissions) {
          const query = prepareQuestion(catalog, { ...input, permission, at });
          const selected = reader.with(readForQuestion(db, query));
          const expected = all.can(permission, input.place);
          const context = { mask, permission, at };

          expect({
            ...context,
            selected: selected.can(query.question, query.target),
            sql: askInSql(db, query),
          }).toEqual({ ...context, selected: expected, sql: expected });
        }
      }
    }
  });
});

function createTeamStore() {
  const db = createStore();
  db.exec(
    "INSERT INTO memberships (member, team) VALUES ('alice', 'team'), ('alice', 'suspended')",
  );

  return db;
}
