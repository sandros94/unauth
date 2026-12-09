import type { CatalogData } from "../../../../../src/z/catalog.ts";
import type { StoredRole } from "../../../../../src/z/types.ts";
import type { Scenario } from "../types.ts";
import { DAY, MONDAY, allow, ask, assign, issue, read, write } from "./_internal/steps.ts";

const ACME = "/org=acme";
const U1 = "/org=acme/unit=u1";

const TUESDAY = MONDAY + DAY;
const WEDNESDAY = MONDAY + 2 * DAY;

/** Reading a resource whose name is a token of forty characters. */
const LONG_READ = `${"quarterly-".repeat(4)}:read`;

const roles: CatalogData = {
  permissions: [
    "report:read",
    "report:write",
    "billing:read",
    "billing:write",
    "post:read",
    "post:delete",
    "user:ban",
    "deploy:run",
    "access:manage",
  ],
  implies: { "report:write": ["report:read"], "billing:write": ["billing:read"] },
  presets: {
    "support": ["*:read", "-billing:read"],
    "moderator": ["billing:read", "post:delete", "user:ban"],
    "support-billing": ["support", "billing:read"],
    "support-mod": ["support", "moderator"],
    "support-reads": ["support", "*:read"],
    "owner": ["*"],
    "ops": ["deploy:run", "billing:*"],
    "manager": ["owner", "-ops"],
    "no-report-read": ["*", "-report:read"],
    "viewer": ["report:read"],
  },
  places: { "/": ["org"], "org": ["unit"] },
};

const ops: CatalogData = {
  permissions: ["deploy:run", "post:read", "report:read", "report:write"],
  implies: { "report:write": ["report:read"] },
  presets: { viewer: ["report:read"] },
  places: { "/": ["org"] },
};

const around: readonly StoredRole[] = [
  { name: "lead", entries: ["oncall", "report:write"] },
  { name: "careful", entries: ["report:*", "post:read", "-triage"] },
  { name: "plain", entries: ["post:read"] },
];

export const roleScenarios: readonly Scenario[] = [
  {
    id: "roles/presets-compose",
    title:
      "Support reads everything but billing, composing it gives billing back only when named, a manager is an owner without ops",
    proves: ["G1"],
    catalog: roles,
    statements: [
      assign("ann", "support", ACME),
      assign("bea", "support-billing", ACME),
      assign("cid", "support-mod", ACME),
      assign("fio", "support-reads", ACME),
      assign("dot", "manager", ACME),
      assign("eli", "no-report-read", ACME),
    ],
    steps: (
      [
        ["ann", "report:read", "allowed"],
        ["ann", "billing:read", "denied"],
        ["ann", "post:delete", "denied"],
        ["bea", "billing:read", "allowed"],
        ["bea", "billing:write", "denied"],
        ["cid", "billing:read", "denied"],
        ["cid", "user:ban", "allowed"],
        ["fio", "billing:read", "allowed"],
        ["dot", "report:write", "allowed"],
        ["dot", "deploy:run", "denied"],
        ["dot", "billing:read", "denied"],
        ["eli", "report:read", "denied"],
        ["eli", "report:write", "denied"],
        ["eli", "billing:write", "allowed"],
      ] as const
    ).map(([subject, permission, expect]) =>
      ask(MONDAY, { subject, permission, place: U1 }, expect, { issuedAt: MONDAY }),
    ),
  },
  {
    id: "roles/stored-composes-presets",
    title:
      "Stored roles compose presets by the rules presets follow, and a role nobody stored gives nothing",
    proves: ["G1", "G9"],
    catalog: roles,
    roles: [
      { name: "reviewer", entries: ["report:read", "post:read"] },
      { name: "helpdesk", entries: ["support", "billing:read"] },
      { name: "desk-mod", entries: ["support", "moderator"] },
    ],
    statements: [
      assign("gia", "reviewer", U1),
      assign("ira", "inspector", "/org=initech"),
      assign("jo", "helpdesk", ACME),
      assign("kat", "desk-mod", ACME),
    ],
    steps: (
      [
        ["gia", "report:read", U1, "allowed"],
        ["gia", "report:write", U1, "denied"],
        ["gia", "post:read", ACME, "denied"],
        ["ira", "report:read", "/org=initech", "denied"],
        ["jo", "billing:read", ACME, "allowed"],
        ["jo", "post:read", U1, "allowed"],
        ["kat", "billing:read", ACME, "denied"],
        ["kat", "user:ban", ACME, "allowed"],
      ] as const
    ).map(([subject, permission, place, expect]) =>
      ask(MONDAY, { subject, permission, place }, expect, { issuedAt: MONDAY }),
    ),
  },
  {
    id: "roles/excluding-a-role-reaches-what-implies-it",
    title:
      "A clerk does everything on reports except what an auditor does: writing goes too, since writing a report reads it",
    proves: ["G3", "G8"],
    catalog: roles,
    roles: [
      { name: "auditor", entries: ["report:read"] },
      { name: "clerk", entries: ["report:*", "billing:read", "-auditor"] },
      { name: "scribe", entries: ["report:*", "billing:read"] },
    ],
    statements: [assign("pam", "clerk", ACME), assign("rex", "scribe", ACME)],
    steps: (
      [
        ["pam", "report:read", "denied"],
        ["pam", "report:write", "denied"],
        ["pam", "billing:read", "allowed"],
        ["rex", "report:write", "allowed"],
        ["rex", "report:read", "allowed"],
      ] as const
    ).map(([subject, permission, expect]) =>
      ask(MONDAY, { subject, permission, place: U1 }, expect, { issuedAt: MONDAY }),
    ),
  },
  {
    id: "roles/deleted-role-fails-closed",
    title:
      "The auditor role is deleted: every role naming it, directly or through another, gives nothing at all",
    proves: ["G9", "G8"],
    catalog: roles,
    roles: [
      { name: "auditor", entries: ["report:read"] },
      { name: "senior", entries: ["auditor", "report:write"] },
      { name: "lead", entries: ["senior", "post:delete"] },
      { name: "careful", entries: ["report:*", "-auditor"] },
      { name: "plain", entries: ["post:read"] },
    ],
    statements: [
      assign("kai", "senior", ACME),
      assign("lia", "lead", ACME),
      assign("max", "careful", ACME),
      assign("nat", "plain", ACME),
      assign("nat", "auditor", ACME),
    ],
    steps: [
      issue(MONDAY, "kai", "kai"),
      ask(MONDAY, { subject: "kai", permission: "report:write", place: ACME }, "allowed"),
      ask(MONDAY, { subject: "lia", permission: "post:delete", place: ACME }, "allowed"),
      ask(MONDAY, { subject: "max", permission: "report:write", place: ACME }, "denied", {
        issuedAt: MONDAY,
      }),
      ask(MONDAY, { subject: "nat", permission: "report:read", place: ACME }, "allowed"),
      write({
        roles: [
          { name: "senior", entries: ["auditor", "report:write"] },
          { name: "lead", entries: ["senior", "post:delete"] },
          { name: "careful", entries: ["report:*", "-auditor"] },
          { name: "plain", entries: ["post:read"] },
        ],
      }),
      ask(TUESDAY, { subject: "kai", permission: "report:write", place: ACME }, "denied", {
        issuedAt: TUESDAY,
      }),
      ask(TUESDAY, { subject: "kai", permission: "report:read", place: ACME }, "denied"),
      ask(TUESDAY, { subject: "lia", permission: "post:delete", place: ACME }, "denied", {
        issuedAt: TUESDAY,
      }),
      ask(TUESDAY, { subject: "max", permission: "report:write", place: ACME }, "denied", {
        issuedAt: TUESDAY,
      }),
      ask(TUESDAY, { subject: "nat", permission: "post:read", place: ACME }, "allowed", {
        issuedAt: TUESDAY,
      }),
      ask(TUESDAY, { subject: "nat", permission: "report:read", place: ACME }, "denied", {
        issuedAt: TUESDAY,
      }),
      read(TUESDAY, "kai", { permission: "report:write", place: ACME }, "allowed"),
    ],
  },
  {
    id: "roles/preset-wins-over-stored",
    title:
      "A stored role named like a preset reads as the preset, from statements and grants alike, whatever it is edited to",
    proves: ["G1", "G8"],
    catalog: roles,
    roles: [
      { name: "viewer", entries: ["report:write"] },
      { name: "viewer-plus", entries: ["viewer", "post:read"] },
    ],
    statements: [assign("oli", "viewer", ACME), assign("pam", "viewer-plus", ACME)],
    steps: [
      ...(
        [
          ["oli", "report:read", "allowed"],
          ["oli", "report:write", "denied"],
          ["pam", "report:read", "allowed"],
          ["pam", "post:read", "allowed"],
          ["pam", "report:write", "denied"],
        ] as const
      ).map(([subject, permission, expect]) =>
        ask(MONDAY, { subject, permission, place: ACME }, expect, { issuedAt: MONDAY }),
      ),
      issue(MONDAY, "oli", "oli"),
      issue(MONDAY, "pam", "pam"),
      write({
        roles: [
          { name: "viewer", entries: ["*"] },
          { name: "viewer-plus", entries: ["viewer", "post:read", "billing:read"] },
        ],
      }),
      ask(TUESDAY, { subject: "oli", permission: "user:ban", place: U1 }, "denied", {
        issuedAt: TUESDAY,
      }),
      ask(TUESDAY, { subject: "oli", permission: "report:read", place: U1 }, "allowed", {
        issuedAt: TUESDAY,
      }),
      ask(TUESDAY, { subject: "pam", permission: "billing:read", place: U1 }, "allowed", {
        issuedAt: TUESDAY,
      }),
      ask(TUESDAY, { subject: "pam", permission: "deploy:run", place: U1 }, "denied", {
        issuedAt: TUESDAY,
      }),
      read(TUESDAY, "oli", { permission: "report:read", place: U1 }, "allowed"),
      read(TUESDAY, "oli", { permission: "report:write", place: U1 }, "denied"),
      read(TUESDAY, "pam", { permission: "billing:read", place: U1 }, "denied"),
    ],
  },
  {
    id: "roles/unknown-names-in-stored-roles",
    title:
      "A dropped permission in a stored role is ignored, a missing role in one empties it, an unknown assignment gives nothing",
    proves: ["G1", "G5", "G9"],
    catalog: roles,
    roles: [
      {
        name: "legacy-editor",
        entries: ["report:write", "legacy:export", "-legacy:import", "invoice:*"],
      },
      { name: "ghost-ref", entries: ["report:read", "retired"] },
      { name: "ghost-ex", entries: ["post:read", "-retired"] },
    ],
    statements: [
      assign("pia", "legacy-editor", ACME),
      assign("quin", "ghost-ref", ACME),
      assign("rory", "ghost-ex", ACME),
      assign("ray", "intern", ACME),
      allow("ray", "post:read", ACME),
    ],
    steps: (
      [
        ["pia", "report:write", "allowed"],
        ["pia", "report:read", "allowed"],
        ["quin", "report:read", "denied"],
        ["rory", "post:read", "denied"],
        ["ray", "post:read", "allowed"],
        ["ray", "report:read", "denied"],
      ] as const
    ).map(([subject, permission, expect]) =>
      ask(MONDAY, { subject, permission, place: ACME }, expect, { issuedAt: MONDAY }),
    ),
  },
  {
    id: "roles/edited-after-issue",
    title:
      "A stored role is edited, then deleted: the statements answer at once, grants issued before keep what it was",
    proves: ["G8"],
    catalog: roles,
    roles: [{ name: "reviewer", entries: ["report:read", "post:delete"] }],
    statements: [assign("ian", "reviewer", U1)],
    steps: [
      issue(MONDAY, "ian", "ian"),
      write({ roles: [{ name: "reviewer", entries: ["report:read"] }] }),
      read(TUESDAY, "ian", { permission: "post:delete", place: U1 }, "allowed"),
      ask(TUESDAY, { subject: "ian", permission: "post:delete", place: U1 }, "denied", {
        issuedAt: TUESDAY,
      }),
      ask(TUESDAY, { subject: "ian", permission: "report:read", place: U1 }, "allowed"),
      write({ roles: [] }),
      ask(WEDNESDAY, { subject: "ian", permission: "report:read", place: U1 }, "denied", {
        issuedAt: WEDNESDAY,
      }),
      read(WEDNESDAY, "ian", { permission: "report:read", place: U1 }, "allowed"),
    ],
  },
  {
    id: "roles/cycle-at-read",
    title:
      "Two stored roles written without validation name each other: both, and every role naming them, give nothing until the loop is broken",
    proves: ["G9", "G8"],
    catalog: ops,
    roles: [
      { name: "triage", entries: ["report:read", "oncall"] },
      { name: "oncall", entries: ["triage", "deploy:run"] },
      ...around,
    ],
    statements: [
      assign("ike", "triage", ACME),
      assign("ivy", "oncall", ACME),
      assign("joe", "lead", ACME),
      assign("max", "careful", ACME),
      assign("nat", "plain", ACME),
      allow("nat", "report:read", ACME),
    ],
    steps: [
      ...(
        [
          ["ike", "report:read", "denied"],
          ["ivy", "deploy:run", "denied"],
          ["joe", "report:write", "denied"],
          ["max", "post:read", "denied"],
          ["nat", "post:read", "allowed"],
          ["nat", "report:read", "allowed"],
        ] as const
      ).map(([subject, permission, expect]) =>
        ask(MONDAY, { subject, permission, place: ACME }, expect, { issuedAt: MONDAY }),
      ),
      issue(MONDAY, "joe", "joe"),
      write({
        roles: [
          { name: "triage", entries: ["report:read"] },
          { name: "oncall", entries: ["triage", "deploy:run"] },
          ...around,
        ],
      }),
      ...(
        [
          ["ike", "report:read", "allowed"],
          ["ivy", "deploy:run", "allowed"],
          ["ivy", "report:read", "allowed"],
          ["joe", "report:write", "allowed"],
          ["max", "post:read", "allowed"],
          ["max", "report:write", "denied"],
        ] as const
      ).map(([subject, permission, expect]) =>
        ask(TUESDAY, { subject, permission, place: ACME }, expect, { issuedAt: TUESDAY }),
      ),
      read(TUESDAY, "joe", { permission: "report:write", place: ACME }, "denied"),
    ],
  },
  {
    id: "roles/two-of-one-name",
    title:
      "Two stored roles of one name reach the engine after a botched import: a question that reads the name and every issue refuse rather than pick one, until one is removed",
    proves: [],
    catalog: ops,
    roles: [
      { name: "analyst", entries: ["report:read"] },
      { name: "analyst", entries: ["report:write", "deploy:run"] },
      { name: "senior", entries: ["analyst"] },
    ],
    statements: [
      assign("kim", "analyst", ACME),
      assign("max", "senior", ACME),
      allow("lee", "report:read", ACME),
    ],
    steps: [
      ask(
        MONDAY,
        { subject: "kim", permission: "report:read", place: ACME },
        "ERR_AUTHZ_ROLE_INVALID",
        { issuedAt: MONDAY, fromGrants: "ERR_AUTHZ_ROLE_INVALID" },
      ),
      ask(
        MONDAY,
        { subject: "max", permission: "report:read", place: ACME },
        "ERR_AUTHZ_ROLE_INVALID",
      ),
      ask(MONDAY, { subject: "kim", permission: "report:read", place: "/org=globex" }, "denied", {
        issuedAt: MONDAY,
        fromGrants: "ERR_AUTHZ_ROLE_INVALID",
      }),
      ask(MONDAY, { subject: "lee", permission: "report:read", place: ACME }, "allowed", {
        issuedAt: MONDAY,
        fromGrants: "ERR_AUTHZ_ROLE_INVALID",
      }),
      issue(MONDAY, "kim", "kim", { expect: "ERR_AUTHZ_ROLE_INVALID" }),
      issue(MONDAY, "lee", "lee", { expect: "ERR_AUTHZ_ROLE_INVALID" }),
      write({ roles: [{ name: "analyst", entries: ["report:read"] }] }),
      ask(TUESDAY, { subject: "kim", permission: "report:read", place: ACME }, "allowed", {
        issuedAt: TUESDAY,
      }),
      ask(TUESDAY, { subject: "kim", permission: "deploy:run", place: ACME }, "denied", {
        issuedAt: TUESDAY,
      }),
    ],
  },
  {
    id: "roles/preset-with-no-entries",
    title:
      "A preset declared with no entries is assigned: it exists, gives nothing, and grants carry it both ways",
    proves: ["G1", "G8"],
    catalog: { permissions: ["report:read"], presets: { viewer: [] }, places: { "/": ["org"] } },
    statements: [assign("ann", "viewer", ACME)],
    steps: [
      ask(MONDAY, { subject: "ann", permission: "report:read", place: ACME }, "denied", {
        issuedAt: MONDAY,
      }),
      issue(MONDAY, "ann", "ann"),
      read(TUESDAY, "ann", { permission: "report:read", place: ACME }, "denied"),
    ],
  },
  {
    id: "roles/names-in-two-cases",
    title:
      "The catalog declares `editor`, which writes, and the application keeps a stored `Editor`, which only reads, and a stored role named by a UUID, built on `Editor` less reading: Ann assigned `Editor` reads and does not write, Bob assigned `editor` writes and does not read, Cy reads nothing, and grants answer alike",
    proves: ["G1", "G8"],
    catalog: {
      permissions: ["report:read", "report:write"],
      presets: { editor: ["report:write"] },
      places: { "/": ["org"] },
    },
    roles: [
      { name: "Editor", entries: ["report:read"] },
      { name: "3f2a9c1e-7b4d-4e8a-9f60-2c5d8e1b7a43", entries: ["Editor", "-report:read"] },
    ],
    statements: [
      assign("ann", "Editor", ACME),
      assign("bob", "editor", ACME),
      assign("cy", "3f2a9c1e-7b4d-4e8a-9f60-2c5d8e1b7a43", ACME),
    ],
    steps: [
      ask(MONDAY, { subject: "ann", permission: "report:read", place: ACME }, "allowed", {
        issuedAt: MONDAY,
      }),
      ask(MONDAY, { subject: "ann", permission: "report:write", place: ACME }, "denied", {
        issuedAt: MONDAY,
      }),
      ask(MONDAY, { subject: "bob", permission: "report:write", place: ACME }, "allowed", {
        issuedAt: MONDAY,
      }),
      ask(MONDAY, { subject: "bob", permission: "report:read", place: ACME }, "denied", {
        issuedAt: MONDAY,
      }),
      ask(MONDAY, { subject: "cy", permission: "report:read", place: ACME }, "denied", {
        issuedAt: MONDAY,
      }),
    ],
  },
  {
    id: "roles/preset-gives-a-long-permission",
    title:
      "A preset gives a permission whose resource is a token of forty characters: Ann, assigned it, is allowed, from the statements that relate and from grants",
    proves: ["G5", "G8"],
    catalog: {
      permissions: [LONG_READ],
      presets: { viewer: [LONG_READ] },
      places: { "/": ["org"] },
    },
    statements: [assign("ann", "viewer", ACME)],
    steps: [
      ask(MONDAY, { subject: "ann", permission: LONG_READ, place: ACME }, "allowed", {
        issuedAt: MONDAY,
      }),
      issue(MONDAY, "ann", "ann"),
      read(TUESDAY, "ann", { permission: LONG_READ, place: ACME }, "allowed"),
    ],
  },
];
