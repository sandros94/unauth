import type { PGliteInterface } from "@electric-sql/pglite";
import { argon2Hash } from "unauth/argon2";
import { type StatementKind, placeKey } from "unauth/z";
import type { ItemKind } from "#shared/types/files";

export async function seedIfEmpty(pg: PGliteInterface): Promise<void> {
  const { rows } = await pg.query<{ count: number }>("SELECT count(*)::int AS count FROM orgs");
  if (rows[0]?.count === 0) await seed(pg);
}

async function seed(pg: PGliteInterface): Promise<void> {
  const hashes = await Promise.all(seedPeople.map(() => argon2Hash("pw")));
  const orgPlace = placeKey({ org: org.id });
  const places = new Map<string, string>([
    ["org", orgPlace],
    ["admin", placeKey({ area: "admin" }, { under: orgPlace })],
  ]);
  for (const [kind, id, , parent] of seedItems) {
    places.set(id, placeKey([[kind, id]], { under: places.get(parent ?? "org") }));
  }
  await pg.transaction(async (tx) => {
    await tx.query("INSERT INTO orgs (id, name, place) VALUES ($1, $2, $3)", [
      org.id,
      org.name,
      orgPlace,
    ]);
    for (const [index, [name, inOrg]] of seedPeople.entries()) {
      await tx.query(
        "INSERT INTO people (id, name, password_hash, org_id) VALUES ($1, $2, $3, $4)",
        [`user:${name}`, name, hashes[index], inOrg ? org.id : null],
      );
    }
    for (const [id, name, members] of seedTeams) {
      await tx.query("INSERT INTO teams (id, name, org_id) VALUES ($1, $2, $3)", [
        id,
        name,
        org.id,
      ]);
      for (const member of members) {
        await tx.query("INSERT INTO memberships (team_id, member) VALUES ($1, $2)", [
          id,
          `user:${member}`,
        ]);
      }
    }
    for (const [kind, id, name, parent, content] of seedItems) {
      await tx.query(
        "INSERT INTO items (id, kind, name, org_id, parent_id, place, content) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        [id, kind, name, org.id, parent ?? null, places.get(id), content ?? ""],
      );
    }
    for (const [kind, subject, value, at] of seedStatements) {
      await tx.query(
        "INSERT INTO statements (kind, subject, value, place) VALUES ($1, $2, $3, $4)",
        [kind, subject, value, places.get(at)],
      );
    }
  });
}

const org = { id: "acme", name: "Acme" };

const seedPeople: [name: string, inOrg: boolean][] = [
  ["alice", true],
  ["bob", true],
  ["carol", true],
  ["dave", true],
  ["erin", false],
  ["frank", true],
  ["grace", true],
  ["henry", true],
  ["irene", true],
  ["judy", true],
];

const seedTeams: [id: string, name: string, members: string[]][] = [
  [
    "team:staff",
    "Staff",
    ["alice", "bob", "carol", "dave", "frank", "grace", "henry", "irene", "judy"],
  ],
  ["team:finance", "Finance", ["bob"]],
  ["team:design", "Design", ["judy"]],
  ["team:hr", "HR", ["irene"]],
];

const seedItems: [kind: ItemKind, id: string, name: string, parent?: string, content?: string][] = [
  ["drive", "company", "Company"],
  ["folder", "plans", "Plans", "company"],
  ["file", "budget", "Budget 2027", "plans", "Travel 12k, tools 30k."],
  ["file", "roadmap", "Roadmap", "plans", "Q1: search. Q2: offline."],
  ["folder", "design", "Design", "company"],
  ["file", "logo", "Logo", "design", "A circle, then a square."],
  ["file", "brief", "Brief", "design", "Make it calm."],
  ["folder", "drafts", "Drafts", "design"],
  ["file", "sketch", "Sketch", "drafts", "Three boxes."],
  ["folder", "hr", "HR", "company"],
  ["file", "salaries", "Salaries", "hr", "Confidential."],
  ["folder", "handbook", "Handbook", "hr"],
  ["file", "policies", "Policies", "handbook", "Be kind."],
  ["drive", "labs", "Labs"],
  ["file", "ideas", "Ideas", "labs", "A drive nobody else sees."],
];

const seedStatements: [kind: StatementKind, subject: string, value: string, at: string][] = [
  ["assign", "user:alice", "org-admin", "admin"],
  ["assign", "user:grace", "org-admin", "admin"],
  ["assign", "team:finance", "billing", "admin"],
  ["allow", "user:alice", "drive:manage", "org"],
  ["assign", "user:alice", "manager", "company"],
  ["assign", "team:staff", "viewer", "company"],
  ["assign", "user:carol", "editor", "plans"],
  ["assign", "user:dave", "viewer", "plans"],
  ["assign", "user:erin", "viewer", "roadmap"],
  ["assign", "team:design", "editor", "design"],
  ["assign", "user:dave", "commenter", "brief"],
  ["assign", "team:hr", "editor", "hr"],
  ["exclude", "team:staff", "file:read", "hr"],
  ["assign", "team:staff", "viewer", "handbook"],
  ["deny", "user:henry", "file:read", "hr"],
  ["assign", "user:judy", "manager", "labs"],
];
