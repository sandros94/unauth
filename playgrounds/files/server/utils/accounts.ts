import type { RequestEvent } from "nuxt/server";
import { argon2Hash, argon2Verify } from "unauth/argon2";
import type { User } from "#unauth/server";

export interface Org {
  id: string;
  name: string;
  admin: string;
}

export async function verifyPassword(name: string, password: string): Promise<User | undefined> {
  const [person] = await sql<{ id: string; password_hash: string; org: string | null }>(
    "SELECT id, password_hash, org_id AS org FROM people WHERE name = $1",
    [name],
  );
  if (person === undefined) {
    await argon2Verify(await (dummy ??= argon2Hash(crypto.randomUUID())), password);
    return undefined;
  }
  if (!(await argon2Verify(person.password_hash, password))) return undefined;

  return person.org === null ? { id: person.id, name } : { id: person.id, name, org: person.org };
}

export async function requirePersonInOrg(
  name: string,
  org: string,
): Promise<{ id: string; name: string }> {
  const [person] = await sql<{ id: string; name: string }>(
    "SELECT id, name FROM people WHERE name = $1 AND org_id = $2",
    [name, org],
  );
  if (person === undefined) throw unprocessable("No such person in this organisation.");

  return person;
}

export async function requireOrg(event: RequestEvent): Promise<{ user: User; org: Org }> {
  const user = await requireUser(event);
  if (user.org === undefined) throw forbidden("You belong to no organisation.");

  const [org] = await sql<{ id: string; name: string }>("SELECT id, name FROM orgs WHERE id = $1", [
    user.org,
  ]);
  if (org === undefined) throw notFound("No such organisation.");

  return { user, org: { id: org.id, name: org.name, admin: adminPlace(org.id) } };
}

let dummy: Promise<string> | undefined;
