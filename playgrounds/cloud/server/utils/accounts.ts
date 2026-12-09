import { argon2Hash, argon2Verify } from "unauth/argon2";

export async function verifyPassword(
  name: string,
  password: string,
): Promise<{ id: string; name: string } | undefined> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { id: string; password_hash: string }[];
  }>`SELECT id, password_hash FROM people WHERE name = ${name}`;
  const person = rows[0];
  if (person === undefined) {
    await argon2Verify(await (dummy ??= argon2Hash(crypto.randomUUID())), password);
    return undefined;
  }
  if (!(await argon2Verify(person.password_hash, password))) return undefined;
  return { id: person.id, name };
}

let dummy: Promise<string> | undefined;
