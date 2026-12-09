import { createError } from "nuxt/server";
import { argon2Hash, argon2NeedsRehash, argon2Verify } from "unauth/argon2";

export interface AccountIdentity {
  provider: string;
  subject: string;
  name?: string;
  email?: string;
}

export interface LinkedIdentity extends AccountIdentity {
  linkedAt: number;
}

export function findOrCreateUser(identity: AccountIdentity): Promise<{ id: string }> {
  return inTransaction((run) => {
    const owner = ownerOf(run, identity);
    return owner === undefined ? createUser(run, identity) : { id: owner };
  });
}

export async function registerPassword(
  username: string,
  password: string,
): Promise<{ id: string }> {
  const identity = { provider: "password", subject: username };
  const passwordHash = await argon2Hash(password);
  return inTransaction((run) => {
    if (ownerOf(run, identity) !== undefined) {
      throw createError({ status: 409, message: "This username is taken." });
    }
    const user = createUser(run, identity);
    run.write(
      "INSERT INTO credentials (user_id, password_hash, updated_at) VALUES (?, ?, ?)",
      user.id,
      passwordHash,
      Date.now(),
    );
    return user;
  });
}

export async function verifyPassword(
  username: string,
  password: string,
): Promise<{ id: string } | undefined> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { user_id: string; password_hash: string }[];
  }>`SELECT credentials.user_id, credentials.password_hash FROM identities JOIN credentials ON credentials.user_id = identities.user_id WHERE identities.provider = 'password' AND identities.subject = ${username}`;
  const credential = rows[0];
  if (credential === undefined) {
    await argon2Verify(await dummyHash, password);
    return undefined;
  }
  if (!(await argon2Verify(credential.password_hash, password))) return undefined;
  if (argon2NeedsRehash(credential.password_hash)) {
    await storePasswordHash(credential.user_id, await argon2Hash(password));
  }
  return { id: credential.user_id };
}

export function linkIdentity(userId: string, identity: AccountIdentity): Promise<void> {
  return inTransaction((run) => {
    const owner = ownerOf(run, identity);
    if (owner === userId) return;
    if (owner !== undefined) {
      throw createError({ status: 409, message: "This account is linked to another user." });
    }
    insertIdentity(run, userId, identity, Date.now());
  });
}

export function unlinkIdentity(
  userId: string,
  identity: Pick<AccountIdentity, "provider" | "subject">,
): Promise<void> {
  return inTransaction((run) => {
    if (ownerOf(run, identity) !== userId) {
      throw createError({ status: 404, message: "This account is not linked to you." });
    }
    const linked = run.read("SELECT COUNT(*) AS count FROM identities WHERE user_id = ?", userId)[0]
      ?.count;
    if (typeof linked !== "number") throw new Error("SELECT COUNT(*) returned no count.");
    if (linked <= 1) {
      throw createError({
        status: 409,
        message: "This is the last account you can sign in with.",
      });
    }
    run.write(
      "DELETE FROM identities WHERE provider = ? AND subject = ? AND user_id = ?",
      identity.provider,
      identity.subject,
      userId,
    );
    if (identity.provider === "password") {
      run.write("DELETE FROM credentials WHERE user_id = ?", userId);
    }
  });
}

export function deleteUser(userId: string): Promise<void> {
  return inTransaction(({ write }) => {
    write("DELETE FROM statements WHERE subject = ?", userId);
    write("DELETE FROM credentials WHERE user_id = ?", userId);
    write("DELETE FROM identities WHERE user_id = ?", userId);
    write("DELETE FROM users WHERE id = ?", userId);
  });
}

export async function listIdentities(userId: string): Promise<LinkedIdentity[]> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: IdentityRow[];
  }>`SELECT provider, subject, name, email, linked_at FROM identities WHERE user_id = ${userId} ORDER BY linked_at`;
  return rows.map((row) => ({
    provider: row.provider,
    subject: row.subject,
    ...(row.name === null ? {} : { name: row.name }),
    ...(row.email === null ? {} : { email: row.email }),
    linkedAt: row.linked_at,
  }));
}

interface IdentityRow {
  provider: string;
  subject: string;
  name: string | null;
  email: string | null;
  linked_at: number;
}

const dummyHash = argon2Hash(crypto.randomUUID());

function ownerOf(
  run: Run,
  identity: Pick<AccountIdentity, "provider" | "subject">,
): string | undefined {
  const owner = run.read(
    "SELECT user_id FROM identities WHERE provider = ? AND subject = ?",
    identity.provider,
    identity.subject,
  )[0]?.user_id;
  if (owner !== undefined && typeof owner !== "string") throw new Error("A user_id is not text.");
  return owner;
}

function createUser(run: Run, identity: AccountIdentity): { id: string } {
  const id = crypto.randomUUID();
  const now = Date.now();
  run.write("INSERT INTO users (id, created_at) VALUES (?, ?)", id, now);
  insertIdentity(run, id, identity, now);
  run.write(
    "INSERT INTO statements (kind, subject, value, place) VALUES ('assign', ?, 'reader', '/')",
    id,
  );
  return { id };
}

function insertIdentity(run: Run, userId: string, identity: AccountIdentity, now: number): void {
  run.write(
    "INSERT INTO identities (provider, subject, user_id, name, email, linked_at) VALUES (?, ?, ?, ?, ?, ?)",
    identity.provider,
    identity.subject,
    userId,
    identity.name ?? null,
    identity.email ?? null,
    now,
  );
}

async function storePasswordHash(userId: string, passwordHash: string): Promise<void> {
  const db = await useDB();
  await db.sql`INSERT INTO credentials (user_id, password_hash, updated_at) VALUES (${userId}, ${passwordHash}, ${Date.now()}) ON CONFLICT (user_id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at`;
}
