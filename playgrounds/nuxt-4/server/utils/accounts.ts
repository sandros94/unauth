import { createError } from "nuxt/server";
import { hash as hashPassword, needsRehash, verify } from "argon2";

export interface AccountIdentity {
  provider: string;
  subject: string;
  name?: string;
  email?: string;
}

export interface LinkedIdentity extends AccountIdentity {
  linkedAt: number;
}

export async function findOrCreateUser(identity: AccountIdentity): Promise<{ id: string }> {
  // A real application runs this read-then-insert in a transaction.
  const owner = await ownerOf(identity);
  if (owner !== undefined) return { id: owner };
  return createUser(identity);
}

export async function registerPassword(
  username: string,
  password: string,
): Promise<{ id: string }> {
  const identity = { provider: "password", subject: username };
  if ((await ownerOf(identity)) !== undefined) {
    throw createError({ statusCode: 409, message: "This user is already registered" });
  }
  const passwordHash = await hashPassword(password);
  const user = await createUser(identity);
  await storePasswordHash(user.id, passwordHash);
  return user;
}

export async function verifyPassword(
  username: string,
  password: string,
): Promise<{ id: string } | undefined> {
  const db = await useAccountDatabase();
  const { rows } = await db.sql<{
    rows: { user_id: string; password_hash: string }[];
  }>`SELECT credentials.user_id, credentials.password_hash FROM identities JOIN credentials ON credentials.user_id = identities.user_id WHERE identities.provider = 'password' AND identities.subject = ${username}`;
  const credential = rows[0];
  if (credential === undefined) {
    await verify(dummyHash, password);
    return undefined;
  }
  if (!(await verify(credential.password_hash, password))) return undefined;

  if (needsRehash(credential.password_hash)) {
    const passwordHash = await hashPassword(password);
    await db.sql`UPDATE credentials SET password_hash = ${passwordHash}, updated_at = ${Date.now()} WHERE user_id = ${credential.user_id} AND password_hash = ${credential.password_hash}`;
  }
  return { id: credential.user_id };
}

export async function linkIdentity(userId: string, identity: AccountIdentity): Promise<void> {
  const owner = await ownerOf(identity);
  if (owner === userId) return;
  if (owner !== undefined) {
    throw createError({ statusCode: 409, message: "This account is linked to another user" });
  }
  await insertIdentity(userId, identity, Date.now());
}

export async function unlinkIdentity(
  userId: string,
  identity: Pick<AccountIdentity, "provider" | "subject">,
): Promise<void> {
  if ((await ownerOf(identity)) !== userId) {
    throw createError({ statusCode: 404, message: "This account is not linked to you" });
  }
  const db = await useAccountDatabase();
  const { rows } = await db.sql<{
    rows: { count: number }[];
  }>`SELECT COUNT(*) AS count FROM identities WHERE user_id = ${userId}`;
  if (rows[0]!.count <= 1) {
    throw createError({
      statusCode: 409,
      message: "This is the last account you can sign in with",
    });
  }
  await db.sql`DELETE FROM identities WHERE provider = ${identity.provider} AND subject = ${identity.subject} AND user_id = ${userId}`;
  if (identity.provider === "password") {
    await db.sql`DELETE FROM credentials WHERE user_id = ${userId}`;
  }
}

export async function deleteUser(userId: string): Promise<void> {
  const db = await useAccountDatabase();
  await db.sql`DELETE FROM credentials WHERE user_id = ${userId}`;
  await db.sql`DELETE FROM identities WHERE user_id = ${userId}`;
  await db.sql`DELETE FROM users WHERE id = ${userId}`;
}

export async function listIdentities(userId: string): Promise<LinkedIdentity[]> {
  const db = await useAccountDatabase();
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

let dummyHash = "";

let accounts: ReturnType<typeof setUp> | undefined;

export function useAccountDatabase(): ReturnType<typeof setUp> {
  return (accounts ??= setUp());
}

async function setUp() {
  const db = useDatabase();
  const [hash] = await Promise.all([
    hashPassword(crypto.randomUUID()),
    db.exec(`
      CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS blog_roles (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        role TEXT NOT NULL
      );
      INSERT INTO blog_roles (user_id, role)
        SELECT id, CASE WHEN ROW_NUMBER() OVER (ORDER BY created_at, rowid) = 1
          THEN 'admin' ELSE 'reader' END FROM users
          WHERE NOT EXISTS (SELECT 1 FROM blog_roles);
      CREATE TRIGGER IF NOT EXISTS blog_registration AFTER INSERT ON users BEGIN
        INSERT INTO blog_roles (user_id, role) VALUES (NEW.id,
          CASE WHEN EXISTS (SELECT 1 FROM blog_roles) THEN 'reader' ELSE 'admin' END);
      END;
      CREATE TABLE IF NOT EXISTS blog_posts (
        id TEXT PRIMARY KEY,
        author TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'draft'
      );
      CREATE INDEX IF NOT EXISTS blog_posts_author ON blog_posts(author);
      CREATE TABLE IF NOT EXISTS identities (
        provider TEXT NOT NULL,
        subject TEXT NOT NULL,
        user_id TEXT NOT NULL REFERENCES users(id),
        name TEXT,
        email TEXT,
        linked_at INTEGER NOT NULL,
        PRIMARY KEY (provider, subject)
      );
      CREATE INDEX IF NOT EXISTS identities_owner ON identities(user_id, linked_at);
      CREATE TABLE IF NOT EXISTS drafts (
        id TEXT PRIMARY KEY,
        author TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        reviewer TEXT REFERENCES users(id) ON DELETE SET NULL,
        text TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS drafts_author ON drafts(author);
      CREATE INDEX IF NOT EXISTS drafts_reviewer ON drafts(reviewer);
      CREATE TABLE IF NOT EXISTS credentials (
        user_id TEXT PRIMARY KEY REFERENCES users(id),
        password_hash TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
    `),
  ]);
  dummyHash = hash;
  return db;
}

async function ownerOf(identity: AccountIdentity): Promise<string | undefined> {
  const db = await useAccountDatabase();
  const { rows } = await db.sql<{
    rows: { user_id: string }[];
  }>`SELECT user_id FROM identities WHERE provider = ${identity.provider} AND subject = ${identity.subject}`;
  return rows[0]?.user_id;
}

async function createUser(identity: AccountIdentity): Promise<{ id: string }> {
  const db = await useAccountDatabase();
  const id = crypto.randomUUID();
  const now = Date.now();
  await db.sql`INSERT INTO users (id, created_at) VALUES (${id}, ${now})`;
  await insertIdentity(id, identity, now);
  return { id };
}

async function storePasswordHash(userId: string, passwordHash: string) {
  const db = await useAccountDatabase();
  await db.sql`INSERT INTO credentials (user_id, password_hash, updated_at) VALUES (${userId}, ${passwordHash}, ${Date.now()}) ON CONFLICT (user_id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at`;
}

async function insertIdentity(userId: string, identity: AccountIdentity, now: number) {
  const db = await useAccountDatabase();
  await db.sql`INSERT INTO identities (provider, subject, user_id, name, email, linked_at) VALUES (${identity.provider}, ${identity.subject}, ${userId}, ${identity.name ?? null}, ${identity.email ?? null}, ${now})`;
}
