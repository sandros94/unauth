import { type H3Event, HTTPError } from "h3";
import { type GrantEvidence, validateGrants } from "unauth/z";

import { type Database, transaction, useDB } from "./db.ts";

declare module "h3" {
  interface H3EventContext {
    bearerHash?: string;
  }
}

export interface SignedIn {
  subject: string;
}

/** Read the session inside the transaction, after all asynchronous request handling. */
export function withSession<T>(
  event: H3Event,
  write: (db: Database, session: SignedIn) => T extends PromiseLike<unknown> ? never : T,
): T {
  const db = useDB(event);
  return transaction<T>(db, () => write(db, requireAuthSession(event)));
}

export function requireAuthSession(event: H3Event): SignedIn {
  const session = findAuthSession(event);
  if (!session) throw signInRequired();
  return session;
}

export function findAuthSession(event: H3Event): SignedIn | undefined {
  const hash = event.context.bearerHash;
  if (!hash) return undefined;

  const subject = useDB(event)
    .prepare("SELECT subject FROM sessions WHERE hash = ? AND expiresAt > ?")
    .get(hash, Date.now())?.subject;
  return typeof subject === "string" ? { subject } : undefined;
}

/** Use only on routes that can tolerate access changes since sign-in. */
export function requireSessionGrants(event: H3Event): GrantEvidence {
  const hash = event.context.bearerHash;
  if (!hash) throw signInRequired();

  const row = useDB(event)
    .prepare("SELECT subject, grants FROM sessions WHERE hash = ? AND expiresAt > ?")
    .get(hash, Date.now());
  if (!row || typeof row.subject !== "string") throw signInRequired();
  if (typeof row.grants !== "string") throw new Error("This session has no grant snapshot.");

  const grants: unknown = JSON.parse(row.grants);
  validateGrants(grants);

  return { subject: row.subject, grants };
}

export function signInRequired(): HTTPError {
  return new HTTPError({ status: 401, message: "Sign in with a valid code or session." });
}
