import type { DatabaseSync } from "node:sqlite";
import type { H3Event } from "h3";
import type { Catalog, Question } from "unauth/z";
import { ask, could } from "unauth/z";
import { askInSql } from "../storage/ask.ts";
import { type Asker, readForQuestion } from "../storage/statements.ts";
import { useDB } from "./db.ts";
import { forbidden } from "./http.ts";
import { type SignedIn, requireAuthSession } from "./session.ts";

export interface AskOptions {
  identifiers?: string;
}

export function allowed<TPermission extends string>(
  event: H3Event,
  catalog: Catalog<TPermission>,
  session: SignedIn,
  question: Question<NoInfer<TPermission>>,
  options: AskOptions = {},
): boolean {
  if (session.grants !== undefined) {
    const answer = could(catalog, session.grants, question);
    if (answer.covered) return answer.allowed;
  }
  return askNow(useDB(event), catalog, { ...options, subject: session.subject }, question);
}

export async function authorize<TPermission extends string>(
  event: H3Event,
  catalog: Catalog<TPermission>,
  question: Question<NoInfer<TPermission>>,
  options: AskOptions = {},
): Promise<SignedIn> {
  const session = await requireAuthSession(event, catalog);
  if (!allowed(event, catalog, session, question, options)) throw forbidden();
  return session;
}

export function gate<TPermission extends string>(
  db: DatabaseSync,
  catalog: Catalog<TPermission>,
  session: SignedIn,
  question: Question<NoInfer<TPermission>>,
  options: AskOptions = {},
): void {
  if (!askNow(db, catalog, { ...options, subject: session.subject }, question)) throw forbidden();
}

export function askNow(
  db: DatabaseSync,
  catalog: Catalog,
  asker: Asker,
  question: Question,
): boolean {
  const now = Date.now();
  const at = Math.floor(now / 1000);
  const answer = askInSql(db, catalog, asker, question, at);
  if (answer !== undefined) return answer;
  const read = readForQuestion(db, catalog, asker, question, at);
  return ask(catalog, read, question, { now: () => now }).allowed;
}
