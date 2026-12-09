import type { RequestEvent } from "nuxt/server";
import type { Question } from "unauth/z";
import { authz, session } from "#unauth/config";
import type { Permission, UnauthState, User } from "#unauth/types";
import { bothSources, decide } from "./decide.ts";
import { sessionGrants } from "./grants.ts";
import { sessionData } from "./session.ts";
import type { StatementsReader } from "./statements.ts";

/**
 * What the browser gets for `user`: the user, when the session started, and the session's grants
 * with `client.grants`. Nothing is read for nobody.
 */
export async function browserState(
  event: RequestEvent,
  user: User | undefined,
): Promise<UnauthState> {
  if (user === undefined) return { user: null };
  const signedInAt = session === false ? undefined : (await sessionData(event))?.signedInAt;
  const signedIn: UnauthState = { user, ...(signedInAt === undefined ? {} : { signedInAt }) };
  if (authz === false || authz.grants === false || !authz.grants.client) return signedIn;

  const grants = await sessionGrants(event);

  return grants ? { ...signedIn, grants } : signedIn;
}

/**
 * Whether each of `questions` is allowed for `user`, as `authorize` would decide, the statements
 * read through `read`.
 */
export async function answersOf(
  event: RequestEvent,
  user: User | undefined,
  questions: readonly Question<Permission>[],
  read: StatementsReader,
): Promise<boolean[]> {
  const decisions = await decide(event, user, questions, { ...bothSources(), read });
  return decisions.map(({ allowed }) => allowed);
}
