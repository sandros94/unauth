import type { RequestEvent } from "nuxt/server";
import { session } from "#unauth/config";
import type { UnauthContext, User } from "#unauth/types";
import { answered, configError } from "./errors.ts";
import { required } from "./functions.ts";
import { isUser, sessionUser } from "./session.ts";
import { sharedReads } from "./shared.ts";
import { answersOf, browserState } from "./state.ts";
import { requestTime } from "./time.ts";

/**
 * `event.context.unauth`, attached on the first call: nothing is read until a member is used.
 * Each member answers an `UnauthError` as the framework's HTTP error. The calls of `answers()`
 * share their reads of the statements, within this request only.
 */
export function unauthContext(event: RequestEvent): UnauthContext {
  const attached = event.context.unauth;
  if (attached !== undefined) return attached;
  let asked: Promise<User | undefined> | undefined;
  const read = sharedReads();
  const context: UnauthContext = {
    get timeNow() {
      return requestTime(event);
    },
    user: () => answered(() => (session === false ? (asked ??= askUser(event)) : readUser(event))),
    state: async () => {
      const user = await context.user();
      return answered(() => browserState(event, user));
    },
    answers: async (questions) => {
      const user = await context.user();
      return answered(() => answersOf(event, user, questions, read));
    },
  };
  event.context.unauth = context;
  return context;
}

/**
 * The signed-in user of `event`: its session's, or what the application's `session.user` answers
 * with `session.kind: "external"`.
 */
export function readUser(event: RequestEvent): Promise<User | undefined> {
  return session === false ? askUser(event) : sessionUser(event);
}

async function askUser(event: RequestEvent): Promise<User | undefined> {
  const user = await required("user")(event);
  if (user !== undefined && !isUser(user)) {
    throw configError(
      "`session.user` in server/unauth.config.ts must answer `undefined` or a user with a non-empty string `id`.",
    );
  }
  return user;
}
