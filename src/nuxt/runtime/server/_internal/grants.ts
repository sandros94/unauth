import type { RequestEvent } from "nuxt/server";
import { isUnauthError } from "unauth/error";
import { type Grants, diverged } from "unauth/z";
import { authz } from "#unauth/config";
import type { User } from "#unauth/types";
import { authzSettings } from "./authz.ts";
import { configError } from "./errors.ts";
import { issueFor, noteIssued } from "./issue.ts";
import { isUser, moveSession, sessionData, startSession, updateSession } from "./session.ts";
import { requestTime } from "./time.ts";

/**
 * Starts the session for `user`, with its grants issued first when `grants` is on, so that a
 * failed read leaves the previous session as it was.
 */
export async function beginSession(event: RequestEvent, user: User): Promise<void> {
  if (!isUser(user)) throw configError("A session needs a user with a non-empty string `id`.");
  const grants = await issueFor(event, user);
  await startSession(event, user, grants);
  checked.set(event, Promise.resolve(false));
  noteIssued(event, grants);
}

/**
 * The grants `event`'s session holds, `undefined` with `grants` off or none in the session. On the
 * first read of a request whose session holds grants not issued in it, they are issued again and
 * written to the session when their preset copies diverged from the catalog, or when they reached
 * the age at which they are issued again, by this server's clock with no tolerance. Grants a read
 * refuses as issued in the future, beyond `clockTolerance`, are not: that refusal is thrown.
 */
export async function sessionGrants(event: RequestEvent): Promise<Grants | undefined> {
  if (authzSettings().grants === false) return undefined;
  const data = await sessionData(event);
  if (!data?.grants) return undefined;
  const held = data.grants;

  let check = checked.get(event);
  if (check === undefined) {
    check = freshen(event, data.user, held);
    checked.set(event, check);
  }
  return (await check) ? (await sessionData(event))?.grants : held;
}

/**
 * Writes the signed-in user's grants to the session again: `grants` when handed in, and nothing is
 * read then, else issued from one read of the statements. Nothing with `grants` off or nobody
 * signed in.
 */
export async function reissueGrants(event: RequestEvent, grants?: Grants): Promise<void> {
  if (authzSettings().grants === false) return;
  const data = await sessionData(event, { writes: true });
  if (data === undefined) return;
  await reissue(event, data.user, grants);
  checked.set(event, Promise.resolve(false));
}

/**
 * Moves `event`'s session under a new token. With `grants` on, the user's grants are written in
 * that same write: `grants` when handed in, and nothing is read then, else issued from one read
 * of the statements. Nothing for nobody signed in.
 */
export async function rotateSession(event: RequestEvent, grants?: Grants): Promise<void> {
  const data = await sessionData(event);
  if (data === undefined) return;
  if (authz === false || authz.grants === false) {
    await moveSession(event);
    return;
  }
  const written = grants ?? (await issueFor(event, data.user));
  await moveSession(event, { grants: written });
  checked.set(event, Promise.resolve(false));
  noteIssued(event, written);
}

/** Per request: whether its check of the session's grants issued them again. */
const checked = new WeakMap<RequestEvent, Promise<boolean>>();

async function freshen(event: RequestEvent, user: User, grants: Grants): Promise<boolean> {
  if (!outdated(event, grants)) return false;
  await reissue(event, user);
  return true;
}

/**
 * Whether `grants` are issued again: they reached the age at which they are, at the time of the
 * request, by this server's clock alone, or their preset copies diverged from the catalog.
 * `clockTolerance` is for a read by another clock: it never delays the issue.
 */
function outdated(event: RequestEvent, grants: Grants): boolean {
  const { catalog, clockTolerance, maxAge } = authzSettings();
  const time = requestTime(event);
  if (maxAge !== undefined && time / 1000 >= grants.at + maxAge) return true;

  const told = diverged(catalog, grants, { now: () => time, clockTolerance });

  return (told?.presets.length ?? 0) > 0;
}

/**
 * Writes `user`'s grants to `event`'s session: `given` when handed in, else issued now. A session
 * that ended while the request ran, removed by a sign-out or moved under a new token, is left as
 * it is: nothing is written, and the request holds no grants.
 */
async function reissue(event: RequestEvent, user: User, given?: Grants): Promise<void> {
  const grants = given ?? (await issueFor(event, user));
  const written = await updateSession(event, { grants }).then(
    () => true,
    (error: unknown) => {
      if (isUnauthError(error, "ERR_SESSION_NONE")) return false;
      throw error;
    },
  );
  noteIssued(event, written ? grants : undefined);
}
