import type { RequestEvent } from "nuxt/server";
import {
  type OpaqueSession,
  type OpaqueSessionDefinition,
  type SessionDefinition,
  type SessionManager,
  type WebSessionEvent,
  defineJWESession,
  defineOpaqueSession,
} from "unauth/session";
import { authz, session as settings } from "#unauth/config";
import type { UnauthSessionData, User } from "#unauth/types";
import { configError } from "./errors.ts";
import { required } from "./functions.ts";
import { issueFor, noteIssued } from "./issue.ts";
import { secretKey } from "./keys.ts";

/** A session of either kind, before the generated types narrow it to the configured one. */
export type AnySession = SessionManager<UnauthSessionData> | OpaqueSession<UnauthSessionData>;

/** How a caller reads the session of a request. */
export interface SessionReadOptions {
  /**
   * The caller writes or ends the session in this request. A roll due at this read is held back:
   * that write is the roll, or leaves nothing to roll.
   */
  writes?: boolean;
}

/**
 * The session of `event`, of the configured kind, defined on the first call.
 * @throws `ERR_UNAUTH_CONFIG_INVALID` with `session.kind: "external"`.
 */
export async function sessionOf(
  event: WebSessionEvent,
  options: SessionReadOptions = {},
): Promise<AnySession> {
  if (settings === false) {
    throw configError(
      'This application has `session.kind: "external"`: the module keeps no session to read or write.',
    );
  }
  if (settings.kind === "opaque") return (opaque ??= defineOpaque(settings)).use(event);
  if (options.writes) writers.add(event);
  return (await jweDefinition(settings)).use(event);
}

/** What `event`'s session holds when it holds a user, `undefined` otherwise. */
export async function sessionData(
  event: WebSessionEvent,
  options?: SessionReadOptions,
): Promise<UnauthSessionData | undefined> {
  const session = await sessionOf(event, options);
  const data = "record" in session ? (await session.record).data : session.data;
  return isUser(data?.user) ? data : undefined;
}

/** The user `event`'s session holds, `undefined` without a session or with data that is not one. */
export async function sessionUser(event: WebSessionEvent): Promise<User | undefined> {
  return (await sessionData(event))?.user;
}

/** Starts a session for `user` on `event`, with its `grants` when given, replacing the one it had. */
export async function startSession(
  event: WebSessionEvent,
  user: User,
  grants?: UnauthSessionData["grants"],
): Promise<void> {
  if (!isUser(user)) {
    throw configError("A session needs a user with a non-empty string `id`.");
  }
  const session = await sessionOf(event, { writes: true });
  await session.clear();
  await session.update({ user, signedInAt: Date.now(), ...(grants ? { grants } : {}) });
}

/** Writes `data` into `event`'s session, merged with what it holds. */
export async function updateSession(
  event: WebSessionEvent,
  data: Partial<UnauthSessionData>,
): Promise<void> {
  const session = await sessionOf(event, { writes: true });
  await session.update(data);
}

/** Ends `event`'s session. */
export async function endSession(event: WebSessionEvent): Promise<void> {
  const session = await sessionOf(event, { writes: true });
  await session.clear();
}

/**
 * Moves `event`'s session under a new token, `data` merged with what it holds in the same write.
 * @throws `ERR_UNAUTH_CONFIG_INVALID` for a session that is not of `kind: "opaque"`.
 */
export async function moveSession(
  event: WebSessionEvent,
  data?: Partial<UnauthSessionData>,
): Promise<void> {
  const session = await sessionOf(event);
  if (!("rotate" in session)) {
    throw configError('Only a session of `kind: "opaque"` moves under a new token.');
  }
  await session.rotate(data);
}

/** Whether `value` has the one member every user has: a non-empty string `id`. */
export function isUser(value: unknown): value is User {
  return (
    typeof value === "object" &&
    value !== null &&
    "id" in value &&
    typeof value.id === "string" &&
    value.id !== ""
  );
}

type Settings = Exclude<typeof settings, false>;

let opaque: OpaqueSessionDefinition<UnauthSessionData> | undefined;
let jwe: Promise<SessionDefinition<UnauthSessionData>> | undefined;

/** The requests whose first read of the session came from a caller that writes or ends it. */
const writers = new WeakSet<WebSessionEvent>();

function jweDefinition(
  options: Extract<Settings, { kind: "jwe" }>,
): Promise<SessionDefinition<UnauthSessionData>> {
  if (jwe === undefined) {
    jwe = defineJwe(options);
    jwe.catch(() => (jwe = undefined));
  }
  return jwe;
}

async function defineJwe(
  options: Extract<Settings, { kind: "jwe" }>,
): Promise<SessionDefinition<UnauthSessionData>> {
  const { name, maxAge, rolling } = options;
  return defineJWESession<UnauthSessionData>({
    key: await secretKey("unauth:session"),
    name,
    ...(maxAge === undefined ? {} : { maxAge }),
    ...(rolling === undefined ? {} : { rolling, hooks: { onRead: rollWithGrants } }),
  });
}

/**
 * What a read does when the session's roll is due. A caller that writes or ends the session
 * itself gets the roll held back, and nothing is issued. Otherwise, with `grants` on, the user's
 * grants are issued again and written as that roll, in its one cookie. When they cannot be
 * issued, or the event is no request the statements can be read for, the roll is held back: the
 * session stays as it is, and the next request finds the roll due again. Grants that could not
 * be issued are warned about, with what was thrown. An event that is no request is expected, and
 * silent.
 */
async function rollWithGrants(read: {
  session: SessionManager<UnauthSessionData>;
  roll: { readonly due: boolean; readonly skip: () => void };
  event: WebSessionEvent;
}): Promise<void> {
  const { session, roll, event } = read;
  if (!roll.due) return;
  if (writers.has(event)) {
    roll.skip();
    return;
  }
  if (authz === false || authz.grants === false) return;
  const { user } = session.data;
  if (!isUser(user)) return;
  if (!isRequestEvent(event)) {
    roll.skip();
    return;
  }
  try {
    const grants = await issueFor(event, user);
    await session.update({ grants });
    noteIssued(event, grants);
  } catch (error) {
    roll.skip();
    console.warn(
      "[unauth] A session was not rolled: its grants could not be issued. The next request tries again.",
      error,
    );
  }
}

function isRequestEvent(event: WebSessionEvent): event is WebSessionEvent & RequestEvent {
  return "req" in event && event.req instanceof Request && "url" in event;
}

function defineOpaque(
  options: Extract<Settings, { kind: "opaque" }>,
): OpaqueSessionDefinition<UnauthSessionData> {
  const { name, maxAge, idle } = options;
  return defineOpaqueSession<UnauthSessionData>({
    store: required("store"),
    name,
    ...(maxAge === undefined ? {} : { maxAge }),
    ...(idle === undefined ? {} : { idle }),
  });
}
