import { configError, isRecord } from "../../_internal/shared.ts";
import { UnauthError } from "../../error.ts";
import type { WebRequestEvent } from "../../n/request-event.ts";
import { defineOpaqueSession } from "../../session/opaque-session.ts";
import type { OpaqueSessionRecord } from "../../session/opaque-store.ts";
import type {
  AuthSession,
  OpaqueOptions,
  SessionActions,
  SessionContents,
  SessionEdit,
} from "./session.ts";

/** Bind the store once. Each store operation still resolves the event's current transaction. */
export function opaqueSessions<E extends WebRequestEvent, U, D>(
  config: OpaqueOptions<E, U, D>,
): SessionActions<E, U, D> {
  const { store, maxAge, token, name, cookie } = config;
  if (!store || !maxAge || config.beforeReplace !== undefined) {
    throw configError("Provide a store and a finite maxAge. Coordinate replacement in the store.", {
      prefix: "[unauth/session]",
    });
  }
  const sessions = defineOpaqueSession<SessionContents<U, D>, E>({
    store,
    maxAge,
    token,
    name,
    cookie,
  });
  const sessionRead = async (event: E) => {
    const record = await sessions.use(event).record;
    return record.id === undefined ? undefined : fromRecord(record);
  };

  return {
    sessionRead,
    async sessionRequire(event) {
      return requireSignedIn(await sessionRead(event));
    },
    async sessionCreate(event, contents) {
      return fromRecord(await sessions.use(event).create(sessionContents(contents)));
    },
    async sessionUpdate(event, edit, options) {
      return fromRecord(
        await sessions.use(event).update(sessionEdit(edit), { renew: options?.renew }),
      );
    },
    async sessionRotateToken(event, options) {
      return fromRecord(await sessions.use(event).rotate(undefined, { renew: options?.renew }));
    },
    async sessionReplace(event, previous, contents) {
      return fromRecord(await sessions.use(event).replace(previous.id, sessionContents(contents)));
    },
    async sessionClear(event) {
      await sessions.use(event).clear();
    },
  };
}

/** Only copy the declared fields. Structural typing alone does not remove extra properties. */
export function sessionContents<U, D>(value: SessionContents<U, D>): SessionContents<U, D> {
  if (!isRecord(value) || value.user === null || value.user === undefined)
    throw configError("Provide a user to establish an authenticated session.", {
      prefix: "[unauth/session]",
    });
  const { user, data, grants } = value;
  const contents: SessionContents<U, D> = { user };
  if (data !== undefined) contents.data = data;
  if (grants !== undefined) contents.grants = grants;
  return structuredClone(contents);
}

export function sessionEdit<D>(edit: SessionEdit<D>): SessionEdit<D> {
  const input: unknown = edit;
  if (!isRecord(input) || Object.keys(input).some((key) => key !== "data" && key !== "grants")) {
    throw configError("Update only data or grants. Start a new session to change accounts.", {
      prefix: "[unauth/session]",
    });
  }

  // Read only the supported fields. A getter on the prototype is still an explicit edit.
  const patch: SessionEdit<D> = {};
  if ("data" in edit) patch.data = edit.data;
  if ("grants" in edit) patch.grants = edit.grants;

  return structuredClone(patch);
}

export function requireSignedIn<T>(value: T | undefined): T {
  if (value === undefined)
    throw new UnauthError(
      "[unauth/session] Sign in before continuing.",
      "ERR_AUTHN_UNAUTHENTICATED",
      { status: 401 },
    );
  return value;
}

function fromRecord<U, D>(record: OpaqueSessionRecord<SessionContents<U, D>>): AuthSession<U, D> {
  const { id, createdAt, absoluteExpiresAt, credential } = record;
  if (absoluteExpiresAt === undefined || credential.expiresAt === undefined)
    throw configError("Managed sessions require both deadlines.", { prefix: "[unauth/session]" });
  return {
    ...sessionContents(record.data),
    id,
    createdAt,
    expiresAt: absoluteExpiresAt,
    credential: { issuedAt: credential.issuedAt, expiresAt: credential.expiresAt },
  };
}
