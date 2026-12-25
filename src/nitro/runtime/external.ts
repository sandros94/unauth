import { configError } from "../../_internal/shared.ts";
import type { WebRequestEvent } from "../../n/request-event.ts";
import { conflictError } from "../../session/_internal/errors.ts";
import { requireSignedIn } from "./managed.ts";
import type { SessionContents } from "./session.ts";

type Contents = SessionContents<unknown, unknown>;
type Current = Contents & { id?: string };
type MaybeSession = Current | null | undefined;

/** An external owner controls validity, storage, delivery and disclosure. */
export interface ExternalOwner<E, Result = unknown> {
  read?(event: E): MaybeSession | Promise<MaybeSession>;
  create?(event: E, contents: Contents): Result;
  /** Atomically check the previous authenticated instance again when replacing it. */
  replace?(event: E, previous: Current & { id: string }, contents: Contents): Result;
}

export type ExternalActions<E, O> = (O extends { read(event: E): infer R }
  ? {
      sessionRead(event: E): Promise<NonNullable<Awaited<R>> | undefined>;
      sessionRequire(event: E): Promise<NonNullable<Awaited<R>>>;
    }
  : unknown) &
  (O extends { create(event: E, contents: infer C): infer R }
    ? {
        sessionCreate(event: E, contents: C): Promise<Awaited<R>>;
      }
    : unknown) &
  (O extends { replace(event: E, previous: infer _P, contents: infer C): infer R }
    ? {
        sessionReplace(event: E, expected: { id: string }, contents: C): Promise<Awaited<R>>;
      }
    : unknown);

/** Share only pending reads. The application can change its own session outside these utilities. */
export function externalSessions<O extends ExternalOwner<WebRequestEvent>>(
  owner: O,
): ExternalActions<WebRequestEvent, O>;
export function externalSessions(owner: ExternalOwner<WebRequestEvent>) {
  const prefix = "[unauth/session]";
  for (const name of ["read", "create", "replace"] as const) {
    if (name in owner && typeof owner[name] !== "function")
      throw configError(`Provide a function for session.external.${name} or omit it.`, { prefix });
  }
  const read = owner.read?.bind(owner);
  const create = owner.create?.bind(owner);
  const replace = owner.replace?.bind(owner);
  if (!owner.read && (!owner.create || owner.replace))
    throw configError("Provide external.read for replacement or external.create for sign-in.", {
      prefix,
    });
  const pending = new WeakMap<WebRequestEvent, Promise<Current | undefined>>();
  function sessionRead(event: WebRequestEvent) {
    const active = pending.get(event);
    if (active) return active;
    const result = Promise.resolve()
      .then(() => read?.(event))
      .then((current) => {
        if (current === null || current === undefined) return undefined;
        if (current.user === null || current.user === undefined)
          throw configError("Return an authenticated user or no session from external.read.", {
            prefix,
          });
        return current;
      })
      .finally(() => {
        if (pending.get(event) === result) pending.delete(event);
      });
    pending.set(event, result);
    return result;
  }
  async function sessionRequire(event: WebRequestEvent) {
    return requireSignedIn(await sessionRead(event));
  }
  async function sessionCreate(event: WebRequestEvent, contents: Contents) {
    try {
      return await create?.(event, contents);
    } finally {
      pending.delete(event);
    }
  }
  async function sessionReplace(
    event: WebRequestEvent,
    expected: { id: string },
    contents: Contents,
  ) {
    const previous = await sessionRequire(event);
    const { id } = previous;
    if (!id || typeof id !== "string" || id !== expected.id) throw conflictError(prefix, "replace");
    try {
      return await replace?.(event, { ...previous, id }, contents);
    } finally {
      pending.delete(event);
    }
  }
  return {
    ...(read ? { sessionRead, sessionRequire } : {}),
    ...(create ? { sessionCreate } : {}),
    ...(replace ? { sessionReplace } : {}),
  };
}
