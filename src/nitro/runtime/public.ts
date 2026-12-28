import {
  decisionIndex,
  type DecisionReader,
  type PublicDecision,
} from "../../_internal/decisions.ts";
import { configError, isRecord } from "../../_internal/shared.ts";
import type { WebRequestEvent } from "../../n/request-event.ts";
import { malformed } from "../../z/_internal/refuse.ts";
import { type Grants, validateGrants } from "../../z/grants.ts";
import { subjectKey } from "../../z/rules.ts";
import type { Permission, Subject } from "../../z/types.ts";
import { sessionContext, type SessionContext, type SessionReader } from "./request.ts";

/** Selected facts, exact answers or both. Supply the correct subject before evaluating grants. */
export type PublicAccess<P extends Permission = Permission> = { subject?: Subject } & (
  | { grants: Grants; decisions?: readonly PublicDecision<P>[] }
  | { grants?: Grants | undefined; decisions: readonly PublicDecision<P>[] }
);

export type AccessProjection<E, A, S, P extends Permission> = (
  event: E,
  context: { authz: A } & SessionContext<S>,
) => PublicAccess<P> | undefined | Promise<PublicAccess<P> | undefined>;

type ReaderName<A> = A extends DecisionReader<infer P> ? P : never;

/** Add disclosure to the existing reader without invoking a resolver or reading a session. */
export function publicAuthorization<
  A extends DecisionReader,
  S = never,
  E extends WebRequestEvent = WebRequestEvent,
>(
  authz: A,
  project: AccessProjection<E, A, S, ReaderName<NoInfer<A>>>,
  session?: SessionReader<S, E>,
): A & { public(event: E): Promise<PublicAccess<ReaderName<A>> | undefined> };
export function publicAuthorization(
  authz: DecisionReader,
  project: unknown,
  session?: SessionReader<unknown>,
): object {
  checkProjection(project);
  return {
    ...authz,
    async public(event: WebRequestEvent) {
      const view = await project(event, { authz, ...sessionContext(event, session) });
      if (view === undefined) return undefined;
      if (!isRecord(view)) invalid("Return grants, decisions or undefined from authz.public.");
      const { subject, grants, decisions } = view;
      if (subject !== undefined) subjectKey(subject);
      if (grants === undefined && decisions === undefined)
        invalid("Return grants, decisions or undefined from authz.public.");

      return {
        ...(subject !== undefined && { subject }),
        ...(grants !== undefined && { grants: publicGrants(grants) }),
        ...(decisions !== undefined && {
          decisions: [...decisionIndex(authz, decisions).values()],
        }),
      };
    },
  };
}

function checkProjection(
  project: unknown,
): asserts project is AccessProjection<WebRequestEvent, DecisionReader, never, Permission> {
  if (typeof project !== "function") invalid("Provide a function for authz.public or omit it.");
}

// Keep every supplied fact, but not application claims, custom serializers or direct witnesses.
function publicGrants(value: unknown): Grants {
  if (!isRecord(value)) malformed("grants");
  const { v, s, k, b, c, iat, nbf, exp } = value;
  const grants = {
    v,
    s: list(s),
    k: list(k),
    b: list(b).map((layer) => {
      if (!isRecord(layer)) malformed("grants");
      const { r, l, b: children } = layer;
      if (!isRecord(r)) malformed("grants");
      return {
        r: Object.fromEntries(Object.entries(r).map(([key, rows]) => [key, list(rows).map(list)])),
        ...(l !== undefined && { l: list(l).map(list) }),
        ...(children !== undefined && { b: list(children) }),
      };
    }),
    ...(c !== undefined && {
      c: list(c).map((pair) => {
        const [ids, ...bounds] = list(pair);
        return [list(ids), ...bounds];
      }),
    }),
    ...(iat !== undefined && { iat }),
    ...(nbf !== undefined && { nbf }),
    ...(exp !== undefined && { exp }),
  };
  validateGrants(grants);
  return grants;
}

function list(value: unknown): unknown[] {
  if (!Array.isArray(value)) malformed("grants");
  return [...value];
}

function invalid(message: string): never {
  throw configError(message, { prefix: "[unauth/nitro]" });
}
