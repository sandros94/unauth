import { configError, isRecord } from "../../_internal/shared.ts";
import type { WebRequestEvent } from "../../n/request-event.ts";
import { malformed } from "../../z/_internal/refuse.ts";
import { type Grants, validateGrants } from "../../z/grants.ts";
import type { PreparedPlace } from "../../z/place.ts";
import { subjectKey } from "../../z/rules.ts";
import type { Permission, PlaceKey, Subject } from "../../z/types.ts";
import { sessionContext, type SessionContext, type SessionReader } from "./request.ts";

type Answers<P> = readonly { permission: P; place?: PlaceKey; allowed: boolean }[];

/** Selected facts, exact answers or both. Supply the correct subject before evaluating grants. */
export type PublicAccess<P extends Permission = Permission> = { subject?: Subject } & (
  | { grants: Grants; decisions?: Answers<P> }
  | { grants?: Grants | undefined; decisions: Answers<P> }
);

export type AccessProjection<E, A, S, P extends Permission> = (
  event: E,
  context: { authz: A } & SessionContext<S>,
) => PublicAccess<P> | undefined | Promise<PublicAccess<P> | undefined>;

interface Reader<P extends Permission = Permission> {
  isPermission(value: unknown): value is P;
  place(key: string): PreparedPlace;
}

type ReaderName<A> = A extends Reader<infer P> ? P : never;

/** Add disclosure to the existing reader without invoking a resolver or reading a session. */
export function publicAuthorization<
  A extends Reader,
  S = never,
  E extends WebRequestEvent = WebRequestEvent,
>(
  authz: A,
  project: AccessProjection<E, A, S, ReaderName<NoInfer<A>>>,
  session?: SessionReader<S, E>,
): A & { public(event: E): Promise<PublicAccess<ReaderName<A>> | undefined> };
export function publicAuthorization(
  authz: Reader,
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
        ...(decisions !== undefined && { decisions: publicAnswers(authz, decisions) }),
      };
    },
  };
}

function checkProjection(
  project: unknown,
): asserts project is AccessProjection<WebRequestEvent, Reader, never, Permission> {
  if (typeof project !== "function") invalid("Provide a function for authz.public or omit it.");
}

function publicAnswers(authz: Reader, decisions: Answers<Permission>) {
  if (!Array.isArray(decisions)) invalid("Return an array of decisions from authz.public.");
  const result = [];
  const seen = new Set<string>();
  for (const decision of decisions) {
    if (!isRecord(decision)) invalid("Return an object for each public decision.");
    const { permission, place, allowed } = decision;
    if (!authz.isPermission(permission) || typeof allowed !== "boolean")
      invalid("Give each public decision a declared permission and a boolean allowed value.");
    if (place !== undefined && typeof place !== "string")
      invalid("Use a canonical place key in a public decision.");
    const key = place === undefined ? "/" : authz.place(place).key;
    const pair = JSON.stringify([permission, key]);
    if (seen.has(pair)) invalid("Return only one decision per permission and place.");
    seen.add(pair);
    result.push({ permission, ...(place !== undefined && { place: key }), allowed });
  }
  return result;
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
