import type { RequestEvent } from "nuxt/server";
import { type Grants, issueGrants } from "unauth/z";
import { authz } from "#unauth/config";
import type { User } from "#unauth/types";
import { authzSettings } from "./authz.ts";
import { configError } from "./errors.ts";
import { getFunctions } from "./functions.ts";
import { grantsScope, readStatements } from "./statements.ts";
import { requestSeconds, requestTime } from "./time.ts";

/**
 * The grants of `user`, issued at the time of the request from one read of the statements, for
 * the bases the application gives. `undefined` with `grants` off, and for a user with no base:
 * nothing is read then.
 */
export async function issueFor(event: RequestEvent, user: User): Promise<Grants | undefined> {
  if (authz === false) return undefined;
  const { catalog, grants: settings } = authzSettings();
  if (settings === false) return undefined;
  const bases = await basesOf(event, user, settings.bases);
  if (bases.length === 0) return undefined;
  const time = requestTime(event);
  const read = await readStatements(
    event,
    user.id,
    grantsScope(bases, { at: requestSeconds(event) }),
  );
  return issueGrants(catalog, read, { bases, omit: settings.omit, now: () => time });
}

/** Keeps what `event` wrote into its session as grants: `undefined` when it wrote none. */
export function noteIssued(event: RequestEvent, grants: Grants | undefined): void {
  if (grants === undefined) issued.delete(event);
  else issued.set(event, grants);
}

/** The grants `event` wrote into its session, `undefined` when it wrote none. */
export function issuedGrants(event: RequestEvent): Grants | undefined {
  return issued.get(event);
}

/** Per request: the grants it wrote into its session. */
const issued = new WeakMap<RequestEvent, Grants>();

async function basesOf(
  event: RequestEvent,
  user: User,
  fallback: string[] | undefined,
): Promise<string[]> {
  const read = getFunctions().bases;
  if (read === undefined) return fallback ?? ["/"];
  const bases: unknown = await read(user, event);
  if (!Array.isArray(bases) || !bases.every((base) => typeof base === "string")) {
    throw configError(
      "`authz.grants.bases` in server/unauth.config.ts must return a list of place keys.",
    );
  }
  return bases;
}
