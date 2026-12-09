import { type RequestEvent, createError } from "nuxt/server";
import type { Decision, Grants, Question } from "unauth/z";
import type { Permission } from "#unauth/types";
import { type DecideSources, bothSources, decide } from "../_internal/decide.ts";
import { answered } from "../_internal/errors.ts";
import { reissueGrants } from "../_internal/grants.ts";
import { getUser, requireUser } from "./user.ts";

/**
 * Answers `question` from the session's grants alone, without the statements. Nobody signed in,
 * or no grants: not allowed and not covered.
 */
export async function could(
  event: RequestEvent,
  question: Question<Permission>,
): Promise<Decision> {
  return one(event, question, { grants: true, statements: false });
}

/** Options of {@link authorize} and {@link answers}. */
export interface AuthorizeOptions {
  /**
   * Asks the statements even where the grants cover the place. For a route that writes: grants
   * answer as the statements stood when they were issued, so a permission removed since would
   * still pass.
   * @default false
   */
  fresh?: boolean;
}

/**
 * Gates a route on `question`: the grants when they cover the place, the statements otherwise,
 * and the statements alone with `fresh`. Returns the
 * decision when it allows.
 * @throws a `401` with `ERR_AUTHN_UNAUTHENTICATED` as `data.code` when nobody is signed in.
 * @throws a plain `403` when the decision does not allow.
 */
export async function authorize(
  event: RequestEvent,
  question: Question<Permission>,
  options?: AuthorizeOptions,
): Promise<Decision> {
  await requireUser(event);
  const decision = await one(event, question, sourcesOf(options));
  if (!decision.allowed) throw createError({ status: 403, statusText: "Forbidden" });
  return decision;
}

/**
 * Answers each of `questions` as {@link authorize} would, in the order asked, with one read of the
 * statements for all those the grants do not answer, and never throws for a decision that does not
 * allow. Nobody signed in: none is allowed. A route's read: it shares nothing with the reads of
 * the page render.
 *
 * @example
 * const decisions = await answers(event, channels.map(({ place }) => ({ permission: "channel:view", place })));
 * const shown = channels.filter((_, index) => decisions[index]?.allowed);
 */
export async function answers(
  event: RequestEvent,
  questions: readonly Question<Permission>[],
  options?: AuthorizeOptions,
): Promise<Decision[]> {
  const user = await getUser(event);
  return answered(() => decide(event, user, questions, sourcesOf(options)));
}

/**
 * Writes the signed-in user's grants to the session again, for the application to call after it
 * wrote something that changes what that user holds: issued from one read of the statements, or
 * `grants` when the route built them from statements it already read, and nothing is read then.
 * Nothing with `grants` off or nobody signed in.
 */
export function refreshGrants(event: RequestEvent, grants?: Grants): Promise<void> {
  return answered(() => reissueGrants(event, grants));
}

function sourcesOf(options: AuthorizeOptions | undefined): DecideSources {
  return options?.fresh ? { grants: false, statements: true } : bothSources();
}

async function one(
  event: RequestEvent,
  question: Question<Permission>,
  sources: DecideSources,
): Promise<Decision> {
  const user = await getUser(event);
  const [decision] = await answered(() => decide(event, user, [question], sources));

  return decision ?? { allowed: false, covered: false };
}
