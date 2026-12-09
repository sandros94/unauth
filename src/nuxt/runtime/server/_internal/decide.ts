import type { RequestEvent } from "nuxt/server";
import { type Decision, type Question, ask, assertQuestion, could } from "unauth/z";
import type { Permission, User } from "#unauth/types";
import { authzSettings } from "./authz.ts";
import { sessionGrants } from "./grants.ts";
import { type StatementsReader, narrowedReader } from "./statements.ts";
import { requestTime } from "./time.ts";

/** What a decision reads: the session's grants, the statements, or both, grants first. */
export interface DecideSources {
  grants: boolean;
  /** The application's `statements`, which the build made sure it has with a catalog. */
  statements: boolean;
  /** How the statements are read. Absent: one read narrowed to what is asked, shared with nothing. */
  read?: StatementsReader;
}

/** Grants first, then the statements for what they do not cover. */
export function bothSources(): DecideSources {
  return { grants: true, statements: true };
}

/**
 * Answers `questions` for `user` at the time of the request, in the order asked. Every question is
 * checked against the catalog first. The session's grants answer what they cover, read with
 * `clockTolerance`, then one read of the statements, through `sources.read`, answers the rest.
 * Without a source that covers it, a question is not allowed and not covered.
 */
export async function decide(
  event: RequestEvent,
  user: User | undefined,
  questions: readonly Question<Permission>[],
  sources: DecideSources,
): Promise<Decision[]> {
  const { catalog, clockTolerance } = authzSettings();
  for (const question of questions) assertQuestion(catalog, question);
  if (user === undefined || questions.length === 0) {
    return questions.map(() => ({ allowed: false, covered: sources.statements }));
  }

  const time = requestTime(event);
  const now = () => time;
  const grants = sources.grants ? await sessionGrants(event) : undefined;
  const decisions: (Decision | undefined)[] = questions.map((question) => {
    if (grants === undefined) return undefined;
    const decision = could(catalog, grants, question, { now, clockTolerance });
    return decision.covered ? decision : undefined;
  });

  const uncovered = questions.filter((_, index) => decisions[index] === undefined);
  if (sources.statements && uncovered.length > 0) {
    const reader = sources.read ?? narrowedReader();
    const read = await reader.read(event, user.id, uncovered);
    questions.forEach((question, index) => {
      decisions[index] ??= ask(catalog, read, question, { now });
    });
  }

  return decisions.map((decision) => decision ?? { allowed: false, covered: false });
}
