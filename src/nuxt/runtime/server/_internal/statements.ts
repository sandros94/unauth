import type { RequestEvent } from "nuxt/server";
import {
  type Catalog,
  type Question,
  type RelatedValues,
  type SubjectStatements,
  placeChain,
  placeRange,
  relatedValues,
} from "unauth/z";
import type { StatementsRead, StatementsScope } from "../utils/config.ts";
import { authzSettings } from "./authz.ts";
import { configError } from "./errors.ts";
import { required } from "./functions.ts";
import { requestSeconds } from "./time.ts";

/**
 * What the application's `statements` returns for `subject` under `scope`.
 * @throws `ERR_UNAUTH_CONFIG_INVALID` when it returns no list of statements.
 */
export async function readStatements(
  event: RequestEvent,
  subject: string,
  scope: StatementsScope,
): Promise<SubjectStatements> {
  const { statements, roles } = await fetchRead(event, subject, scope);
  return { subject, statements, ...(roles ? { roles } : {}) };
}

/** Reads the statements one decision asks, at the time of the request. */
export interface StatementsReader {
  /** Reads the statements of `subject` that one decision about `questions` asks. */
  read(
    event: RequestEvent,
    subject: string,
    questions: readonly Question[],
  ): Promise<SubjectStatements>;
}

/** One read narrowed to each list of questions, shared with nothing: how the server utils read. */
export function narrowedReader(): StatementsReader {
  return {
    read: (event, subject, questions) =>
      readStatements(
        event,
        subject,
        questionScope(authzSettings().catalog, questions, { at: requestSeconds(event) }),
      ),
  };
}

/** The keys a statement must sit at to bear on `questions`: the chains of their places. */
export function questionsChain(questions: readonly Question[]): string[] {
  const chain = new Set<string>();
  for (const { place = "/" } of questions) for (const key of placeChain(place)) chain.add(key);
  return [...chain];
}

/** The scope of one read at `at` serving `questions`: the chains of their places, and the values of their permissions. */
export function questionScope(
  catalog: Catalog,
  questions: readonly Question[],
  options: { at: number },
): StatementsScope {
  const permissions = new Set(questions.map(({ permission }) => permission));

  return {
    for: "question",
    at: options.at,
    chain: questionsChain(questions),
    under: [],
    values: merged([...permissions].map((name) => relatedValues(catalog, name))),
  };
}

/** The scope of the read at `at` grants are issued from, for `bases`. */
export function grantsScope(bases: readonly string[], options: { at: number }): StatementsScope {
  const chain = new Set<string>();
  for (const base of bases) for (const key of placeChain(base)) chain.add(key);
  return {
    for: "grants",
    at: options.at,
    chain: [...chain],
    under: bases.map((base) => placeRange(base)),
  };
}

async function fetchRead(
  event: RequestEvent,
  subject: string,
  scope: StatementsScope,
): Promise<StatementsRead> {
  const read = await required("statements")(subject, scope, event);
  if (
    typeof read !== "object" ||
    read === null ||
    !Array.isArray(read.statements) ||
    (read.roles !== undefined && !Array.isArray(read.roles))
  ) {
    throw configError(
      "`authz.statements` in server/unauth.config.ts must return `{ statements, roles? }`, each a list.",
    );
  }
  return read;
}

function merged(all: RelatedValues[]): RelatedValues {
  if (all.length === 1 && all[0]) return all[0];
  const union = (pick: (values: RelatedValues) => string[]) =>
    [...new Set(all.flatMap(pick))].toSorted();
  return {
    allow: union((values) => values.allow),
    deny: union((values) => values.deny),
    exclude: union((values) => values.exclude),
    presets: union((values) => values.presets),
  };
}
