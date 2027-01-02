import type { WebRequestEvent } from "../../n/request-event.ts";
import { configError, isRecord } from "../../_internal/shared.ts";
import { grantOf, type GrantEvidence, type MixedEvidence } from "../../z/grants.ts";
import { chainFor, type PreparedPlace } from "../../z/place.ts";
import {
  isPermissionList,
  type PreparedQuestion,
  type QuestionInput,
  targetsFor,
} from "../../z/question.ts";
import { instant, subjectKey } from "../../z/rules.ts";
import type { CatalogData, Decision, Evidence, Permission, Subject } from "../../z/types.ts";
import { type Authorization, catalogReader, type Name, serverCatalog } from "./authorization.ts";

type Awaitable<T> = T | Promise<T>;
type Facts =
  | (Omit<MixedEvidence, "subject" | "at"> & { grants?: never })
  | Omit<GrantEvidence, "subject" | "at">;
type Selection<P extends Permission> = {
  readonly question: PreparedQuestion<QuestionInput<P>>;
  readonly target?: PreparedPlace;
  readonly at: number;
};
export type SessionContext<S> = [S] extends [never]
  ? unknown
  : {
      session: { read(): Promise<S | undefined>; require(): Promise<S> };
    };

/** Each hook supplies only the information the caller has not established. */
export interface Resolvers<P extends Permission, S = never, E = WebRequestEvent> {
  /** Establish the default subject without selecting evidence. */
  subject?: (context: { event: E } & SessionContext<S>) => Awaitable<Subject>;
  /** Select evidence for an established subject. Never infer a different subject from the event. */
  evidence?: (context: {
    event: E;
    query: Selection<P> & { readonly subject: Subject };
  }) => Awaitable<Facts & { subject?: never; at?: never }>;
  /** Resolve both together instead of calling subject and evidence in sequence. */
  subjectWithEvidence?: (
    context: { event: E; query: Selection<P> } & SessionContext<S>,
  ) => Awaitable<Facts & { subject: Subject; at?: never }>;
}

/** A permission or ordered list checked asynchronously against application-selected evidence. */
export interface RequestCheck<T, P extends Permission> {
  (permission: P | PreparedQuestion<P>, target?: string | PreparedPlace): Promise<T>;
  (
    permissions: readonly P[] | PreparedQuestion<readonly P[]>,
    target?: string | PreparedPlace,
  ): Promise<T[]>;
  (
    input: QuestionInput<P> | PreparedQuestion<QuestionInput<P>>,
    target?: string | PreparedPlace,
  ): Promise<T | T[]>;
}

type Missing<H> = H extends (...args: never[]) => infer T
  ? Awaited<T> extends Omit<Evidence, "subject" | "at">
    ? never
    : undefined
  : never;

/** Both checks share one decision. Only evidence with grant coverage can leave a slot uncovered. */
export interface RequestAccess<P extends Permission, Miss extends undefined = undefined> {
  can: RequestCheck<boolean | Miss, P>;
  could: RequestCheck<Decision | Miss, P>;
}
type Current<P extends Permission, R> = (R extends { subject: unknown }
  ? { subject(): Promise<Subject> }
  : unknown) &
  (R extends { subjectWithEvidence: infer H }
    ? RequestAccess<P, Missing<H>>
    : R extends { subject: unknown; evidence: infer H }
      ? RequestAccess<P, Missing<H>>
      : unknown);

/** Bind a request only for the subject and evidence capabilities the application configured. */
export type RequestAuthorization<
  C extends CatalogData,
  R,
  E = WebRequestEvent,
> = Authorization<C> & {
  /** Discard this event's selections. The application still chooses where to read next. */
  reset(event: E): void;
  /** Ask as the current subject, or bind an explicit subject without reading the session. */
  for: (R extends { subject: unknown } | { subjectWithEvidence: unknown }
    ? (event: E) => Current<Name<C>, R>
    : unknown) &
    (R extends { evidence: infer H }
      ? (event: E, options: { subject: Subject }) => RequestAccess<Name<C>, Missing<H>>
      : unknown);
};

export interface SessionReader<S, E = WebRequestEvent> {
  read(event: E): Promise<S | undefined>;
  require(event: E): Promise<S>;
}
type Answer = Decision | undefined;
type Answers = Answer | Answer[];
type State = { checks: Map<string, Promise<Answers>>; subject?: Promise<Subject> };

/** Bind the application's hooks once. Creating a request handle performs no I/O. */
export function requestAuthorization<
  const C extends CatalogData,
  const R,
  S = never,
  E extends WebRequestEvent = WebRequestEvent,
>(
  data: C,
  resolve: Resolvers<Name<NoInfer<C>>, NoInfer<S>, E> & R,
  session?: SessionReader<S, E>,
  published?: string,
): RequestAuthorization<C, R, E>;
export function requestAuthorization(
  data: CatalogData,
  resolve: unknown,
  session?: SessionReader<unknown>,
  published?: string,
): object {
  checkResolvers(resolve);
  const { subject, evidence, subjectWithEvidence } = resolve;
  const catalog = serverCatalog(data, published);
  const reader = catalogReader(catalog);
  const states = new WeakMap<WebRequestEvent, State>();

  function prepare(input: QuestionInput | PreparedQuestion) {
    if (typeof input !== "object" || input === null || isPermissionList(input))
      return reader.related(input);
    // Foreign plans describe the issuer's vocabulary, not this catalog's lookup candidates.
    return targetsFor(catalog, input) ? input : reader.related(input.input);
  }

  function stateFor(event: WebRequestEvent) {
    let state = states.get(event);
    if (!state) {
      state = { checks: new Map() };
      states.set(event, state);
    }
    return state;
  }

  async function current(event: WebRequestEvent) {
    if (!subject) invalid("Configure authz.resolve.subject to resolve a subject alone.");
    const id = await subject({ event, ...sessionContext(event, session) });
    subjectKey(id);
    return id;
  }

  function bind(event: WebRequestEvent, options?: { subject: Subject }) {
    const explicit = options === undefined ? undefined : identity(options?.subject);
    if (explicit && !evidence)
      invalid("Configure authz.resolve.evidence to check an explicit subject.");
    if (!explicit && !subject && !subjectWithEvidence)
      invalid("Supply an explicit subject for this request.");

    function getSubject() {
      const state = stateFor(event);
      return (state.subject ??= current(event).catch((error) => {
        delete state.subject;
        throw error;
      }));
    }

    async function evaluate(query: Selection<Permission>) {
      let facts: Facts;
      let selected: Subject;
      if (!explicit && subjectWithEvidence) {
        const result = await subjectWithEvidence({
          event,
          ...sessionContext(event, session),
          query: { ...query },
        });
        if (!isRecord(result) || "at" in result)
          invalid("Return the subject and evidence without replacing the evaluation instant.");
        selected = result.subject;
        facts = result;
      } else {
        if (!evidence)
          invalid("Configure an evidence resolver before asking a permission question.");
        selected = explicit?.subject ?? (await current(event));
        const result = await evidence({ event, query: { ...query, subject: selected } });
        if (!isRecord(result) || "subject" in result || "at" in result)
          invalid("Return evidence without replacing the subject or evaluation instant.");
        facts = result;
      }

      // Spreading a resolver result would lose fields supplied by prototype getters.
      const { grants, rules, links, branches } = facts;
      const at = query.at;
      let bound: MixedEvidence | GrantEvidence;
      if (grants === undefined) {
        bound = { subject: selected, at, rules };
        if (links !== undefined) bound.links = links;
        if (branches !== undefined) bound.branches = branches;
      } else {
        bound = { subject: selected, at, grants: grantOf({ grants, rules, links, branches }) };
      }

      return reader.with(bound).could(query.question, query.target);
    }

    async function check(input: QuestionInput | PreparedQuestion, place?: string | PreparedPlace) {
      const question = prepare(input);
      const target = typeof place === "string" ? reader.place(place) : place;
      if (target !== undefined && typeof place !== "string") chainFor(catalog, target);
      if (isPermissionList(question.input) && !question.input.length) return [];

      // The resolver sees the original list. Never assemble it from independently timed answers.
      const key = JSON.stringify([explicit?.key, question.input, target?.key]);
      const { checks } = stateFor(event);
      const active = checks.get(key);
      if (active) return active;
      const result = evaluate({ question, at: instant(), ...(target && { target }) });
      checks.set(key, result);
      try {
        return await result;
      } catch (error) {
        checks.delete(key);
        throw error;
      }
    }

    async function can(input: QuestionInput | PreparedQuestion, place?: string | PreparedPlace) {
      const result = await check(input, place);
      return Array.isArray(result) ? result.map((item) => item?.allowed) : result?.allowed;
    }

    async function could(input: QuestionInput | PreparedQuestion, place?: string | PreparedPlace) {
      const result = await check(input, place);
      return Array.isArray(result) ? result.map(copy) : copy(result);
    }

    return {
      ...(!explicit && subject && { subject: getSubject }),
      ...((explicit || subjectWithEvidence || evidence) && { can, could }),
    };
  }

  return {
    ...reader,
    for: bind,
    reset(event: WebRequestEvent) {
      states.delete(event);
    },
  };
}

/** Bind only reads to this event. Do not copy the owner's mutation methods. */
export function sessionContext(
  event: WebRequestEvent,
  session?: SessionReader<unknown>,
): { session?: SessionContext<unknown>["session"] } {
  return session
    ? { session: { read: () => session.read(event), require: () => session.require(event) } }
    : {};
}

// Keep the cached answer private. A direct witness is still the application's original rule.
function copy(decision: Answer) {
  return decision && { ...decision };
}

// Capture once so the identity used to look up evidence is also the one used for reuse.
function identity(subject: Subject) {
  return { subject, key: subjectKey(subject) };
}

function checkResolvers(resolve: unknown): asserts resolve is Resolvers<Permission> {
  if (!isRecord(resolve) || !Object.keys(resolve).length)
    invalid("Provide at least one authz.resolve hook.");
  for (const name of Object.keys(resolve)) {
    if (
      !["subject", "evidence", "subjectWithEvidence"].includes(name) ||
      typeof resolve[name] !== "function"
    )
      invalid(`Provide a supported function for authz.resolve.${name}.`);
  }
}

function invalid(message: string): never {
  throw configError(message, { prefix: "[unauth/nitro]" });
}
