import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { frozenLists } from "./_internal/declarations.ts";
import { malformed, refuse, unknownPermission } from "./_internal/refuse.ts";
import { isPattern, isPermission, matchingPatterns } from "./_internal/vocabulary.ts";
import type { PreparedPlace } from "./place.ts";
import type { CatalogData, Permission, Subject, Time } from "./types.ts";

const prepared = new WeakMap<
  PreparedQuestion,
  { catalog: Catalog; plans: Map<Permission, Target> }
>();

/** A scalar requests one result. A list requests one result per item, in order. */
export type QuestionInput<P extends Permission = Permission> = P | readonly P[];

/** A permission request prepared for selection and evaluation. No subject, place, time or decision is bound. */
export interface PreparedQuestion<TInput extends QuestionInput = QuestionInput> {
  /** The original permission or a snapshot of the list, preserving order and duplicates. */
  readonly "input": Readonly<TInput>;
  /** Whether `input` explicitly requests this permission. Does not expand implications or check access. */
  "has"(permission: Permission): boolean;
  /**
   * Distinct candidate rule values for all requested permissions, including patterns and role names.
   * Use these for assignments, exclusions and denies. A match alone does not establish access.
   */
  readonly "values": readonly string[];
  /**
   * A lazy projection of the catalog for `input` only. It declares the distinct permissions that
   * could affect any answer, the explicit implication arrows between them and relevant role entries.
   * Reading `values` or passing the question to `can` or `could` does not build this projection.
   *
   * To evaluate elsewhere, pass this data to `prepareCatalog` and ask about `input` with the matching
   * evidence. Check the target against the full catalog first. This projection omits place structure
   * and unrelated declarations. Do not use it to validate writes or answer other questions.
   */
  readonly "catalog": Pick<CatalogData, "permissions" | "implies" | "roles">;
  /**
   * One entry per distinct requested permission. Inspect only. Mutating these indexes changes how
   * the reader evaluates this question. This property is not enumerable and can change without notice.
   * @internal
   */
  readonly "~internal": ReadonlyMap<
    Permission,
    {
      /** Concrete permissions with a declared path to this target, including the target. */
      readonly scope: ReadonlySet<Permission>;
      /** Exact and wildcard spellings mapped to the permissions they select within this scope. */
      readonly matches: ReadonlyMap<string, ReadonlySet<Permission>>;
    }
  >;
}

/**
 * Input for an application function that selects evidence. Extend it with application context.
 * Keep each question paired with its target and applicable relationships when batching.
 * The reader takes the resulting evidence, not this query.
 */
export interface EvidenceQuery {
  /** Whose access to check, not a list of assignment sources. */
  subject: Subject;
  /** One permission or a list at the same target. Use `question.values` to narrow a lookup. */
  question: PreparedQuestion;
  /** Omit for the root. Use `target.chain` for the exact covering keys. */
  target?: PreparedPlace;
  /** If selection depends on time, use the same instant in the returned evidence. */
  at?: Time;
}

export interface Target {
  scope: Set<Permission>;
  matches: Map<string, Set<Permission>>;
}

/**
 * Prepare one permission or an ordered list. Inspect `values` for selection, then pass the same
 * question to `can` or `could`. A list combines lookup values, not authorization decisions.
 * A reader with a different catalog evaluates `input` under its own declarations. This does not
 * update the original `values` or recover missing evidence. Pass the original object, not a spread
 * or JSON copy. Serializing the question reads its lazy `values` and `catalog` fields. Serialize
 * only `values` if you only need the lookup keys.
 * @throws `ERR_AUTHZ_QUESTION_INVALID`, `ERR_AUTHZ_MALFORMED`, `ERR_AUTHZ_PERMISSION_UNKNOWN`
 * or `ERR_AUTHZ_CATALOG_INVALID`.
 */
export function related<const TInput extends QuestionInput>(
  catalog: Catalog,
  input: TInput,
): PreparedQuestion<TInput>;
export function related(catalog: Catalog, input: QuestionInput): PreparedQuestion {
  const { names, parents, patterns } = indexOfCatalog(catalog);
  const request = isPermissionList(input) ? Object.freeze([...input]) : input;
  const targets = new Set(isPermissionList(request) ? request : [request]);
  for (const target of targets) checkPermission(patterns, target);

  // Selection needs one reverse walk over the union. Evaluation needs each target's own paths.
  let union: Set<Permission> | undefined;
  function permissions(): Set<Permission> {
    return (union ??= ancestors(parents, new Set(targets)));
  }

  const plans = new Map<Permission, Target>();
  for (const target of targets) {
    let scope: Set<Permission> | undefined;
    let matches: Map<string, Set<Permission>> | undefined;
    plans.set(target, {
      get scope() {
        return (scope ??=
          targets.size === 1 ? permissions() : ancestors(parents, new Set([target])));
      },
      get matches() {
        return (matches ??= matchPatterns(this.scope));
      },
    });
  }

  let values: readonly string[] | undefined;
  let projection: PreparedQuestion["catalog"] | undefined;
  const question: PreparedQuestion = {
    "input": request,
    "has"(permission) {
      return targets.has(permission);
    },
    get "values"() {
      if (values) return values;
      const keys = new Set<string>();
      for (const current of permissions()) {
        for (const pattern of matchingPatterns(current)) keys.add(pattern);
        for (const name of names.get(current) ?? []) keys.add(name);
      }
      values = Object.freeze([...keys]);
      return values;
    },
    get "catalog"() {
      return (projection ??= project(catalog, permissions(), this.values));
    },
    "~internal": plans,
  };
  Object.defineProperty(question, "has", { enumerable: false });
  Object.defineProperty(question, "~internal", { enumerable: false });
  prepared.set(question, { catalog, plans });
  return Object.freeze(question);
}

/** Array.isArray only narrows mutable arrays. The permission checks still validate each item. */
export function isPermissionList(
  input: QuestionInput | PreparedQuestion,
): input is readonly Permission[] {
  return Array.isArray(input);
}

export function targetsFor(
  catalog: Catalog,
  question: PreparedQuestion,
): Map<Permission, Target> | undefined {
  const data = prepared.get(question);
  if (!data) malformed("permission");
  return data.catalog === catalog ? data.plans : undefined;
}

/** Expand an already checked permission only when the evidence covers it. */
export function prepareTarget(parents: Map<Permission, Permission[]>, target: Permission): Target {
  const scope = ancestors(parents, new Set([target]));
  return { scope, matches: matchPatterns(scope) };
}

export function checkPermission(patterns: Map<string, Permission[]>, permission: Permission): void {
  if (!permission || typeof permission !== "string") {
    refuse("ERR_AUTHZ_QUESTION_INVALID", { reason: "missing" }, "Supply one concrete permission.");
  }
  if (!isPermission(permission)) {
    if (isPattern(permission))
      refuse(
        "ERR_AUTHZ_QUESTION_INVALID",
        { reason: "wildcard" },
        "Ask about a concrete permission, not a wildcard.",
      );
    malformed("permission");
  }
  if (!patterns.has(permission)) unknownPermission(permission);
}

function ancestors(
  parents: Map<Permission, Permission[]>,
  scope: Set<Permission>,
): Set<Permission> {
  for (const current of scope) {
    for (const parent of parents.get(current) ?? []) scope.add(parent);
  }
  return scope;
}

function matchPatterns(scope: Set<Permission>): Map<string, Set<Permission>> {
  const matches = new Map<string, Set<Permission>>();
  for (const current of scope) {
    for (const pattern of matchingPatterns(current)) {
      const entries = matches.get(pattern);
      if (entries) entries.add(current);
      else matches.set(pattern, new Set([current]));
    }
  }
  return matches;
}

function project(
  catalog: Catalog,
  scope: Set<Permission>,
  values: readonly string[],
): PreparedQuestion["catalog"] {
  const implies = new Map<Permission, Permission[]>();
  for (const source of scope) {
    const edges = catalog.implies?.[source]?.filter((target) => scope.has(target));
    if (edges?.length) implies.set(source, edges);
  }
  const roles = new Map<string, string[]>();
  if (catalog.roles) {
    const keys = new Set(values);
    for (const name of values) {
      if (!Object.hasOwn(catalog.roles, name)) continue;
      const entries = catalog.roles[name]?.filter((entry) =>
        keys.has(entry.startsWith("-") ? entry.slice(1) : entry),
      );
      if (entries) roles.set(name, entries);
    }
  }
  return Object.freeze({
    permissions: Object.freeze([...scope]),
    ...(implies.size ? { implies: frozenLists(implies) } : {}),
    ...(roles.size ? { roles: frozenLists(roles) } : {}),
  });
}
