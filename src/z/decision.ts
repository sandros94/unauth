import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { type Question, enter, readBranches } from "./_internal/branches.ts";
import { contributes, remaining } from "./_internal/paths.ts";
import { malformed } from "./_internal/refuse.ts";
import {
  type Assignment,
  type Exclusions,
  type LinkIndex,
  applyExclusions,
  findLinked,
} from "./_internal/routes.ts";
import { type PlaceBuilder, type PreparedPlace, chainFor, place as bindPlace } from "./place.ts";
import {
  type PreparedQuestion,
  type QuestionInput,
  type Target,
  isPermissionList,
  prepareTarget,
  related,
  targetsFor,
} from "./question.ts";
import { instant, subjectKey } from "./rules.ts";
import type { Decision, Evidence, Permission, Rule } from "./types.ts";

/**
 * Bind a catalog, then supply evidence for one or more questions. No storage or membership lookup.
 * Each call reads the bound evidence at one instant and place. Keep it stable during the call.
 * Lists preserve order and duplicates. A refusal interrupts the call instead of returning partial results.
 * @throws `ERR_AUTHZ_CATALOG_INVALID` for an unprepared catalog.
 */
export function createReader<C extends Catalog>(
  catalog: C,
): {
  /** Prepare a target from ordered named segments, a tagged template or a stored key. */
  place: PlaceBuilder<C>;
  /** Prepare a permission or ordered list for selection and reuse with `can` or `could`. */
  related<const TInput extends QuestionInput>(input: TInput): PreparedQuestion<TInput>;
  /** Include all applicable restrictions, even from groups that supply no assignments. */
  with<const T extends Evidence>(
    evidence: T,
  ): {
    /** Check one permission or get one boolean per permission. A list is not an AND or OR. */
    can: Check<boolean>;
    /** Include an original surviving assignment or a matching deny governing the whole question. */
    could: Check<Decision<T extends Evidence<infer TRule> ? TRule : Rule>>;
  };
};
export function createReader(catalog: Catalog) {
  return {
    place: bindPlace(catalog),
    related(input: QuestionInput) {
      return related(catalog, input);
    },
    with(evidence: Evidence) {
      return {
        can(request: QuestionInput | PreparedQuestion, target?: string | PreparedPlace) {
          return ask(catalog, evidence, request, target, (decision) => decision.allowed);
        },
        could(request: QuestionInput | PreparedQuestion, target?: string | PreparedPlace) {
          return ask(catalog, evidence, request, target, (decision) => decision);
        },
      };
    },
  };
}

/** @throws `ERR_AUTHZ_QUESTION_INVALID`, `ERR_AUTHZ_PERMISSION_UNKNOWN`, `ERR_AUTHZ_PLACE_OUTSIDE`, `ERR_AUTHZ_ROLE_INVALID` or `ERR_AUTHZ_MALFORMED`. */
interface Check<T> {
  (permission: Permission | PreparedQuestion<Permission>, place?: string | PreparedPlace): T;
  (
    permissions: readonly Permission[] | PreparedQuestion<readonly Permission[]>,
    place?: string | PreparedPlace,
  ): T[];
  (request: QuestionInput | PreparedQuestion, place?: string | PreparedPlace): T | T[];
}

function ask<T>(
  catalog: Catalog,
  evidence: Evidence,
  request: QuestionInput | PreparedQuestion,
  place: string | PreparedPlace | undefined,
  select: (decision: Decision) => T,
): T | T[] {
  if (!Array.isArray(evidence?.rules)) malformed("rules");
  const subject = subjectKey(evidence.subject);
  const at = instant(evidence.at);
  let chain: Set<string> | undefined;
  let links: LinkIndex | undefined;
  let plans: Map<Permission, Target> | undefined;

  function answer(target: Permission): T {
    const { scope, matches } = plans?.get(target) ?? prepareTarget(catalog, target);
    chain ??= chainFor(catalog, place);
    return select(decide(catalog, evidence, { subject, target, scope, matches, chain, at, links }));
  }

  let permissions: QuestionInput;
  if (typeof request === "object" && request !== null && !isPermissionList(request)) {
    plans = targetsFor(catalog, request);
    permissions = request.input;
  } else {
    permissions = request;
  }
  if (!isPermissionList(permissions)) return answer(permissions);
  if (permissions.length > 1) links = new Map();
  const results: T[] = [];
  for (const permission of permissions) results.push(answer(permission));

  return results;
}

function decide(catalog: Catalog, evidence: Evidence, question: Question): Decision {
  const { subject, target: permission, scope } = question;
  const { roles, parents } = indexOfCatalog(catalog);
  const root = readBranches(catalog, evidence, question);
  if (root.blocker) return { allowed: false, by: root.blocker };

  function supplies({ row, starts }: Assignment, reachable: Set<Permission>): boolean {
    if (starts.isDisjointFrom(reachable)) return false;
    const role = roles.get(row.value);
    return !role || contributes(parents, permission, reachable, role);
  }

  function find(
    layer: typeof root,
    common: Set<Permission>,
    excluded: Exclusions,
  ): Rule | undefined {
    const { assignments, sources } = layer;
    if (sources) {
      return findLinked(subject, sources, assignments, {
        excluded,
        parents,
        target: permission,
        scope: common,
        supplies,
      });
    }

    // With direct sources the route contains only the subject and the assignment's source.
    const personal = excluded.get(subject);
    for (const assignment of assignments) {
      const { row, source, depth } = assignment;
      const local = source === subject ? undefined : excluded.get(source);
      const reachable = applyExclusions(parents, permission, common, depth, local, personal);
      if (supplies(assignment, reachable)) return row;
    }
    return undefined;
  }

  const common = remaining(parents, permission, scope, root.denied);
  const by = find(root, common, root.excluded);
  if (by) return { allowed: true, by };
  if (!root.children.length) return { allowed: false };

  const pending = [{ layer: root, scope: common, excluded: root.excluded }];
  while (true) {
    const step = pending.pop();
    if (!step) return { allowed: false };
    for (const child of step.layer.children) {
      if (child.blocker) continue;
      const next = remaining(parents, permission, step.scope, child.denied);
      const excluded = enter(child, next, step.excluded);
      if (!excluded) continue;
      const row = find(child, next, excluded);
      if (row) return { allowed: true, by: row };
      if (child.children.length) pending.push({ layer: child, scope: next, excluded });
    }
  }
}
