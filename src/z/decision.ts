import { type Catalog, indexOfCatalog } from "./catalog.ts";
import {
  type GrantEvidence,
  type GrantCoverage,
  type Grants,
  type MixedEvidence,
  grantOf,
  grantReader,
  issue,
} from "./grants.ts";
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
  checkPermission,
  isPermissionList,
  prepareTarget,
  related,
  targetsFor,
} from "./question.ts";
import { instant, subjectKey } from "./rules.ts";
import type { Decision, Evidence, Permission, Rule } from "./types.ts";

/** A bound reader. Integrations can narrow questions to their declared permissions. */
export interface Reader<C extends Catalog = Catalog, P extends Permission = Permission> {
  /** Prepare a target from ordered named segments, a tagged template or a stored key. */
  place: PlaceBuilder<C>;
  /** Prepare a permission or ordered list for selection and reuse with `can` or `could`. */
  related<const TInput extends QuestionInput<P>>(input: TInput): PreparedQuestion<TInput>;
  /** Snapshot every supplied fact. Coverage limits questions, not what the snapshot discloses. */
  // oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- accept applications' additional fields without transporting them
  issue<const T extends Evidence>(evidence: T, coverage?: GrantCoverage<P>): Grants;
  /** Include all applicable restrictions, even from groups that supply no assignments. */
  with<const T extends MixedEvidence | GrantEvidence>(
    evidence: T,
  ): {
    /** Returns `undefined` if any snapshot lacks coverage. Lists keep one result per item. */
    can: Check<T extends Evidence ? boolean : boolean | undefined, P>;
    /** A direct witness is the original rule. A grant witness contains reconstructed model fields only. */
    could: Check<T extends Evidence<infer TRule> ? Decision<TRule> : Decision | undefined, P>;
  };
}

/**
 * Bind a catalog, then supply evidence for one or more questions. No storage or membership lookup.
 * Each call reads the bound evidence at one instant and place. Keep it stable during the call.
 * Lists preserve order and duplicates. A refusal interrupts the call instead of returning partial results.
 * @throws `ERR_AUTHZ_CATALOG_INVALID` for an unprepared catalog.
 */
export function createReader<C extends Catalog>(catalog: C): Reader<C>;
export function createReader(catalog: Catalog) {
  return {
    place: bindPlace(catalog),
    related(input: QuestionInput) {
      return related(catalog, input);
    },
    issue(evidence: Evidence, coverage?: GrantCoverage) {
      return issue(catalog, evidence, coverage);
    },
    with(evidence: MixedEvidence | GrantEvidence) {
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

/**
 * A bound `can` or `could` call. `T` is the result for one permission, including `undefined` when coverage can be missing.
 * @throws `ERR_AUTHZ_QUESTION_INVALID`, `ERR_AUTHZ_PERMISSION_UNKNOWN`, `ERR_AUTHZ_PLACE_OUTSIDE`, `ERR_AUTHZ_ROLE_INVALID`, `ERR_AUTHZ_GRANTS_INACTIVE` or `ERR_AUTHZ_MALFORMED`.
 */
export interface Check<T, P extends Permission = Permission> {
  (permission: P | PreparedQuestion<P>, place?: string | PreparedPlace): T;
  (permissions: readonly P[] | PreparedQuestion<readonly P[]>, place?: string | PreparedPlace): T[];
  (
    request: QuestionInput<P> | PreparedQuestion<QuestionInput<P>>,
    place?: string | PreparedPlace,
  ): T | T[];
}

function ask<T>(
  catalog: Catalog,
  input: MixedEvidence | GrantEvidence,
  request: QuestionInput | PreparedQuestion,
  place: string | PreparedPlace | undefined,
  select: (decision: Decision) => T,
): T | undefined | (T | undefined)[] {
  if (!input || typeof input !== "object") malformed("rules");
  if (input.grants !== undefined) grantOf(input);
  else if (!Array.isArray(input.rules)) malformed("rules");
  const subject = subjectKey(input.subject);
  const at = instant(input.at);
  const { patterns, parents } = indexOfCatalog(catalog);
  const snapshot = grantReader(input.subject, at);
  let chain: Set<string> | undefined;
  let links: LinkIndex | undefined;
  let plans: Map<Permission, Target> | undefined;

  function answer(target: Permission): T | undefined {
    const plan = plans?.get(target);
    if (!plan) checkPermission(patterns, target);
    chain ??= chainFor(catalog, place);
    const evidence = input.grants === undefined ? input : snapshot(input.grants, target, chain);
    if (!evidence) return undefined;

    const { scope, matches } = plan ?? prepareTarget(parents, target);
    const decision = decide(catalog, evidence, {
      subject,
      target,
      scope,
      matches,
      chain,
      at,
      links,
      snapshot,
    });
    return decision && select(decision);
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
  const results: (T | undefined)[] = [];
  for (const permission of permissions) results.push(answer(permission));

  return results;
}

function decide(
  catalog: Catalog,
  evidence: MixedEvidence,
  question: Question,
): Decision | undefined {
  const { subject, target: permission, scope } = question;
  const { roles, parents } = indexOfCatalog(catalog);
  const root = readBranches(catalog, evidence, question);
  if (!root) return undefined;
  if (root.blocker) return { allowed: false, by: root.blocker };

  function supplies({ row, starts }: Assignment, reachable: Set<Permission>): boolean {
    if (starts.isDisjointFrom(reachable)) return false;
    const role = roles.get(row.value);
    return !role || contributes(parents, permission, reachable, role);
  }

  function find(
    layer: NonNullable<typeof root>,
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
