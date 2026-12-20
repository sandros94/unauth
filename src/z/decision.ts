import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { contributes, remaining } from "./_internal/paths.ts";
import { malformed } from "./_internal/refuse.ts";
import { matchingPatterns } from "./_internal/vocabulary.ts";
import { placeChain } from "./place.ts";
import { wanted } from "./question.ts";
import { checkFields, checkSubject, instant, knownValue, statementPlace } from "./statements.ts";
import type { Decision, Permission, Statement, Statements } from "./types.ts";

/**
 * Does the supplied evidence authorize this one operation? No store or membership lookup.
 * @throws The same errors as `could`. Invalid input is not a negative answer.
 */
// oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- accept application fields on inline statements
export function can<S extends Statement>(
  catalog: Catalog,
  evidence: Statements<S>,
  permission: Permission,
  place?: string,
): boolean {
  return could(catalog, evidence, permission, place).allowed;
}

/**
 * Answer and return a deciding statement when there is one. The application must supply all
 * relevant statements and identify the subject of the question independently of their sources.
 * @throws `ERR_AUTHZ_CATALOG_INVALID`, `ERR_AUTHZ_QUESTION_INVALID`, `ERR_AUTHZ_PERMISSION_UNKNOWN`,
 * `ERR_AUTHZ_PLACE_OUTSIDE`, `ERR_AUTHZ_ROLE_INVALID` or `ERR_AUTHZ_MALFORMED`.
 */
export function could<S extends Statement>(
  catalog: Catalog,
  evidence: Statements<S>,
  permission: Permission,
  place?: string,
): Decision<S> {
  if (!Array.isArray(evidence?.statements)) malformed("statements");
  const { subject, statements } = evidence;
  checkSubject(subject);
  const at = instant(evidence.at);
  const scope = wanted(catalog, permission);
  const chain = new Set<string>(placeChain(catalog, place));
  const { roles, parents } = indexOfCatalog(catalog);

  // Expand a wildcard against this question, never against the entire catalog.
  const matches = new Map<string, Set<Permission>>();
  for (const current of scope) {
    for (const pattern of matchingPatterns(current)) {
      const entries = matches.get(pattern);
      if (entries) entries.add(current);
      else matches.set(pattern, new Set([current]));
    }
  }

  const assignments: { row: S; depth: number; starts: Set<Permission> }[] = [];
  const excluded = new Map<string, Map<Permission, number>>();
  const denied = new Set<Permission>();
  let blocker: S | undefined;
  for (const row of statements) {
    const key = statementPlace(row);
    if (!chain.has(key) || !knownValue(catalog, row.value)) continue;
    const starts = matches.get(row.value) ?? roles.get(row.value)?.direct.intersection(scope);
    if (!starts?.size) continue;
    checkFields(row);
    if (row.notBefore !== undefined && at < row.notBefore) continue;
    if (row.expiresAt !== undefined && at >= row.expiresAt) continue;

    // All keys here are on one chain. Length orders them exactly as depth does.
    if (row.kind === "assign") {
      assignments.push({ row, depth: key.length, starts });
    } else if (row.kind === "deny") {
      if (starts.has(permission)) blocker ??= row;
      for (const current of starts) denied.add(current);
    } else {
      const cuts = excluded.get(row.subject) ?? new Map<Permission, number>();
      for (const current of starts) cuts.set(current, Math.max(key.length, cuts.get(current) ?? 0));
      excluded.set(row.subject, cuts);
    }
  }
  if (blocker) return { allowed: false, by: blocker };

  const common = remaining(parents, permission, scope, denied);
  for (const { row, depth, starts } of assignments) {
    const personal = excluded.get(subject);
    const local = row.subject === subject ? undefined : excluded.get(row.subject);
    let reachable = common;
    if (personal || local) {
      const cut = new Set<Permission>();
      for (const [current, end] of personal ?? []) if (end >= depth) cut.add(current);
      for (const [current, end] of local ?? []) if (end >= depth) cut.add(current);
      reachable = remaining(parents, permission, common, cut);
    }
    if (starts.isDisjointFrom(reachable)) continue;
    const role = roles.get(row.value);
    if (!role || contributes(parents, permission, reachable, role))
      return { allowed: true, by: row };
  }
  return { allowed: false };
}
