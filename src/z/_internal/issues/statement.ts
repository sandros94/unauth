import { isRecord } from "../../../_internal/shared.ts";
import type { ValidationIssue } from "../../types.ts";
import type { CompiledCatalog } from "../compiled.ts";
import { permissionUnknown, placeOutside, roleUnknown, statementEnded } from "../errors.ts";
import { isPattern, isRoleName } from "../grammar.ts";
import { issueOf } from "./issue.ts";
import { isCanonicalKey, keyMalformed } from "../keys.ts";
import { expand } from "../permissions.ts";
import type { RoleReader } from "../roles.ts";
import { isFilled, isKind, statementMalformed } from "../statements.ts";
import { fits } from "../structure.ts";
import { isTime, timeMalformed } from "../time.ts";

export function statementIssues(
  catalog: CompiledCatalog,
  roles: RoleReader,
  statement: unknown,
  time: number,
): ValidationIssue[] {
  if (!isRecord(statement)) return [issueOf(statementMalformed(statement), [])];
  const { kind, subject, value, place, expiresAt } = statement;
  const form: ValidationIssue[] = [];
  const found: ValidationIssue[] = [];
  const shape = (member: string) => form.push(issueOf(statementMalformed(statement), [member]));
  if (!isKind(kind)) shape("kind");
  if (!isFilled(subject)) shape("subject");
  const named = isKind(kind) ? namedBy(kind, value) : undefined;
  if (isKind(kind) ? !named : !isPattern(value) && !isRoleName(value)) shape("value");
  const key = place === undefined ? "/" : isCanonicalKey(place) ? place : undefined;
  if (key === undefined) form.push(issueOf(keyMalformed(place), ["place"]));
  if (expiresAt !== undefined && !isTime(expiresAt)) {
    form.push(issueOf(timeMalformed(expiresAt), ["expiresAt"]));
  }
  if (named?.role === true && !roles.exists(named.value)) {
    found.push(issueOf(roleUnknown(named.value), ["value"]));
  }
  if (named?.role === false && expand(catalog, named.value).size === 0) {
    found.push(issueOf(permissionUnknown(named.value), ["value"]));
  }
  if (key !== undefined && !fits(catalog, key)) found.push(issueOf(placeOutside(key), ["place"]));
  if (isTime(expiresAt) && expiresAt <= time) {
    found.push(issueOf(statementEnded(expiresAt), ["expiresAt"]));
  }
  return [...form, ...found];
}

function namedBy(kind: string, value: unknown): { role: boolean; value: string } | undefined {
  if (kind !== "assign" && isPattern(value)) return { role: false, value };
  if (kind === "assign" && isRoleName(value)) return { role: true, value };
  return undefined;
}
