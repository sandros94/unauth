import { isRecord } from "../_internal/shared.ts";
import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { malformed, refuse, unknownPermission } from "./_internal/refuse.ts";
import { isPattern, isRoleName } from "./_internal/vocabulary.ts";
import { placeChain } from "./place.ts";
import type { Statement, Time } from "./types.ts";

/**
 * Check a statement before writing it. A future start is valid. An ended statement is not.
 * @throws `ERR_AUTHZ_MALFORMED`, `ERR_AUTHZ_STATEMENT_ENDED`, `ERR_AUTHZ_PERMISSION_UNKNOWN`,
 * `ERR_AUTHZ_ROLE_INVALID`, `ERR_AUTHZ_PLACE_OUTSIDE` or `ERR_AUTHZ_CATALOG_INVALID`.
 */
// oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- accept application fields on inline statements
export function validateStatement<S extends Statement>(
  catalog: Catalog,
  statement: S,
  options?: { at?: Time },
): void {
  const at = instant(options?.at);
  placeChain(catalog, statementPlace(statement));
  if (!knownValue(catalog, statement.value)) unknownPermission(statement.value);
  checkFields(statement);
  const { expiresAt } = statement;
  if (expiresAt !== undefined && expiresAt <= at) {
    refuse("ERR_AUTHZ_STATEMENT_ENDED", { expiresAt }, "The statement has already ended.");
  }
}

export function instant(at: Time = Date.now() / 1000): Time {
  if (!Number.isFinite(at)) malformed("at");
  return at;
}

export function statementPlace(row: Statement): string {
  if (!isRecord(row)) malformed("statement");
  const { place } = row;
  if (place === undefined) return "/";
  if (typeof place !== "string") malformed("place");
  return place;
}

export function knownValue(catalog: Catalog, value: string): boolean {
  if (typeof value !== "string") malformed("value");
  const { patterns, roles } = indexOfCatalog(catalog);
  if (isPattern(value)) return patterns.has(value);
  if (!isRoleName(value)) malformed("value");
  if (!roles.has(value))
    refuse("ERR_AUTHZ_ROLE_INVALID", { name: value }, `Unknown role ${value}.`);
  return true;
}

export function checkSubject(subject: string): void {
  if (typeof subject !== "string" || !subject) malformed("subject");
}

export function checkFields(row: Statement): void {
  const { kind, subject, notBefore, expiresAt } = row;
  checkSubject(subject);
  if (kind !== "assign" && kind !== "exclude" && kind !== "deny") malformed("kind");
  if (notBefore !== undefined && !Number.isFinite(notBefore)) malformed("notBefore");
  if (expiresAt !== undefined && !Number.isFinite(expiresAt)) malformed("expiresAt");
}
