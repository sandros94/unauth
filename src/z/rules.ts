import { isRecord } from "../_internal/shared.ts";
import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { malformed, refuse, unknownPermission } from "./_internal/refuse.ts";
import { isPattern, isRoleName } from "./_internal/vocabulary.ts";
import { checkKey } from "./place.ts";
import type { Rule, Subject, Time } from "./types.ts";

/**
 * Check a rule against the full catalog before writing it. A question's projection omits unrelated
 * declarations and place constraints. A future start is valid. An ended rule is not.
 * @throws `ERR_AUTHZ_MALFORMED`, `ERR_AUTHZ_RULE_ENDED`, `ERR_AUTHZ_PERMISSION_UNKNOWN`,
 * `ERR_AUTHZ_ROLE_INVALID`, `ERR_AUTHZ_PLACE_OUTSIDE` or `ERR_AUTHZ_CATALOG_INVALID`.
 */
// oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- accept application fields on inline rules
export function validateRule<TRule extends Rule>(
  catalog: Catalog,
  rule: TRule,
  options?: { at?: Time },
): void {
  const at = instant(options?.at);
  indexOfCatalog(catalog);
  checkKey(rulePlace(rule), catalog.places);
  if (!knownValue(catalog, rule.value)) unknownPermission(rule.value);
  checkFields(rule);
  const { expiresAt } = rule;
  if (expiresAt !== undefined && expiresAt <= at) {
    refuse("ERR_AUTHZ_RULE_ENDED", { expiresAt }, "The rule has already ended.");
  }
}

export function instant(at: Time = Date.now() / 1000): Time {
  if (!Number.isFinite(at)) malformed("at");
  return at;
}

export function rulePlace(rule: Rule): string {
  if (!isRecord(rule)) malformed("rule");
  const { place } = rule;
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

export function subjectKey(subject: Subject): string {
  if (typeof subject === "string" && subject) return subject;
  if (!Number.isSafeInteger(subject)) malformed("subject");
  return String(subject);
}

/** Return the comparison key without changing the rule the reader may return. */
export function checkFields(rule: Rule): string {
  const { kind, subject, notBefore, expiresAt } = rule;
  const key = subjectKey(subject);
  if (kind !== "assign" && kind !== "exclude" && kind !== "deny") malformed("kind");
  if (notBefore !== undefined && !Number.isFinite(notBefore)) malformed("notBefore");
  if (expiresAt !== undefined && !Number.isFinite(expiresAt)) malformed("expiresAt");
  return key;
}
