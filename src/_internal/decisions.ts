import type { PreparedPlace } from "../z/place.ts";
import type { Permission, PlaceKey } from "../z/types.ts";
import { configError, isRecord } from "./shared.ts";

export interface DecisionReader<P extends Permission = Permission> {
  isPermission(value: unknown): value is P;
  place(key: string): PreparedPlace;
}

/** One exact answer without a witness. Omit `place` to identify the root. */
export interface PublicDecision<P extends Permission = Permission> {
  permission: P;
  place?: PlaceKey;
  allowed: boolean;
}

export function decisionKey(permission: Permission, place: string): string {
  return JSON.stringify([permission, place]);
}

/** A public answer applies only to its own question. Never copy a direct witness. */
export function decisionIndex(
  authz: DecisionReader,
  decisions: unknown,
): Map<string, PublicDecision> {
  if (!Array.isArray(decisions)) invalid("Supply an array of public decisions.");
  const result = new Map<string, PublicDecision>();

  for (const decision of decisions) {
    if (!isRecord(decision)) invalid("Supply an object for each public decision.");
    const { permission, place, allowed } = decision;
    if (!authz.isPermission(permission) || typeof allowed !== "boolean")
      invalid("Give each public decision a declared permission and a boolean allowed value.");
    if (place !== undefined && typeof place !== "string")
      invalid("Use a canonical place key in a public decision.");

    const key = place === undefined ? "/" : authz.place(place).key;
    const pair = decisionKey(permission, key);
    if (result.has(pair)) invalid("Supply only one decision per permission and place.");
    result.set(pair, { permission, ...(place !== undefined && { place: key }), allowed });
  }

  return result;
}

function invalid(message: string): never {
  throw configError(message, { prefix: "[unauth]" });
}
