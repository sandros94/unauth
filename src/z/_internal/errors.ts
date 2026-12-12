import { configError } from "../../_internal/shared.ts";
import type { UnauthErrorCauseMap } from "../../error.ts";
import { UnauthError } from "../../error.ts";

export type MalformedCause = UnauthErrorCauseMap["ERR_AUTHZ_MALFORMED"];

export type CatalogInvalidCause = UnauthErrorCauseMap["ERR_AUTHZ_CATALOG_INVALID"];

export type RoleInvalidCause = UnauthErrorCauseMap["ERR_AUTHZ_ROLE_INVALID"];

export function malformed(
  message: string,
  cause: MalformedCause,
): UnauthError<"ERR_AUTHZ_MALFORMED"> {
  return new UnauthError(message, "ERR_AUTHZ_MALFORMED", { status: 400, cause });
}

export function optionInvalid(
  name: string,
  expected: string,
  value: unknown,
): UnauthError<"ERR_UNAUTH_CONFIG_INVALID"> {
  return configError(`${name} needs ${expected}, got ${shown(value)}.`, { prefix: "[unauth/z]" });
}

export function catalogInvalid(
  message: string,
  cause: CatalogInvalidCause,
): UnauthError<"ERR_AUTHZ_CATALOG_INVALID"> {
  return new UnauthError(message, "ERR_AUTHZ_CATALOG_INVALID", { status: 500, cause });
}

export function permissionUnknown(permission: string): UnauthError<"ERR_AUTHZ_PERMISSION_UNKNOWN"> {
  return new UnauthError("The permission is not in the catalog.", "ERR_AUTHZ_PERMISSION_UNKNOWN", {
    status: 400,
    cause: { permission },
  });
}

export function placeOutside(place: string): UnauthError<"ERR_AUTHZ_PLACE_OUTSIDE"> {
  return new UnauthError(
    "The place does not fit the catalog's structure.",
    "ERR_AUTHZ_PLACE_OUTSIDE",
    { status: 400, cause: { place } },
  );
}

export function questionInvalid(
  reason: "empty" | "wildcard",
): UnauthError<"ERR_AUTHZ_QUESTION_INVALID"> {
  return new UnauthError("The question cannot be answered.", "ERR_AUTHZ_QUESTION_INVALID", {
    status: 400,
    cause: { reason },
  });
}

export function roleInvalid(
  message: string,
  cause: RoleInvalidCause,
): UnauthError<"ERR_AUTHZ_ROLE_INVALID"> {
  return new UnauthError(message, "ERR_AUTHZ_ROLE_INVALID", { status: 400, cause });
}

export function roleNameMalformed(name: unknown): UnauthError<"ERR_AUTHZ_MALFORMED"> {
  return malformed("The role's name is not in its one form.", { what: "role", value: name });
}

export function roleUnknown(role: string): UnauthError<"ERR_AUTHZ_ROLE_INVALID"> {
  return roleInvalid("The role is neither a preset nor a stored role handed in.", {
    role,
    reason: "unknown",
  });
}

export function grantsTime(
  reason: UnauthErrorCauseMap["ERR_AUTHZ_GRANTS_TIME"]["reason"],
): UnauthError<"ERR_AUTHZ_GRANTS_TIME"> {
  const message =
    reason === "future"
      ? "The grants were issued after the time asked."
      : "The grants are too old.";
  return new UnauthError(message, "ERR_AUTHZ_GRANTS_TIME", { status: 401, cause: { reason } });
}

export function statementEnded(expiresAt: number): UnauthError<"ERR_AUTHZ_STATEMENT_ENDED"> {
  return new UnauthError("The statement has already ended.", "ERR_AUTHZ_STATEMENT_ENDED", {
    status: 400,
    cause: { expiresAt },
  });
}

function shown(value: unknown): string {
  if (typeof value === "number") return String(value);
  try {
    return JSON.stringify(value) ?? typeof value;
  } catch {
    return typeof value;
  }
}
