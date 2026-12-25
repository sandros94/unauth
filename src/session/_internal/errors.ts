import { isJWTError } from "unjwt/error";
import { UnauthError, type UnauthErrorCauseMap } from "../../error.ts";

/** `ERR_SESSION_TOKEN_INVALID` (401) for the request's token, `cause` saying why. */
export function tokenError(
  prefix: string,
  cause: UnauthErrorCauseMap["ERR_SESSION_TOKEN_INVALID"],
): UnauthError<"ERR_SESSION_TOKEN_INVALID"> {
  return new UnauthError(`${prefix} The session token is not valid.`, "ERR_SESSION_TOKEN_INVALID", {
    status: 401,
    cause,
  });
}

/**
 * `ERR_SESSION_NONE` (401): the request has no live session to change.
 */
export function noSessionError(
  prefix: string,
  operation: "rotate" | "update" | "touch" | "replace" | "end",
): UnauthError<"ERR_SESSION_NONE"> {
  return new UnauthError(`${prefix} There is no session to ${operation}.`, "ERR_SESSION_NONE", {
    status: 401,
  });
}

export function conflictError(
  prefix: string,
  operation: UnauthErrorCauseMap["ERR_SESSION_CONFLICT"]["operation"],
): UnauthError<"ERR_SESSION_CONFLICT"> {
  return new UnauthError(
    `${prefix} Could not ${operation} the expected session. Check the current session before continuing.`,
    "ERR_SESSION_CONFLICT",
    { status: 409, cause: { operation } },
  );
}

/** A successful store operation cannot be undone by restoring local state. */
export function deliver(
  prefix: string,
  operation: "write" | "drop",
  run: () => boolean | undefined,
): void {
  let cause: unknown;
  try {
    if (run() !== false) return;
  } catch (error) {
    cause = error;
  }
  throw new UnauthError(
    `${prefix} Storage changed but the response could not ${operation} the session cookie.`,
    "ERR_SESSION_DELIVERY",
    { status: 500, cause: { operation, cause } },
  );
}

/**
 * What `run` returns; a JWTError of unjwt's session helpers, already prefixed, becomes the
 * `UnauthError` of the same meaning: `ERR_SESSION_INVALID` and `ERR_SESSION_READONLY_EVENT` as
 * they are, a config refusal as `ERR_UNAUTH_CONFIG_INVALID`, unjwt's error as `cause`.
 */
export function unjwtRethrown<T>(run: () => T): T {
  try {
    return run();
  } catch (error) {
    if (
      isJWTError(error, "ERR_SESSION_INVALID") ||
      isJWTError(error, "ERR_SESSION_READONLY_EVENT")
    ) {
      throw new UnauthError(error.message, error.code, { status: 500, cause: error });
    }
    if (
      isJWTError(error, "ERR_SESSION_CONFIG_INVALID") ||
      isJWTError(error, "ERR_INVALID_OPTION")
    ) {
      throw new UnauthError(error.message, "ERR_UNAUTH_CONFIG_INVALID", {
        status: 500,
        cause: error,
      });
    }
    throw error;
  }
}
