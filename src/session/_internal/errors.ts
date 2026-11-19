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
 * `ERR_SESSION_NONE` (401): the request has no session to rotate, or the one it read is gone when
 * its update is written.
 */
export function noSessionError(
  prefix: string,
  operation: "rotate" | "update",
): UnauthError<"ERR_SESSION_NONE"> {
  return new UnauthError(`${prefix} There is no session to ${operation}.`, "ERR_SESSION_NONE", {
    status: 401,
  });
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
