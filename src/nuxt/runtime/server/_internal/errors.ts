import { type NuxtError, createError } from "nuxt/server";
import { UnauthError, isUnauthError } from "unauth/error";

/** What a refusal carries to the client beside its status. */
export interface UnauthErrorData {
  code: string;
}

/** An `ERR_UNAUTH_CONFIG_INVALID` naming what the application must fix. */
export function configError(message: string): UnauthError<"ERR_UNAUTH_CONFIG_INVALID"> {
  return new UnauthError(`[unauth/nuxt] ${message}`, "ERR_UNAUTH_CONFIG_INVALID", { status: 500 });
}

/**
 * `error` as the error the framework answers with: its status (500 when it has none), its message
 * below 500 and a generic one otherwise, its `code` in `data`, the error itself as `cause`.
 */
export function httpError(error: UnauthError): NuxtError<UnauthErrorData> {
  const status = error.status ?? 500;
  const statusText = STATUS_TEXT[status];
  return createError<UnauthErrorData>({
    status,
    ...(statusText ? { statusText } : {}),
    message: status < 500 ? error.message : unavailable(error.code),
    data: { code: error.code },
    cause: error,
  });
}

/** `run`'s value, an `UnauthError` it throws turned into {@link httpError}'s. */
export async function answered<T>(run: () => T | Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (error) {
    if (isUnauthError(error)) throw httpError(error);
    throw error;
  }
}

const STATUS_TEXT: Record<number, string | undefined> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  405: "Method Not Allowed",
  421: "Misdirected Request",
  422: "Unprocessable Content",
  500: "Internal Server Error",
  502: "Bad Gateway",
};

function unavailable(code: string): string {
  return code.startsWith("ERR_AUTHZ_")
    ? "Authorization is unavailable."
    : "Authentication is unavailable.";
}
