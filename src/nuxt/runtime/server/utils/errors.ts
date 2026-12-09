import { answered } from "../_internal/errors.ts";

/**
 * Returns what `run` returns. A refusal of the library (`UnauthError`) thrown inside is answered
 * as the framework's HTTP error, with its status (500 when it has none) and its `code` in `data`,
 * as the module's own routes answer one, never as a bare `500`.
 *
 * @example
 * const role = await withUnauthErrors(() => {
 *   assertRole(catalog, body, { roles });
 *   return body;
 * });
 */
export function withUnauthErrors<T>(run: () => T | Promise<T>): Promise<T> {
  return answered(run);
}
