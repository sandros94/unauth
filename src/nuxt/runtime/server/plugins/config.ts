import { assertFunctions } from "../_internal/functions.ts";

/**
 * Refuses, as the server starts, a `server/unauth.config.ts` whose functions do not match the
 * settings of `unauth` in `nuxt.config.ts`.
 */
export default function checkUnauthConfig(): void {
  assertFunctions();
}
