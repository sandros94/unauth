import { type ExpiresIn, defineJWESession, defineOpaqueSession } from "unauth/session";
import { buildError, durationSeconds, isRecord, resolveDuration } from "./options.ts";

/** The session settings the runtime reads. */
export type ResolvedSession =
  | { kind: "jwe"; name: string; maxAge?: ExpiresIn; rolling?: ExpiresIn }
  | { kind: "opaque"; name: string; maxAge?: ExpiresIn; idle?: ExpiresIn };

/**
 * `unauth.session` of `nuxt.config.ts`, with its defaults. `false` for
 * `kind: "external"`, where the module keeps no session. Refused for a setting its kind does not
 * read, for a duration that is not one, and for whatever the library's own definition of the
 * session refuses, so that the build fails where the first request would.
 */
export function resolveSession(session: unknown): ResolvedSession | false {
  if (session !== undefined && !isRecord(session)) {
    throw buildError("`session` must be an object.");
  }
  const { kind = "jwe", name, maxAge, rolling, idle, ...rest } = session ?? {};
  const unknown = Object.keys(rest);
  if (unknown.length > 0) {
    throw buildError(
      `\`session\` takes kind, name, maxAge, rolling and idle, got ${unknown.join(", ")}.`,
    );
  }
  if (kind === "external") {
    const set = Object.entries({ name, maxAge, rolling, idle })
      .filter(([, value]) => value !== undefined)
      .map(([key]) => `\`session.${key}\``);
    if (set.length > 0) {
      throw buildError(
        `${set.join(", ")} ${set.length === 1 ? "sets" : "set"} the module's own session: with \`kind: "external"\` it keeps none.`,
      );
    }
    return false;
  }
  const cookie = name ?? "unauth";
  if (typeof cookie !== "string" || cookie === "") {
    throw buildError(`\`session.name\` must be a non-empty string, got ${JSON.stringify(name)}.`);
  }
  if (kind === "jwe") {
    if (idle !== undefined) throw buildError('`session.idle` is read only by `kind: "opaque"`.');
    const config = {
      name: cookie,
      ...(maxAge === undefined ? {} : { maxAge: sessionDuration("maxAge", maxAge) }),
      ...(rolling === undefined ? {} : { rolling: sessionDuration("rolling", rolling) }),
    };
    assertDefined(() => defineJWESession({ ...config, key: UNUSED_KEY }));
    return { kind, ...config };
  }
  if (kind === "opaque") {
    if (rolling !== undefined) throw buildError('`session.rolling` is read only by `kind: "jwe"`.');
    const config = {
      name: cookie,
      ...(maxAge === undefined ? {} : { maxAge: sessionDuration("maxAge", maxAge) }),
      ...(idle === undefined ? {} : { idle: sessionDuration("idle", idle) }),
    };
    assertDefined(() => defineOpaqueSession({ ...config, store: unreadStore }));
    return { kind, ...config };
  }
  throw buildError(
    `\`session.kind\` must be "jwe", "opaque" or "external", got ${JSON.stringify(kind)}.`,
  );
}

/**
 * How long a session lives, in whole seconds. `undefined` without a session of the module's or
 * without its `maxAge`.
 */
export function sessionSeconds(session: ResolvedSession | false): number | undefined {
  if (session === false || session.maxAge === undefined) return undefined;
  return durationSeconds("session.maxAge", session.maxAge, { least: 1 });
}

/** A key no session is ever sealed with: the definition is made at build only to be checked. */
const UNUSED_KEY = { kty: "oct", k: "A".repeat(43), alg: "A256GCM" } as const;

function unreadStore(): never {
  throw new Error("The build reads no session store.");
}

function sessionDuration(name: string, value: unknown): ExpiresIn {
  return resolveDuration(`session.${name}`, value, { least: 1 }).duration;
}

function assertDefined(define: () => unknown): void {
  try {
    define();
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    throw buildError(`\`session\` is refused: ${error.message}`, error);
  }
}
