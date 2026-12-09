import { UnauthError } from "unauth/error";
import type { ExpiresIn } from "unauth/session";
import { computeDurationInSeconds } from "unauth/utils";
import type { CatalogData, GrantsPart } from "unauth/z";

/**
 * The module's settings, in `nuxt.config.ts` under `unauth`: plain data only, checked while Nuxt
 * builds. The functions they call for go in `server/unauth.config.ts`. Layers merge them as Nuxt
 * merges any option: a single value of the app wins, objects merge, lists join.
 */
export interface ModuleOptions {
  /**
   * The application's origin, used for sign-in redirects. Seeds `runtimeConfig.unauth.origin`
   * (`NUXT_UNAUTH_ORIGIN`).
   */
  origin?: string;
  /** Where the module mounts its own routes. */
  routes?: {
    /** @default "/api/_unauth" */
    api?: string;
    /** @default "/auth" */
    signIn?: string;
  };
  /** How someone signs in through a provider. Refused with `session.kind: "external"`. */
  signIn?: SignInOptions;
  /** How the signed-in user is remembered. Absent: a `"jwe"` session with its defaults. */
  session?: SessionOptions;
  /** What a user may do. Absent: no authorization, and nothing of it is registered. */
  authz?: AuthzOptions;
}

/** The sign-in settings of {@link ModuleOptions}. */
export interface SignInOptions {
  /**
   * Preset providers that get a sign-in route `{signIn}/{name}`, by preset name (a file of
   * `unauth/n/providers`), with their static options. Every option of a preset can also come from
   * `runtimeConfig.oauth.<name>`, the name in camelCase, which is where secrets go
   * (`NUXT_OAUTH_GITHUB_CLIENT_ID`, ...). With a preset, `server/unauth.config.ts` needs
   * `signIn.account`.
   */
  providers?: Record<string, true | Record<string, unknown>>;
}

/**
 * The session settings of {@link ModuleOptions}, by `kind`, where the session lives:
 * - `"jwe"`, the default: sealed in the cookie, with no store.
 * - `"opaque"`: a token in the cookie, the session in the store `server/unauth.config.ts` gives.
 * - `"external"`: not the module's. The application signs in by itself, and `session.user` in
 *   `server/unauth.config.ts` tells who is asking.
 */
export type SessionOptions = JweSessionOptions | OpaqueSessionOptions | ExternalSessionOptions;

/** What the module's own session takes, whatever its kind. */
interface OwnSessionOptions {
  /** @default "unauth" */
  name?: string;
  /** How long a session lives. Absent: as the library's session, which sets no end. */
  maxAge?: ExpiresIn;
}

/** A session sealed in the cookie. */
export interface JweSessionOptions extends OwnSessionOptions {
  kind?: "jwe";
  /** Once the cookie is that old, a read issues a fresh one, its grants issued again with `grants`. */
  rolling?: ExpiresIn;
}

/** A session kept in the application's store, its token in the cookie. */
export interface OpaqueSessionOptions extends OwnSessionOptions {
  kind: "opaque";
  /** How long a session lives unused. */
  idle?: ExpiresIn;
}

/** A session the application keeps by itself. */
export interface ExternalSessionOptions {
  kind: "external";
}

/** The authorization settings of {@link ModuleOptions}. `server/unauth.config.ts` needs `authz.statements`. */
export interface AuthzOptions {
  /** The catalog of `unauth/z`. */
  catalog: CatalogData;
  /** Grants carried in the session. Absent or `false`: none, every answer comes from the statements. */
  grants?: false | GrantsOptions;
  /** What the browser gets. */
  client?: ClientOptions;
}

/** The grants settings of {@link AuthzOptions}. Refused with `session.kind: "external"`. */
export interface GrantsOptions {
  /**
   * The places grants are issued for. When they depend on who signs in, leave it out and give
   * `authz.grants.bases` as a function in `server/unauth.config.ts`.
   *
   * @default ["/"]
   */
  bases?: string[];
  /** The parts that travel by name, passed to `issueGrants`. @default [] */
  omit?: GrantsPart[];
  /**
   * The age at which the session's grants are issued again, from one read of the statements:
   * whole seconds or a duration such as `"5m"`, 1 second or more, and never more than the
   * session's `maxAge`. Required with `session.kind: "opaque"`, whose token carries no grants.
   * Refused with `"jwe"`: the grants live in its cookie, and its `rolling` issues them again.
   */
  maxAge?: ExpiresIn;
  /** Whole seconds, given to every read of grants, on the server and in the browser. @default 30 */
  clockTolerance?: number;
}

/** What the browser gets, in {@link AuthzOptions}. */
export interface ClientOptions {
  /**
   * The browser gets the session's grants and answers from them. `false`: it asks the server.
   * Read only with `grants`.
   *
   * @default true
   */
  grants?: boolean;
}

/** The routes once their defaults are applied. */
export interface ResolvedRoutes {
  api: string;
  signIn: string;
}

/** Refuses a key of `unauth` in `nuxt.config.ts` that the module does not know. */
export function assertModuleKeys(options: ModuleOptions): void {
  const unknown = Object.keys(options).filter((key) => !KEYS.includes(key));
  if (unknown.length > 0) {
    throw buildError(
      `\`unauth\` in nuxt.config.ts takes ${KEYS.join(", ")}, got ${unknown.join(", ")}.`,
    );
  }
}

/** `routes` with their defaults. Refused for an unknown key, and unless each is a path such as `/auth`. */
export function resolveRoutes(routes: unknown): ResolvedRoutes {
  if (routes !== undefined && !isRecord(routes)) throw buildError("`routes` must be an object.");
  const { api = "/api/_unauth", signIn = "/auth", ...rest } = routes ?? {};
  const unknown = Object.keys(rest);
  if (unknown.length > 0) {
    throw buildError(`\`routes\` takes api and signIn, got ${unknown.join(", ")}.`);
  }

  return { api: routePath("api", api), signIn: routePath("signIn", signIn) };
}

/**
 * `runtimeConfig.unauth` with `origin` declared under what the application already set, so that
 * `NUXT_UNAUTH_ORIGIN` applies.
 */
export function seedRuntimeConfig(
  current: unknown,
  context: { origin: string | undefined },
): Record<string, unknown> {
  const config = isRecord(current) ? current : {};
  return {
    ...config,
    origin: typeof config.origin === "string" ? config.origin : (context.origin ?? ""),
  };
}

/**
 * `value` in whole seconds: a whole number of them, or a duration such as `"5m"`. Refused under
 * `options.least` seconds, with `key` named as the setting to fix.
 */
export function durationSeconds(key: string, value: unknown, options: { least: number }): number {
  return resolveDuration(key, value, options).seconds;
}

/**
 * `value` as a duration of unjwt and in whole seconds, refused as {@link durationSeconds} refuses
 * it.
 */
export function resolveDuration(
  key: string,
  value: unknown,
  options: { least: number },
): { duration: ExpiresIn; seconds: number } {
  let seconds: unknown;
  let cause: unknown;
  if (typeof value === "number") seconds = value;
  else if (isDuration(value)) {
    try {
      seconds = computeDurationInSeconds(value);
    } catch (error) {
      cause = error;
    }
  }
  if (
    !isDuration(value) ||
    typeof seconds !== "number" ||
    !Number.isSafeInteger(seconds) ||
    seconds < options.least
  ) {
    throw buildError(
      `\`${key}\` must be a duration such as "5m" or a whole number of seconds, ${options.least} or more, got ${JSON.stringify(value)}.`,
      cause,
    );
  }
  return { duration: value, seconds };
}

/** An `ERR_UNAUTH_CONFIG_INVALID` refusing the build, naming what to fix. */
export function buildError(
  message: string,
  cause?: unknown,
): UnauthError<"ERR_UNAUTH_CONFIG_INVALID"> {
  return new UnauthError(`[unauth/nuxt] ${message}`, "ERR_UNAUTH_CONFIG_INVALID", { cause });
}

/** Whether `value` is an object that is not an array. */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Whether JSON carries `value` unchanged: `null`, a string, a finite number, a boolean, and lists
 * and plain objects of those. A member of an object that is `undefined` counts as absent.
 */
export function isData(value: unknown): boolean {
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every((item) => item !== undefined && isData(item));
  return (
    isRecord(value) &&
    Object.getPrototypeOf(value) === Object.prototype &&
    Object.values(value).every((member) => member === undefined || isData(member))
  );
}

const KEYS: readonly string[] = ["origin", "routes", "signIn", "session", "authz"];
const ROUTE = /^(\/[\w.~-]+)+$/;

/** `path`, refused unless it is a path such as `/auth`, with `routes.<name>` named as the setting to fix. */
function routePath(name: string, path: unknown): string {
  if (typeof path !== "string" || !ROUTE.test(path)) {
    throw buildError(
      `\`routes.${name}\` must be a path such as "/auth", without a trailing slash, got ${JSON.stringify(path)}.`,
    );
  }

  return path;
}

/** Whether unjwt reads `value` as a duration: a number, or digits and an optional unit. */
function isDuration(value: unknown): value is ExpiresIn {
  return typeof value === "number" || (typeof value === "string" && DURATION.test(value));
}

/** The strings unjwt parses as a duration, as its own parser matches them. */
const DURATION =
  /^\d+(?:s|second|seconds|m|minute|minutes|h|hour|hours|D|day|days|W|week|weeks|M|month|months|Y|year|years)?$/;
