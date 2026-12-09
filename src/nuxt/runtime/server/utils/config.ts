import type { RequestEvent } from "nuxt/server";
import type { ProvenIdentity } from "unauth/n";
import type { OpaqueSessionStore, WebSessionEvent } from "unauth/session";
import type { RelatedValues, Statement, StoredRole } from "unauth/z";
import type { UnauthConfigTypes, UnauthSessionData, User } from "#unauth/types";

/**
 * The application's functions, in `server/unauth.config.ts`, one key per topic, as the settings of
 * `unauth` in `nuxt.config.ts` call for them: a function they read is required, one they never
 * read is refused. The server bundle imports the file. Layers do not merge it: the app's file
 * wins, and reuses a layer's functions by spreading its default export, topic by topic.
 */
export type UnauthConfig = SignInPart & SessionPart & AuthzPart;

/** The sign-in functions of {@link UnauthConfig}. Refused with `session.kind: "external"`. */
export interface SignInConfig {
  /**
   * Finds or creates the account behind an identity a provider vouched for. What it returns is
   * the session's user. Required with `signIn.providers`.
   */
  account: (identity: ProvenIdentity<unknown>, event: RequestEvent) => User | Promise<User>;
  /**
   * Links one more identity to the signed-in user. Without it, a sign-in started while signed in
   * is a plain sign-in.
   */
  link?: (
    user: User,
    identity: ProvenIdentity<unknown>,
    event: RequestEvent,
  ) => void | Promise<void>;
}

/** The session function of {@link UnauthConfig} with `session.kind: "opaque"`. */
export interface OpaqueSessionConfig {
  /** Where the sessions are kept. */
  store: (event?: WebSessionEvent) => OpaqueSessionStore<UnauthSessionData>;
}

/** The session function of {@link UnauthConfig} with `session.kind: "external"`. */
export interface ExternalSessionConfig {
  /** Who is asking. */
  user: (event: RequestEvent) => User | undefined | Promise<User | undefined>;
}

/** The authorization functions of {@link UnauthConfig}, with `authz` in `nuxt.config.ts`. */
export interface AuthzConfig {
  /**
   * Reads what applies to a subject: its own statements and those of every group it belongs to,
   * with the stored roles they assign. `scope` says what the read is for, so that the application
   * can narrow its query. An application that ignores it and returns everything is still right.
   */
  statements: (
    subject: string,
    scope: StatementsScope,
    event: RequestEvent,
  ) => StatementsRead | Promise<StatementsRead>;
  /** Taken with grants on and no `authz.grants.bases` list in `nuxt.config.ts`. */
  grants?: GrantsConfig;
}

/** The grants function of {@link AuthzConfig}. */
export interface GrantsConfig {
  /**
   * The places grants are issued for, when they depend on who signs in. Absent: the root.
   */
  bases?: (user: User, event: RequestEvent) => string[] | Promise<string[]>;
}

/** The application's functions, each named after the key of `server/unauth.config.ts` that holds it. */
export interface UnauthFunctions {
  /** `signIn.account`. */
  account?: SignInConfig["account"];
  /** `signIn.link`. */
  link?: SignInConfig["link"];
  /** `session.store`. */
  store?: OpaqueSessionConfig["store"];
  /** `session.user`. */
  user?: ExternalSessionConfig["user"];
  /** `authz.statements`. */
  statements?: AuthzConfig["statements"];
  /** `authz.grants.bases`. */
  bases?: GrantsConfig["bases"];
}

/** What `statements` returns: every statement that applies, with the stored roles they assign. */
export interface StatementsRead {
  statements: Statement[];
  roles?: StoredRole[];
}

/** What a read of `statements` is for, so that the application can narrow its query. */
export interface StatementsScope {
  /** A question asked of the statements, or the issuing of grants. */
  for: "question" | "grants";
  /**
   * The time of the request, in seconds since the epoch with the fraction its milliseconds give:
   * everything the request decides is decided at it, and the grants it issues carry it. A query
   * that leaves ended statements out compares their end with it, never with its store's clock.
   */
  at: number;
  /** The keys a statement must sit at to matter: the chain of the place asked, or of every base. */
  chain: string[];
  /** For grants: the range of keys under each base (`placeRange`). Empty for a question. */
  under: { after: string; before: string }[];
  /**
   * For a question about one permission: the values that can bear on it (`relatedValues`).
   * Absent when every value is needed. One read serving several questions holds the values of
   * each.
   */
  values?: RelatedValues;
}

/**
 * Types `server/unauth.config.ts` against the settings in `nuxt.config.ts`, and returns it as
 * given.
 *
 * @example
 * export default defineUnauthConfig({
 *   signIn: { account: (identity) => findOrCreateUser(identity) },
 *   authz: { statements: (subject, scope) => readStatements(subject, scope) },
 * });
 */
export function defineUnauthConfig(config: UnauthConfig): UnauthConfig {
  return config;
}

/** A setting of {@link UnauthConfigTypes}. */
type Setting<TKey extends string> =
  UnauthConfigTypes extends Record<TKey, infer TValue> ? TValue : never;

type SignInPart =
  Setting<"kind"> extends "external"
    ? { signIn?: never }
    : Setting<"presets"> extends true
      ? { signIn: SignInConfig }
      : { signIn?: Partial<SignInConfig> };

type SessionPart =
  Setting<"kind"> extends "opaque"
    ? { session: OpaqueSessionConfig }
    : Setting<"kind"> extends "external"
      ? { session: ExternalSessionConfig }
      : { session?: never };

type AuthzPart =
  Setting<"authz"> extends true
    ? { authz: Setting<"bases"> extends true ? AuthzConfig : Omit<AuthzConfig, "grants"> }
    : { authz?: never };
