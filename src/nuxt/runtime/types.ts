import type { Grants, Question } from "unauth/z";

/**
 * The signed-in user: what `account()` returns, kept in the session and sent to the browser.
 * The application augments it with what it keeps there.
 *
 * @example
 * declare module "#unauth/types" {
 *   interface User {
 *     name?: string;
 *   }
 * }
 */
export interface User {
  /** The account's stable id in the application. */
  id: string;
}

/**
 * What a session holds: the module's members, and those the application augments it with, written
 * through `useUnauthSession(event)`.
 *
 * @example
 * declare module "#unauth/types" {
 *   interface UnauthSessionData {
 *     theme?: "dark" | "light";
 *   }
 * }
 */
export interface UnauthSessionData {
  user: User;
  /** When this session was started, in ms since the epoch. */
  signedInAt: number;
  /** The user's grants, issued at sign-in when `grants` is on. */
  grants?: Grants;
}

/**
 * The permissions and presets of the catalog, filled in by the module's generated types from
 * `unauth.authz.catalog` in `nuxt.config.ts`.
 */
export interface UnauthAuthzTypes {}

/**
 * What the settings in `nuxt.config.ts` ask of `server/unauth.config.ts`, filled in by the
 * module's generated types: the session's `kind`, whether a preset sign-in is mounted, whether
 * authorization is on, and whether grants take their bases from a function.
 */
export interface UnauthConfigTypes {}

/** A permission of the catalog. */
export type Permission = UnauthAuthzTypes extends { permission: infer TPermission extends string }
  ? TPermission
  : never;

/** A preset of the catalog. */
export type Preset = UnauthAuthzTypes extends { preset: infer TPreset extends string }
  ? TPreset
  : never;

/**
 * What `POST {api}/answers` answers: whether each question asked is allowed, in the order asked,
 * and the session's grants when that request issued them again, with `client.grants` only.
 */
export interface AnswersResponse {
  answers: boolean[];
  grants?: Grants;
}

/**
 * The session object of the configured kind, filled in by the module's generated types: the
 * `SessionManager` of a `jwe` session, the `OpaqueSession` of an opaque one.
 */
export interface UnauthSessionTypes {}

/** The library's session object for one request, as `useUnauthSession()` returns it. */
export type UnauthSession = UnauthSessionTypes extends { session: infer TSession }
  ? TSession
  : never;

/** What the browser may know about the session: the state `useUserSession()` reads. */
export interface UnauthState {
  user: User | null;
  /**
   * When the session of `user` started, in ms since the epoch: what names the session, the same
   * for as long as it lives. Absent for nobody, and with `session.kind: "external"`.
   */
  signedInAt?: number;
  /** The session's grants, with `client.grants` only. */
  grants?: Grants;
  /**
   * The answers the pages asked for `user`, by place key then permission: filled in by
   * `usePermissions`, never by the server's state, and carried from the server render to the
   * browser in the page's payload.
   */
  answers?: Record<string, Record<string, boolean>>;
}

/**
 * What the module's middleware puts on `event.context.unauth`: nothing is read until a member is
 * used. Every call of `answers()` shares its reads of the statements, within the request only.
 */
export interface UnauthContext {
  /**
   * The time of this request, in ms since the epoch: the clock read the first time the request
   * needs one, then kept. Everything the request decides is decided at it.
   */
  readonly timeNow: number;
  /** The signed-in user of this request, `undefined` for nobody. */
  user(): Promise<User | undefined>;
  /** The state the browser gets for this request, as `GET {api}/session` answers it. */
  state(): Promise<UnauthState>;
  /** Whether each of `questions` is allowed, in the order asked, as `POST {api}/answers` answers. */
  answers(questions: readonly Question<Permission>[]): Promise<boolean[]>;
}
