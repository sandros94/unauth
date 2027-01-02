import type { CookieAttributes, ExpiresIn, JWESessionKey } from "unjwt/session";
import type { WebRequestEvent } from "../../n/request-event.ts";
import type { OpaqueSessionConfig } from "../../session/opaque-session.ts";
import type { Grants } from "../../z/grants.ts";

/** Complete sign-in state. The application establishes the account and supplies any grants. */
export interface SessionContents<User, Data> {
  user: User;
  data?: Data;
  grants?: Grants | undefined;
}

/** Server-only state. All timestamps are epoch milliseconds. The ID is not a credential. */
export interface AuthSession<User, Data> extends SessionContents<User, Data> {
  id: string;
  createdAt: number;
  /** Absolute deadline of this authenticated interaction. */
  expiresAt: number;
  credential: { issuedAt: number; expiresAt: number };
}

/** Only session-specific state can change without authenticating a new account. */
export interface SessionEdit<Data> {
  data?: Data;
  /** Omit to keep the current snapshot. Pass `undefined` to remove it. */
  grants?: Grants | undefined;
  user?: never;
}

export interface SessionLifetime {
  maxAge: ExpiresIn;
  token?: { maxAge: ExpiresIn; rolling?: boolean | ExpiresIn };
  name?: string;
  cookie?: CookieAttributes;
}

export interface SealedOptions<E, U, D> extends SessionLifetime {
  store?: never;
  /** Called after preparing a successor, before setting its cookie. Throw to refuse. */
  beforeReplace?: (change: {
    previous: AuthSession<U, D>;
    next: AuthSession<U, D>;
    event: E;
  }) => void | Promise<void>;
}

export interface OpaqueOptions<E, U, D> extends SessionLifetime {
  store: OpaqueSessionConfig<SessionContents<U, D>, E>["store"];
  beforeReplace?: never;
}

export interface SessionActions<E, U, D> {
  sessionCreate(this: void, event: E, contents: SessionContents<U, D>): Promise<AuthSession<U, D>>;
  sessionRead(this: void, event: E): Promise<AuthSession<U, D> | undefined>;
  sessionRequire(this: void, event: E): Promise<AuthSession<U, D>>;
  sessionUpdate(
    this: void,
    event: E,
    edit: SessionEdit<D>,
    options?: { renew?: boolean },
  ): Promise<AuthSession<U, D>>;
  sessionRotateToken(
    this: void,
    event: E,
    options?: { renew?: boolean },
  ): Promise<AuthSession<U, D>>;
  sessionReplace(
    this: void,
    event: E,
    previous: Pick<AuthSession<U, D>, "id">,
    contents: SessionContents<U, D>,
  ): Promise<AuthSession<U, D>>;
  /** Remove the cookie. Only an opaque store revokes the presented token. */
  sessionClear(this: void, event: E): Promise<void>;
}

export type SessionKey<E extends WebRequestEvent> = (
  event: E,
) => JWESessionKey | Promise<JWESessionKey>;
