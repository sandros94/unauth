import {
  type CookieAttributes,
  type ExpiresIn,
  type SessionDriver,
  type SessionSource,
  type WebSessionEvent,
  assertSessionConfig,
  sessionTransportOptions,
  webSessionDriver,
} from "unjwt/session";
import { configError, durationSeconds } from "../_internal/shared.ts";
import type { UnauthError } from "../error.ts";
import { MAX_TOKEN_BYTES, createOpaqueToken } from "../token/opaque-token.ts";
import { type OpaqueContext, bindSession } from "./_internal/bind.ts";
import { tokenError, unjwtRethrown } from "./_internal/errors.ts";
import { hasEnded, newRecord, sessionSnapshot } from "./_internal/lifecycle.ts";
import { type OpaqueSessionRecord, type OpaqueSessionStore, readRecord } from "./opaque-store.ts";

/** Options for {@link defineOpaqueSession}. Durations are in seconds or duration strings. */
export interface OpaqueSessionConfig<TData, TEvent = WebSessionEvent> {
  /** Resolved at each operation so a write can join a transaction opened after a read. `open` and `issue` have no event. */
  store: OpaqueSessionStore<TData> | ((event?: TEvent) => OpaqueSessionStore<TData>);
  /** Absolute lifetime from session creation. Renewal never moves this deadline. */
  maxAge?: ExpiresIn;
  /** Inactivity limit. Only `touch()` or an explicit `activity: true` resets it. */
  inactivity?: ExpiresIn;
  /** Without a shorter token lifetime the credential lasts until the absolute session end. */
  token?: {
    maxAge: ExpiresIn;
    /** Renew a writable cookie on the first eligible read per request, immediately or at this token age. Off by default. */
    rolling?: boolean | ExpiresIn;
  };
  /** Cookie name and base of the default session header. @default "__Host-unauth" */
  name?: string;
  /** Header carrying a bare or Bearer token. A different header token takes precedence over the cookie. */
  sessionHeader?: boolean | string;
  /** Set to false for headers or tokens in hand only. */
  cookie?: false | (CookieAttributes & { chunkMaxLength?: number });
  /** Random bytes per token, 16 to 384. @default 32 */
  bytes?: number;
  /** Generate a unique session identifier. Never reuse one, even after termination. @default crypto.randomUUID */
  generateId?: () => string;
}

/** Return a patch rather than mutating the shared data or any of its nested values. */
export type OpaqueSessionUpdate<TData> =
  | Partial<TData>
  | ((data: Readonly<TData>) => Partial<TData> | undefined);

export interface OpaqueSessionWriteOptions {
  /** Issue a new credential for a fresh validity window, capped by the session deadline. */
  renew?: boolean;
  /** Count the operation as subscriber activity for the inactivity deadline. */
  activity?: boolean;
}

/** An empty handle has no live record. Use `id` to narrow the result. */
export type OpaqueSessionNone = { [K in keyof OpaqueSessionRecord<unknown>]: undefined };

/** One shared handle per request. A store conflict never falls back to creating a session. */
export interface OpaqueSession<TData extends object> {
  /** The presented or newly issued secret. Its presence does not establish validity. */
  readonly token: string | undefined;
  /** Only a cookie transport sends a token automatically. For a header or handed token, deliver it yourself. */
  readonly source: SessionSource;
  /** A rejected credential, distinct from an absent credential or a thrown storage failure. */
  readonly error: UnauthError<"ERR_SESSION_TOKEN_INVALID"> | undefined;
  /** The first read looks up the credential and may roll a cookie. Later reads share the result, not a new storage check. */
  readonly record: Promise<OpaqueSessionRecord<TData> | OpaqueSessionNone>;
  /** Start a fresh session. Does not retire a previous one. Use `replace` for coordinated succession. */
  create(data: TData): Promise<OpaqueSessionRecord<TData>>;
  /** Merge a patch into a live session. Does not issue a credential unless renewal is requested. */
  update(
    update: OpaqueSessionUpdate<TData>,
    options?: OpaqueSessionWriteOptions,
  ): Promise<OpaqueSessionRecord<TData>>;
  /** Issue a new token for this session. The store decides how to retire the previous credential. */
  rotate(
    update?: OpaqueSessionUpdate<TData>,
    options?: OpaqueSessionWriteOptions,
  ): Promise<OpaqueSessionRecord<TData>>;
  /** Record subscriber activity without changing data or the credential. */
  touch(): Promise<OpaqueSessionRecord<TData>>;
  /** After verifying authentication, retire the expected session and create a fresh one. Requires `store.replace`. */
  replace(expectedId: string, data: TData): Promise<OpaqueSessionRecord<TData>>;
  /** Revoke the presented token and remove its cookie. Does not promise to end other credentials. No preliminary read. */
  clear(): Promise<OpaqueSessionNone>;
  /** End the entire live session. Requires `store.end`. A conflict is not success. */
  end(): Promise<OpaqueSessionNone>;
}

/** One opaque session definition, shared across requests. */
export interface OpaqueSessionDefinition<TData extends object, TEvent = WebSessionEvent> {
  /** Bind without reading the store. A later call with the same request returns the same handle. */
  use(event: TEvent): OpaqueSession<TData>;
  /** Extract the unverified secret for application-owned lookups, without a store read. */
  token(event: TEvent): string | undefined;
  /** Create a fresh session and return its credential without a transport. */
  issue(data: TData): Promise<string>;
  /** Look up a token without rolling it or recording activity. Throws `ERR_SESSION_TOKEN_INVALID` on a miss or expiry. */
  open(token: string): Promise<OpaqueSessionRecord<TData>>;
}

/**
 * Define a session with application-owned storage. Session times are epoch milliseconds.
 * `update`, `rotate`, `touch`, `end` and `replace` require a live session (`ERR_SESSION_NONE`).
 * `ERR_SESSION_CONFLICT` means the store refused a conditional change.
 * `ERR_SESSION_DELIVERY` means storage changed before writing the response failed.
 *
 * @example
 * const sessions = defineOpaqueSession<{ userId: string }>({store, maxAge: '30D', token: {maxAge: '1h'}});
 * const session = sessions.use(event);
 * const {id, data} = await session.record;
 * if (id !== undefined) return data.userId;
 */
export function defineOpaqueSession<
  TData extends object,
  TEvent extends WebSessionEvent = WebSessionEvent,
>(config: OpaqueSessionConfig<TData, TEvent>): OpaqueSessionDefinition<TData, TEvent>;
export function defineOpaqueSession<TData extends object, TEvent>(
  config: OpaqueSessionConfig<TData, TEvent>,
  options: { driver: SessionDriver<TEvent> },
): OpaqueSessionDefinition<TData, TEvent>;
export function defineOpaqueSession<TData extends object, TEvent>(
  config: OpaqueSessionConfig<TData, TEvent>,
  options?: { driver?: SessionDriver<TEvent> },
): OpaqueSessionDefinition<TData, TEvent> {
  const driver = options?.driver ?? defaultDriver<TEvent>();
  const { prefix } = driver;
  const name = config.name ?? "__Host-unauth";
  unjwtRethrown(() => assertSessionConfig(config, { name, prefix }));
  const bytes = config.bytes ?? 32;
  if (!Number.isInteger(bytes) || bytes < 16 || bytes > MAX_TOKEN_BYTES)
    throw configError(
      `A session token needs a whole number of 16 to ${MAX_TOKEN_BYTES} random bytes, got ${bytes}.`,
      { prefix },
    );

  const duration = (value: ExpiresIn, label: string) =>
    durationSeconds(value, { label: `A session's "${label}"`, prefix }) * 1000;
  const maxAge = config.maxAge === undefined ? undefined : duration(config.maxAge, "maxAge");
  if ("idle" in config)
    throw configError(
      'The sampled "idle" option was removed. Use "inactivity" and record activity explicitly with touch() or activity: true.',
      { prefix },
    );
  const idle =
    config.inactivity === undefined ? undefined : duration(config.inactivity, "inactivity");
  const tokenAge =
    config.token === undefined ? undefined : duration(config.token.maxAge, "token.maxAge");
  const roll = config.token?.rolling;
  const rolling =
    roll === false || roll === undefined
      ? undefined
      : roll === true
        ? true
        : duration(roll, "token.rolling");
  if (
    tokenAge !== undefined &&
    maxAge !== undefined &&
    (tokenAge > maxAge || (rolling !== undefined && tokenAge === maxAge))
  )
    throw configError(
      "Use a token lifetime within the session lifetime and a shorter one for rolling.",
      { prefix },
    );
  if (typeof rolling === "number" && tokenAge !== undefined && rolling >= tokenAge)
    throw configError('Use a "token.rolling" threshold shorter than "token.maxAge".', { prefix });

  const { store } = config;
  const context: OpaqueContext<TData, TEvent> = {
    name,
    prefix,
    bytes,
    maxAge,
    idle,
    tokenAge,
    rolling,
    generateId: config.generateId ?? (() => crypto.randomUUID()),
    transport: sessionTransportOptions(config, { name }),
    store: typeof store === "function" ? store : () => store,
  };
  const use = (event: TEvent) => bindSession(driver, event, context);
  return {
    use,
    token: (event) => use(event).token,
    async issue(data) {
      const { token } = await createOpaqueToken({ bytes });
      await context.store().save(token, newRecord(data, context, Date.now()));
      return token;
    },
    async open(token) {
      const row = readRecord<TData>(await context.store().find(token), context);
      if (!row || hasEnded(row, Date.now()))
        throw tokenError(prefix, { reason: row ? "expired" : "unknown" });
      return sessionSnapshot(row);
    },
  };
}

function defaultDriver<TEvent>(): SessionDriver<TEvent> {
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the driverless overload restricts TEvent to WebSessionEvent
  return webSessionDriver({ prefix: "[unauth/session]" }) as SessionDriver<TEvent>;
}
