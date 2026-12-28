import type { CacheDriver } from "../_internal/cache-driver.ts";
import { isRecord } from "../_internal/shared.ts";
import { hashOpaqueToken } from "../token/opaque-token.ts";
import { type Lifetimes, earliest, hasEnded } from "./_internal/lifecycle.ts";

type Awaitable<T> = T | Promise<T>;

/** A condition on the session that authorized a change. The token must still be live too. */
export interface OpaqueSessionExpected {
  id: string;
  version: number;
}

/** The credential presented for this session. Times are milliseconds since the epoch. */
export interface OpaqueCredential {
  issuedAt: number;
  /** Independent of inactivity, capped by the session's absolute deadline. */
  expiresAt: number | undefined;
}

/** Changes made by recording activity. Never overwrite the session's data with a stale copy. */
export interface OpaqueSessionTimes {
  version: number;
  updatedAt: number;
  idleExpiresAt: number | undefined;
  /** Earliest applicable deadline, for a direct lookup or storage TTL. */
  expiresAt: number | undefined;
}

/** One session and the particular credential used to reach it. Times are epoch milliseconds. */
export interface OpaqueSessionRecord<TData> extends OpaqueSessionTimes {
  /** Stable across token changes. This identifier is not a bearer credential. */
  id: string;
  createdAt: number;
  absoluteExpiresAt: number | undefined;
  credential: OpaqueCredential;
  /** Treat the whole value, including nested objects, as read-only. Use session operations to change it. */
  readonly data: Readonly<TData>;
}

/**
 * Application-owned persistence. Keep only a hash of each secret (`hashOpaqueToken`). A lookup
 * returns one session with the presented credential, never an entire credential collection.
 *
 * At each conditional write check that the token still authorizes the operation, that the
 * session matches `expected` and that neither has expired at execution time. Return `false`
 * without writing if the condition fails. Throw for storage errors. Use atomic conditions to
 * make these guarantees under concurrency. A read followed by a write is not atomic.
 *
 * A store retaining multiple credentials owns their individual deadlines, retirement and
 * allowed operations. Never expose elevated data through credentials that must not see it.
 */
export interface OpaqueSessionStore<TData> {
  find(token: string): Awaitable<OpaqueSessionRecord<TData> | null>;
  /** Insert a new session and its first credential. Do not reuse session identities. */
  save(token: string, record: OpaqueSessionRecord<TData>): Awaitable<void>;
  update(
    token: string,
    record: OpaqueSessionRecord<TData>,
    expected: OpaqueSessionExpected,
  ): Awaitable<boolean>;
  touch(
    token: string,
    times: OpaqueSessionTimes,
    expected: OpaqueSessionExpected,
  ): Awaitable<boolean>;
  /** Issue another credential for the same session and apply the store's retirement policy. */
  rekey(
    from: string,
    to: string,
    record: OpaqueSessionRecord<TData>,
    expected: OpaqueSessionExpected,
  ): Awaitable<boolean>;
  /** Revoke this credential. Idempotent. Does not imply session-wide termination. */
  delete(token: string): Awaitable<void>;
  /** Atomically end the expected session, including all its credentials. */
  end?(token: string, expected: OpaqueSessionExpected): Awaitable<boolean>;
  /** Atomically end the expected session and create a new one with the supplied credential. */
  replace?(
    from: string,
    to: string,
    record: OpaqueSessionRecord<TData>,
    expected: OpaqueSessionExpected,
  ): Awaitable<boolean>;
}

/** Options of {@link kvSessionStore}. */
export interface KvSessionStoreOptions {
  /** What every key starts with. @default "" */
  prefix?: string;
}

/**
 * One entry per token hash, with a TTL hint. `rekey` removes the previous key. A plain cache
 * driver cannot guarantee atomic changes or immediate revocation. A concurrent delete can be
 * undone by a pending write. Use a conditional store for those guarantees, `end` or `replace`.
 */
export function kvSessionStore<TData>(
  driver: CacheDriver,
  options?: KvSessionStoreOptions,
): OpaqueSessionStore<TData> {
  const prefix = options?.prefix ?? "";
  const keyOf = async (token: string) => `${prefix}${await hashOpaqueToken(token)}`;
  const put = (key: string, record: OpaqueSessionRecord<TData>) => {
    const ttl =
      record.expiresAt === undefined
        ? undefined
        : Math.max(1, Math.ceil((record.expiresAt - Date.now()) / 1000));
    return driver.set(key, record, ttl === undefined ? undefined : { ttl });
  };
  const current = async (key: string, expected: OpaqueSessionExpected) => {
    const row = readRecord<TData>(await driver.get(key));
    return row &&
      row.id === expected.id &&
      row.version === expected.version &&
      !hasEnded(row, Date.now())
      ? row
      : null;
  };

  return {
    find: async (token) => readRecord<TData>(await driver.get(await keyOf(token))),
    save: async (token, record) => {
      await put(await keyOf(token), record);
    },
    update: async (token, record, expected) => {
      const key = await keyOf(token);
      if (!(await current(key, expected))) return false;
      await put(key, record);
      return true;
    },
    touch: async (token, times, expected) => {
      const key = await keyOf(token);
      const row = await current(key, expected);
      if (!row) return false;
      await put(key, { ...row, ...times });
      return true;
    },
    rekey: async (from, to, record, expected) => {
      const [key, next] = await Promise.all([keyOf(from), keyOf(to)]);
      if (!(await current(key, expected))) return false;
      await put(next, record);
      await driver.set(key, null);
      return true;
    },
    delete: async (token) => {
      await driver.set(await keyOf(token), null);
    },
  };
}

/** Reject incomplete records rather than guessing deadlines from a previous storage format. */
export function readRecord<TData>(
  raw: unknown,
  limits?: Lifetimes,
): OpaqueSessionRecord<TData> | null {
  if (!isRecord(raw)) return null;
  const { id, createdAt, updatedAt, version, credential, data } = raw;
  const absoluteExpiresAt = raw.absoluteExpiresAt ?? undefined;
  const idleExpiresAt = raw.idleExpiresAt ?? undefined;
  const expiresAt = raw.expiresAt ?? undefined;
  if (
    typeof id !== "string" ||
    !id ||
    !isTime(createdAt) ||
    !isTime(updatedAt) ||
    updatedAt < createdAt ||
    typeof version !== "number" ||
    !Number.isSafeInteger(version) ||
    version < 0 ||
    !isRecord(credential) ||
    !isRecord(data)
  )
    return null;
  const { issuedAt } = credential;
  const tokenEnd = credential.expiresAt ?? undefined;
  if (
    !isTime(issuedAt) ||
    issuedAt < createdAt ||
    issuedAt > updatedAt ||
    (absoluteExpiresAt !== undefined && !isTime(absoluteExpiresAt)) ||
    (idleExpiresAt !== undefined && !isTime(idleExpiresAt)) ||
    (tokenEnd !== undefined && !isTime(tokenEnd)) ||
    (expiresAt !== undefined && !isTime(expiresAt))
  )
    return null;
  if (
    limits &&
    (issuedAt > Date.now() ||
      (limits.maxAge !== undefined && absoluteExpiresAt === undefined) ||
      (limits.idle !== undefined && idleExpiresAt === undefined) ||
      (limits.tokenAge !== undefined && tokenEnd === undefined))
  )
    return null;
  if (absoluteExpiresAt !== undefined && (tokenEnd === undefined || tokenEnd > absoluteExpiresAt))
    return null;
  if (expiresAt !== earliest(tokenEnd, idleExpiresAt)) return null;
  return {
    id,
    createdAt,
    updatedAt,
    version,
    absoluteExpiresAt,
    idleExpiresAt,
    expiresAt,
    credential: { issuedAt, expiresAt: tokenEnd },
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the application owns the data schema it stored
    data: data as TData,
  };
}

function isTime(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}
