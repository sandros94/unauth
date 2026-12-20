import type { CacheDriver } from "../_internal/cache-driver.ts";
import { isRecord } from "../_internal/shared.ts";
import { hashOpaqueToken } from "../token/opaque-token.ts";

type Awaitable<T> = T | Promise<T>;

/** What a store holds for one session. Times are ms since the epoch. */
export interface OpaqueSessionRecord<TData> {
  /** The session's id, minted at creation and kept across `rotate()`: what lists and audits name. */
  id: string;
  /** When the session was created; an absolute lifetime counts from here. Never moves. */
  createdAt: number;
  /** When the session was last written or extended; an idle lifetime counts from here. */
  updatedAt: number;
  /** When the session ends, `undefined` for never: the sooner of its absolute and idle ends. */
  expiresAt: number | undefined;
  data: TData;
}

/** The times a store writes when a session is extended. */
export interface OpaqueSessionTimes {
  updatedAt: number;
  expiresAt: number | undefined;
}

/**
 * Where sessions live. Each verb is handed the token as the client holds it, and the row shape is
 * the store's business. A store SHOULD keep the token's hash (`hashOpaqueToken` of
 * `unauth/token`), never the token: whoever reads the store then holds no session. Each verb is
 * one statement on a SQL store; {@link kvSessionStore} builds them over a key-value
 * `CacheDriver`. A store that throws fails the call.
 */
export interface OpaqueSessionStore<TData> {
  /** The record under `token`, `null` for none. The session checks `expiresAt` itself. */
  find(token: string): Awaitable<OpaqueSessionRecord<TData> | null>;
  /** Stores `record` under `token`, replacing what was there. */
  save(token: string, record: OpaqueSessionRecord<TData>): Awaitable<void>;
  /**
   * Writes `record` over the session under `token`. `false` when there is none, and nothing is
   * stored then: a session removed or moved under another token since it was read never comes back.
   */
  update(token: string, record: OpaqueSessionRecord<TData>): Awaitable<boolean>;
  /** Moves the end of the session under `token`; `false` when there is none to move. */
  touch(token: string, times: OpaqueSessionTimes): Awaitable<boolean>;
  /**
   * Moves the session from `from` to `to` and writes `record` over it, its data included: `from`
   * names nothing after. `false` when there is none, and nothing is stored then.
   */
  rekey(from: string, to: string, record: OpaqueSessionRecord<TData>): Awaitable<boolean>;
  /** Removes the session under `token`; nothing there is no error. */
  delete(token: string): Awaitable<void>;
}

/** Options of {@link kvSessionStore}. */
export interface KvSessionStoreOptions {
  /** What every key starts with. @default "" */
  prefix?: string;
}

/**
 * An {@link OpaqueSessionStore} over a key-value {@link CacheDriver} (an ocache storage, a KV
 * namespace, Redis, memory): one entry per token, the SHA-256 of the token (`hashOpaqueToken`) as
 * the key after `prefix`, the record as the value, the driver's `ttl` hint set to the record's
 * end. The driver never sees a token. `update`, `touch` and `rekey` are a read and a write, and the
 * driver's own consistency decides what happens in between: a session deleted between the two is
 * written back. Where a deleted session must never return, write a store whose verbs are each one
 * conditional statement.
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
  return {
    find: async (token) => readRecord<TData>(await driver.get(await keyOf(token))),
    save: async (token, record) => {
      await put(await keyOf(token), record);
    },
    update: async (token, record) => {
      const key = await keyOf(token);
      if (!readRecord<TData>(await driver.get(key))) return false;
      await put(key, record);
      return true;
    },
    touch: async (token, times) => {
      const key = await keyOf(token);
      const record = readRecord<TData>(await driver.get(key));
      if (!record) return false;
      await put(key, { ...record, ...times });
      return true;
    },
    rekey: async (from, to, record) => {
      const key = await keyOf(from);
      if (!readRecord<TData>(await driver.get(key))) return false;
      await put(await keyOf(to), record);
      await driver.set(key, null);
      return true;
    },
    delete: async (token) => {
      await driver.set(await keyOf(token), null);
    },
  };
}

/**
 * `raw` as a session record when it has the shape of one, `null` otherwise: a store answering junk
 * (a corrupted entry, another kind of value under the key) is a miss, never a session.
 */
export function readRecord<TData>(raw: unknown): OpaqueSessionRecord<TData> | null {
  if (!isRecord(raw)) return null;
  const { id, createdAt, updatedAt, expiresAt, data } = raw;
  if (typeof id !== "string" || id === "") return null;
  if (!isTime(createdAt) || !isTime(updatedAt)) return null;
  if (expiresAt !== undefined && expiresAt !== null && !isTime(expiresAt)) return null;
  if (!isRecord(data)) return null;
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the record under a token is what this session's `update()` or `issue()` wrote: the application's `TData`
  return { id, createdAt, updatedAt, expiresAt: expiresAt ?? undefined, data: data as TData };
}

function isTime(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}
