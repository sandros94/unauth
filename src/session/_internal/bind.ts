import {
  type SessionDriver,
  type SessionTransport,
  type SessionTransportOptions,
  assertSessionTokenSource,
  assertSessionWritable,
  claimSessionName,
  resolveSessionTransport,
} from "unjwt/session";
import { configError, isRecord } from "../../_internal/shared.ts";
import type { UnauthError } from "../../error.ts";
import { createOpaqueToken } from "../../token/opaque-token.ts";
import type {
  OpaqueSession,
  OpaqueSessionNone,
  OpaqueSessionUpdate,
  OpaqueSessionWriteOptions,
} from "../opaque-session.ts";
import { type OpaqueSessionRecord, type OpaqueSessionStore, readRecord } from "../opaque-store.ts";
import { conflictError, deliver, noSessionError, tokenError, unjwtRethrown } from "./errors.ts";
import {
  type Lifetimes,
  hasEnded,
  isRollDue,
  newRecord,
  nextCredential,
  sessionSnapshot,
  timesAt,
} from "./lifecycle.ts";

export interface OpaqueContext<TData extends object, TEvent> extends Lifetimes {
  name: string;
  prefix: string;
  bytes: number;
  generateId: () => string;
  transport: SessionTransportOptions;
  store: (event?: TEvent) => OpaqueSessionStore<TData>;
}

const NONE: OpaqueSessionNone = Object.freeze({
  id: undefined,
  createdAt: undefined,
  updatedAt: undefined,
  expiresAt: undefined,
  version: undefined,
  absoluteExpiresAt: undefined,
  idleExpiresAt: undefined,
  credential: undefined,
  data: undefined,
});
const kOpaqueSessions: unique symbol = Symbol("unauth_opaque_sessions");

export function bindSession<TData extends object, TEvent>(
  driver: SessionDriver<TEvent>,
  event: TEvent,
  context: OpaqueContext<TData, TEvent>,
): OpaqueSession<TData> {
  const { name, prefix } = context;
  type Entry = { context: OpaqueContext<TData, TEvent>; handle: OpaqueSession<TData> };
  const holder: { [kOpaqueSessions]?: Map<string, Entry> } = unjwtRethrown(() =>
    driver.state(event),
  );
  unjwtRethrown(() => claimSessionName(holder, { name, family: "opaque", prefix }));
  const bindings = (holder[kOpaqueSessions] ||= new Map());
  const existing = bindings.get(name);
  if (existing) {
    if (existing.context !== context)
      throw configError(`Use one opaque session definition per request for "${name}".`, { prefix });
    return existing.handle;
  }
  const transport = unjwtRethrown(() => resolveSessionTransport(driver, event, context.transport));
  unjwtRethrown(() => assertSessionTokenSource(transport, { prefix }));
  const handle = sessionOf(context, event, transport);
  bindings.set(name, { context, handle });
  return handle;
}

function sessionOf<TData extends object, TEvent>(
  context: OpaqueContext<TData, TEvent>,
  event: TEvent,
  transport: SessionTransport,
): OpaqueSession<TData> {
  const { prefix, bytes } = context;
  const store = () => context.store(event);
  let token = transport.malformed ? undefined : transport.read?.();
  let error: UnauthError<"ERR_SESSION_TOKEN_INVALID"> | undefined = transport.malformed
    ? tokenError(prefix, { reason: "header", header: transport.malformed.header })
    : undefined;
  let record: OpaqueSessionRecord<TData> | undefined;
  let loaded = false;
  let lookup: Promise<OpaqueSessionRecord<TData> | null> | undefined;
  let checkedRoll = false;

  // Order reads and writes on this request. A delayed lookup must not restore cleared state.
  let pending: Promise<void> = Promise.resolve();
  function run<T>(operation: () => Promise<T>): Promise<T> {
    const result = pending.then(operation);
    pending = result.then(
      () => {},
      () => {},
    );
    return result;
  }
  function writable(operation: "update" | "clear") {
    unjwtRethrown(() => assertSessionWritable(transport, { operation, prefix }));
    if (transport.malformed)
      throw tokenError(prefix, { reason: "header", header: transport.malformed.header });
  }
  async function mint() {
    const next = await createOpaqueToken({ bytes });
    unjwtRethrown(() => transport.assertFits?.(next.token));
    return next.token;
  }
  function install(row: OpaqueSessionRecord<TData>, next?: string) {
    record = sessionSnapshot(row);
    loaded = true;
    error = undefined;
    if (next !== undefined) {
      token = next;
      checkedRoll = true;
      deliver(prefix, "write", () =>
        transport.write?.(next, { expiresAt: row.credential.expiresAt }),
      );
    }
    return record;
  }
  function drop() {
    record = undefined;
    token = undefined;
    loaded = true;
    error = undefined;
    deliver(prefix, "drop", () => transport.drop?.());
    return NONE;
  }
  async function find(secret: string) {
    return readRecord<TData>(await store().find(secret), context);
  }
  async function load() {
    if (!loaded && token !== undefined) {
      lookup ??= find(token);
      const found = await lookup;
      record = found ? sessionSnapshot(found) : undefined;
      loaded = true;
      if (!record) error = tokenError(prefix, { reason: "unknown" });
    }
    if (record && hasEnded(record, Date.now())) {
      record = undefined;
      error = tokenError(prefix, { reason: "expired" });
      if (transport.writable()) transport.drop?.();
    }
    return record;
  }
  function requireCurrent(op: "update" | "rotate" | "touch" | "end" | "replace") {
    if (!record || token === undefined || hasEnded(record, Date.now())) {
      record = undefined;
      throw noSessionError(prefix, op);
    }
    return { previous: record, from: token };
  }
  async function change(
    op: "update" | "rotate" | "touch",
    update?: OpaqueSessionUpdate<TData>,
    options?: OpaqueSessionWriteOptions,
  ) {
    writable("update");
    await load();
    const { previous, from } = requireCurrent(op);
    const patch = typeof update === "function" ? update(previous.data) : update;
    if (patch !== undefined && !isRecord(patch))
      throw new TypeError(`${prefix} A session update must be a plain object.`);
    const renew = options?.renew === true;
    const next = op === "rotate" || renew ? await mint() : undefined;
    const now = Date.now();
    if (now < previous.updatedAt || hasEnded(previous, now)) throw noSessionError(prefix, op);
    const idle = op === "touch" || options?.activity ? context.idle : undefined;
    const edit = patch && Object.keys(patch).length > 0;
    if (!edit && !next && idle === undefined) return previous;
    const credential =
      next === undefined ? previous.credential : nextCredential(previous, context, now, renew);
    const times = timesAt(previous, { now, credential, idle });
    const row = {
      ...previous,
      ...times,
      credential,
      data: patch ? { ...previous.data, ...patch } : previous.data,
    };
    const target = store();
    const written =
      next !== undefined
        ? await target.rekey(from, next, row, previous)
        : !edit
          ? await target.touch(from, times, previous)
          : await target.update(from, row, previous);
    if (!written) {
      record = undefined;
      throw conflictError(prefix, op);
    }
    return install(row, next);
  }
  async function finish(op: "end" | "replace", expectedId?: string) {
    writable(op === "end" ? "clear" : "update");
    await load();
    const { previous, from } = requireCurrent(op);
    if (op === "replace" && previous.id !== expectedId) throw conflictError(prefix, op);
    return { previous, from, target: store() };
  }
  return {
    get token() {
      return token;
    },
    get error() {
      return error;
    },
    source: transport.source,
    get record() {
      return run(async () => {
        const current = await load();
        if (
          !checkedRoll &&
          current &&
          transport.source === "cookie" &&
          !transport.readonly &&
          transport.writable()
        ) {
          checkedRoll = true;
          if (isRollDue(current, context, Date.now()))
            return change("rotate", undefined, { renew: true });
        }
        return current ?? NONE;
      });
    },
    create: (data) =>
      run(async () => {
        writable("update");
        const next = await mint();
        const row = newRecord(data, context, Date.now());
        await store().save(next, row);
        return install(row, next);
      }),
    update: (patch, options) => run(() => change("update", patch, options)),
    rotate: (patch, options) => run(() => change("rotate", patch, options)),
    touch: () => run(() => change("touch")),
    replace: (expectedId, data) =>
      run(async () => {
        const { previous, from, target } = await finish("replace", expectedId);
        if (!target.replace)
          throw configError("Provide store.replace to replace the whole session atomically.", {
            prefix,
          });
        const next = await mint();
        const row = newRecord(data, context, Date.now());
        if (row.id === previous.id)
          throw configError("Generate a different ID for the replacement session.", { prefix });
        requireCurrent("replace");
        if (!(await target.replace(from, next, row, previous))) {
          record = undefined;
          throw conflictError(prefix, "replace");
        }
        return install(row, next);
      }),
    clear: () =>
      run(async () => {
        writable("clear");
        if (token !== undefined) await store().delete(token);
        return drop();
      }),
    end: () =>
      run(async () => {
        const { previous, from, target } = await finish("end");
        if (!target.end)
          throw configError("Provide store.end to terminate the whole session atomically.", {
            prefix,
          });
        if (!(await target.end(from, previous))) {
          record = undefined;
          throw conflictError(prefix, "end");
        }
        return drop();
      }),
  };
}
