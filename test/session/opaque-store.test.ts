import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CacheDriver } from "../../src/_internal/cache-driver.ts";
import {
  type OpaqueSessionRecord,
  type OpaqueSessionStore,
  kvSessionStore,
  readRecord,
} from "../../src/session/opaque-store.ts";
import { hashOpaqueToken } from "../../src/token/opaque-token.ts";

interface Data {
  userId: string;
}

const NOW = Date.UTC(2026, 0, 1, 12);
const HOUR = 60 * 60_000;

const record = (over?: Partial<OpaqueSessionRecord<Data>>): OpaqueSessionRecord<Data> => ({
  id: "sess_1",
  createdAt: NOW,
  version: 0,
  absoluteExpiresAt: undefined,
  credential: { issuedAt: NOW, expiresAt: undefined },
  updatedAt: NOW,
  idleExpiresAt: over && "expiresAt" in over ? over.expiresAt : NOW + HOUR,
  expiresAt: NOW + HOUR,
  data: { userId: "u1" },
  ...over,
});

beforeEach(() => {
  vi.useFakeTimers({ now: NOW });
});
afterEach(() => {
  vi.useRealTimers();
});

type Make = () => { store: OpaqueSessionStore<Data> };

const stores: [string, Make][] = [
  [
    "kvSessionStore over a memory driver",
    () => ({ store: kvSessionStore<Data>(memoryDriver().driver) }),
  ],
  ["a one-statement SQL-like store", () => ({ store: tableStore().store })],
];

describe.each(stores)("%s", (_name, make) => {
  it("finds what it saved, null for a token it never saw", async () => {
    const { store } = make();
    expect(await store.find("t1")).toBeNull();
    await store.save("t1", record());
    expect(await store.find("t1")).toEqual(record());
    expect(await store.find("t2")).toBeNull();
  });

  it("save replaces", async () => {
    const { store } = make();
    await store.save("t1", record());
    await store.save("t1", record({ data: { userId: "u2" }, updatedAt: NOW + 1 }));
    expect(await store.find("t1")).toEqual(record({ data: { userId: "u2" }, updatedAt: NOW + 1 }));
  });

  it("update writes over a session and reports a missing one, storing nothing then", async () => {
    const { store } = make();
    const next = record({ data: { userId: "u2" }, updatedAt: NOW + 1 });
    expect(await store.update("t1", next, record())).toBe(false);
    expect(await store.find("t1")).toBeNull();
    await store.save("t1", record());
    expect(await store.update("t1", next, record())).toBe(true);
    expect(await store.find("t1")).toEqual(next);
    await store.delete("t1");
    expect(await store.update("t1", next, record())).toBe(false);
    expect(await store.find("t1")).toBeNull();
    await store.save("t1", record());
    const moved = record({ updatedAt: NOW + 2 });
    await store.rekey("t1", "t2", moved, record());
    expect(await store.update("t1", next, record())).toBe(false);
    expect(await store.find("t1")).toBeNull();
    expect(await store.find("t2")).toEqual(moved);
  });

  it("touch moves the end and reports a missing session", async () => {
    const { store } = make();
    const times = {
      version: 1,
      updatedAt: NOW + 1,
      idleExpiresAt: NOW + 2 * HOUR,
      expiresAt: NOW + 2 * HOUR,
    };
    expect(await store.touch("t1", times, record())).toBe(false);
    await store.save("t1", record());
    expect(await store.touch("t1", times, record())).toBe(true);
    const touched = record(times);
    expect(await store.find("t1")).toEqual(touched);
    expect(
      await store.touch(
        "t1",
        { version: 2, updatedAt: NOW + 2, idleExpiresAt: undefined, expiresAt: undefined },
        touched,
      ),
    ).toBe(true);
    expect((await store.find("t1"))?.expiresAt).toBeUndefined();
  });

  it("rekey moves the session and writes the record: the old token names nothing", async () => {
    const { store } = make();
    const moved = record({ data: { userId: "u2" }, updatedAt: NOW + 1, expiresAt: NOW + 2 * HOUR });
    expect(await store.rekey("t1", "t2", moved, record())).toBe(false);
    expect(await store.find("t2")).toBeNull();
    await store.save("t1", record());
    expect(await store.rekey("t1", "t2", moved, record())).toBe(true);
    expect(await store.find("t1")).toBeNull();
    expect(await store.find("t2")).toEqual(moved);
  });

  it("delete is idempotent", async () => {
    const { store } = make();
    await store.delete("t1");
    await store.save("t1", record());
    await store.delete("t1");
    expect(await store.find("t1")).toBeNull();
    await store.delete("t1");
  });

  it("keeps sessions apart by token", async () => {
    const { store } = make();
    await store.save("t1", record());
    await store.save("t2", record({ id: "sess_2" }));
    await store.delete("t1");
    expect(await store.find("t2")).toEqual(record({ id: "sess_2" }));
  });
});

describe("kvSessionStore", () => {
  it("keys by prefix and the token's hash, never the token, with the record's end as ttl", async () => {
    const memory = memoryDriver();
    const store = kvSessionStore<Data>(memory.driver, { prefix: "s:" });
    const key = `s:${await hashOpaqueToken("tok")}`;
    await store.save("tok", record());
    expect([...memory.entries.keys()]).toEqual([key]);
    expect(memory.entries.get(key)?.ttl).toBe(3600);
    await store.touch(
      "tok",
      { version: 0, updatedAt: NOW, idleExpiresAt: undefined, expiresAt: undefined },
      record(),
    );
    expect(memory.entries.get(key)?.ttl).toBeUndefined();
    await store.update("tok", record({ expiresAt: NOW + 2 * HOUR }), record());
    expect(memory.entries.get(key)?.ttl).toBe(7200);
    await store.rekey("tok", "next", record({ expiresAt: NOW + 3 * HOUR }), record());
    const moved = `s:${await hashOpaqueToken("next")}`;
    expect([...memory.entries.keys()]).toEqual([moved]);
    expect(memory.entries.get(moved)?.ttl).toBe(10_800);
  });

  it("finds nothing under an entry keyed by the raw token", async () => {
    const memory = memoryDriver();
    const store = kvSessionStore<Data>(memory.driver);
    memory.entries.set("tok", { value: record() });
    expect(await store.find("tok")).toBeNull();
  });

  it("treats junk under a key as a miss", async () => {
    const memory = memoryDriver();
    const store = kvSessionStore<Data>(memory.driver);
    memory.entries.set(await hashOpaqueToken("tok"), { value: "junk" });
    expect(await store.find("tok")).toBeNull();
    expect(
      await store.touch(
        "tok",
        { version: 0, updatedAt: NOW, idleExpiresAt: NOW, expiresAt: NOW },
        record(),
      ),
    ).toBe(false);
    expect(await store.update("tok", record(), record())).toBe(false);
    expect(memory.entries.get(await hashOpaqueToken("tok"))?.value).toBe("junk");
  });
});

describe("readRecord", () => {
  it("accepts a record, with expiresAt absent, undefined or null", () => {
    expect(readRecord(record())).toEqual(record());
    const unbounded = record({ expiresAt: undefined });
    expect(readRecord(unbounded)).toEqual(unbounded);
    expect(readRecord({ ...unbounded, expiresAt: null })).toEqual(unbounded);
    expect(readRecord({ ...record(), expiresAt: undefined })).toBeNull();
  });

  it("refuses anything else", () => {
    for (const junk of [
      null,
      "x",
      [],
      {},
      { ...record(), id: "" },
      { ...record(), id: 1 },
      { ...record(), createdAt: "now" },
      { ...record(), updatedAt: Number.NaN },
      { ...record(), expiresAt: "soon" },
      { ...record(), data: null },
      { ...record(), data: [] },
    ]) {
      expect(readRecord(junk)).toBeNull();
    }
  });
});

function memoryDriver() {
  const entries = new Map<string, { value: unknown; ttl?: number }>();
  const state = { calls: 0 };
  const driver: CacheDriver = {
    // oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- `CacheDriver.get` types the value at its call site
    get: <T>(key: string) => {
      state.calls += 1;
      const entry = entries.get(key);
      return entry ? (structuredClone(entry.value) as T) : null;
    },
    set: (key, value, options) => {
      state.calls += 1;
      if (value === null) entries.delete(key);
      else entries.set(key, { value: structuredClone(value), ttl: options?.ttl });
    },
  };
  return {
    driver,
    entries,
    get calls() {
      return state.calls;
    },
  };
}

/** A store that answers each verb with one "statement" over a table keyed by token. */
function tableStore() {
  const rows = new Map<string, OpaqueSessionRecord<Data>>();
  const state = { statements: 0 };
  const store: OpaqueSessionStore<Data> = {
    find: (token) => {
      state.statements += 1;
      return rows.get(token) ?? null;
    },
    save: (token, row) => {
      state.statements += 1;
      rows.set(token, structuredClone(row));
    },
    update: (token, row) => {
      state.statements += 1;
      if (!rows.has(token)) return false;
      rows.set(token, structuredClone(row));
      return true;
    },
    touch: (token, times) => {
      state.statements += 1;
      const row = rows.get(token);
      if (!row) return false;
      rows.set(token, { ...row, ...times });
      return true;
    },
    rekey: (from, to, row) => {
      state.statements += 1;
      if (!rows.delete(from)) return false;
      rows.set(to, structuredClone(row));
      return true;
    },
    delete: (token) => {
      state.statements += 1;
      rows.delete(token);
    },
  };
  return {
    store,
    get statements() {
      return state.statements;
    },
  };
}
