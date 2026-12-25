import { afterEach, beforeEach, describe, expect, expectTypeOf, it, vi } from "vitest";
import {
  defineOpaqueSession,
  kvSessionStore,
  type OpaqueSessionRecord,
  type OpaqueSessionStore,
} from "../../src/session/index.ts";
import type { CacheDriver } from "../../src/_internal/cache-driver.ts";

interface Data {
  userId: string;
  workspace?: string;
}
const user = { userId: "u1" };
const start = Date.UTC(2026, 0, 1, 12);
const at = (seconds: number) => start + seconds * 1000;
const clock = (seconds: number) => vi.setSystemTime(at(seconds));

beforeEach(() => {
  vi.useFakeTimers({ now: start });
});
afterEach(() => {
  vi.useRealTimers();
});

describe("opaque session lifecycle", () => {
  it("keeps creation explicit, including after an unknown or expired credential", async () => {
    const { sessions, rows } = fixture();
    const token = await sessions.issue(user);
    clock(30);
    for (const raw of [undefined, "unknown", token]) {
      const event = request(raw);
      const session = sessions.use(event);
      await expect(session.update({ workspace: "draft" })).rejects.toMatchObject({
        code: "ERR_SESSION_NONE",
      });
      expect(rows.size).toBe(1);
      expect(session.token).toBe(raw);
    }
    const fresh = request();
    const created = await sessions.use(fresh).create(user);
    expect(await sessions.open(sessions.token(fresh)!)).toEqual(created);
    expectTypeOf<ReturnType<typeof sessions.use>["create"]>().parameter(0).toEqualTypeOf<Data>();
  });

  it("distinguishes editing, rotating and renewing, and caps each token at the original session end", async () => {
    const { sessions } = fixture();
    const token = await sessions.issue(user);
    const event = request(token);
    const session = sessions.use(event);
    const initial = await session.record;
    clock(10);
    const edit = await session.update({ workspace: "draft" });
    expect(edit.credential).toEqual({ issuedAt: start, expiresAt: at(30) });
    expect(event.res.headers.getSetCookie()).toEqual([]);
    clock(14);
    const rotated = await session.rotate();
    expect(rotated.credential).toEqual({ issuedAt: at(14), expiresAt: at(30) });
    expect(rotated.id).toBe(initial.id);
    expect(session.token).not.toBe(token);
    await expect(sessions.open(token)).rejects.toMatchObject({ cause: { reason: "unknown" } });
    clock(25);
    expect((await session.update({ workspace: "new" }, { renew: true })).expiresAt).toBe(at(55));
    clock(54);
    expect((await session.rotate(undefined, { renew: true })).expiresAt).toBe(at(84));
    clock(80);
    const last = await session.rotate(undefined, { renew: true });
    expect(last.expiresAt).toBe(at(90));
    expect(last.absoluteExpiresAt).toBe(at(90));
    expect(last.data.workspace).toBe("new");
    expect(event.res.headers.getSetCookie()).toHaveLength(1);
    expect(event.res.headers.getSetCookie()[0]).toContain(new Date(at(90)).toUTCString());
    clock(90);
    expect((await session.record).id).toBeUndefined();
    await expect(session.rotate()).rejects.toMatchObject({ code: "ERR_SESSION_NONE" });
  });

  it("rolls only eligible cookies, once per request, and only while the deadline can advance", async () => {
    const { sessions } = fixture({ rolling: 15 });
    let token = await sessions.issue(user);
    for (const [t, until, write] of [
      [14, 30, false],
      [15, 45, true],
      [31, 61, true],
      [60, 90, true],
      [76, 90, false],
    ] as const) {
      clock(t);
      const event = request(token);
      const h = sessions.use(event);
      expect(sessions.token(event)).toBe(token);
      const [a, b] = await Promise.all([h.record, h.record]);
      expect(a).toBe(b);
      expect(a.expiresAt).toBe(at(until));
      expect(event.res.headers.getSetCookie()).toHaveLength(Number(write));
      token = h.token!;
    }
    const second = await sessions.issue(user);
    clock(92);
    const readonly = sessions.use({ req: request(second).req });
    expect((await readonly.record).expiresAt).toBe(at(106));
    expect((await sessions.use({ token: second }).record).expiresAt).toBe(at(106));
    expect((await sessions.open(second)).expiresAt).toBe(at(106));
  });

  it("a shorter idle deadline does not shorten the cookie or move on passive reads, edits or renewal", async () => {
    const { sessions } = fixture({ idle: 12 });
    const event = request();
    const h = sessions.use(event);
    await h.create(user);
    expect(event.res.headers.getSetCookie()[0]).toContain(new Date(at(30)).toUTCString());
    clock(5);
    expect((await h.touch()).expiresAt).toBe(at(17));
    clock(12);
    expect((await h.record).expiresAt).toBe(at(17));
    expect((await h.update({ workspace: "job" })).expiresAt).toBe(at(17));
    clock(16);
    const renewed = await h.rotate(undefined, { renew: true });
    expect(renewed.credential.expiresAt).toBe(at(46));
    expect(renewed.expiresAt).toBe(at(17));
    clock(17);
    await expect(h.touch()).rejects.toMatchObject({ code: "ERR_SESSION_NONE" });
    await expect(sessions.open(h.token!)).rejects.toMatchObject({ cause: { reason: "expired" } });
  });

  it("preserves independent credentials until their own retirement and ends all of A without touching B", async () => {
    const { sessions, rows } = fixture({ keep: true });
    const t1 = await sessions.issue(user);
    const t2 = await sessions.issue(user);
    const h = sessions.use(request(t1));
    const a = await h.rotate();
    expect((await sessions.open(t1)).id).toBe(a.id);
    expect(rows.size).toBe(3);
    await h.end();
    expect([...rows.keys()]).toEqual([t2]);
    expect((await sessions.open(t2)).id).not.toBe(a.id);
    expect(h.token).toBeUndefined();
  });

  it("replaces only the initiating session with fresh data and refuses a delayed second replacement", async () => {
    const { sessions, rows } = fixture();
    const token = await sessions.issue({ ...user, workspace: "old" });
    const first = sessions.use(request(token));
    const late = sessions.use(request(token));
    const id = (await late.record).id!;
    await expect(first.replace("other", user)).rejects.toMatchObject({
      code: "ERR_SESSION_CONFLICT",
    });
    clock(25);
    const next = await first.replace(id, user);
    expect(next.id).not.toBe(id);
    expect(next.absoluteExpiresAt).toBe(at(115));
    expect(next.data).toEqual(user);
    await expect(late.replace(id, user)).rejects.toMatchObject({ code: "ERR_SESSION_CONFLICT" });
    expect(rows.size).toBe(1);
    expect(rows.has(token)).toBe(false);
  });

  it("does not report successful termination on a failed condition", async () => {
    const { sessions } = fixture();
    const token = await sessions.issue(user);
    const event = request(token);
    const stale = sessions.use(event);
    await stale.record;
    await sessions.use(request(token)).update({ workspace: "new" });
    await expect(stale.end()).rejects.toMatchObject({ code: "ERR_SESSION_CONFLICT", status: 409 });
    expect(event.res.headers.getSetCookie()).toEqual([]);
    expect((await sessions.open(token)).data.workspace).toBe("new");
  });

  it("does not let generic KV promise atomic replacement or whole-session termination", async () => {
    const entries = new Map<string, unknown>();
    const driver: CacheDriver = {
      // oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- CacheDriver.get takes its type from the caller
      get: <T>(k: string) => entries.get(k) as T,
      set(k, v) {
        entries.set(k, v);
      },
    };
    const def = defineOpaqueSession<Data>({
      store: kvSessionStore(driver),
      maxAge: 90,
      token: { maxAge: 30 },
    });
    const token = await def.issue(user);
    const h = def.use(request(token));
    const id = (await h.record).id!;
    await expect(h.end()).rejects.toMatchObject({ code: "ERR_UNAUTH_CONFIG_INVALID" });
    await expect(h.replace(id, user)).rejects.toMatchObject({ code: "ERR_UNAUTH_CONFIG_INVALID" });
    expect((await def.open(token)).id).toBe(id);
  });

  it("refuses legacy sampling rather than silently changing the meaning of idle", () => {
    const { store } = fixture();
    const legacy = { store, idle: "7D" } as const;
    expect(() => defineOpaqueSession(legacy)).toThrow(
      expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
    );
  });

  it("rejects late and stale changes without trusting mutable metadata", async () => {
    const { sessions } = fixture();
    const token = await sessions.issue(user);
    const h = sessions.use(request(token));
    const row = await h.record;
    expect(Reflect.set(row, "expiresAt", at(99))).toBe(false);
    expect(Reflect.set(row.credential!, "expiresAt", at(99))).toBe(false);
    clock(30);
    await expect(h.update({ workspace: "late" })).rejects.toMatchObject({
      code: "ERR_SESSION_NONE",
    });
  });

  it("reports a response failure after committing a rotation without pretending it rolled back", async () => {
    const { sessions } = fixture();
    const token = await sessions.issue(user);
    const event = request(token);
    const h = sessions.use(event);
    vi.spyOn(event.res.headers, "append").mockImplementation(() => {
      throw new Error("response closed");
    });
    await expect(h.rotate()).rejects.toMatchObject({
      code: "ERR_SESSION_DELIVERY",
      cause: { operation: "write" },
    });
    expect(h.token).not.toBe(token);
    await expect(sessions.open(token)).rejects.toMatchObject({ code: "ERR_SESSION_TOKEN_INVALID" });
    expect((await sessions.open(h.token!)).data).toEqual(user);
  });

  it("does not lengthen a credential during renewal if no new lifetime is configured", async () => {
    const { sessions, store } = fixture();
    const token = await sessions.issue(user);
    const changed = defineOpaqueSession({ store, maxAge: 120 });
    clock(20);
    const rotated = await changed.use(request(token)).rotate(undefined, { renew: true });
    expect(rotated.expiresAt).toBe(at(30));
  });

  it("shares a pending storage failure instead of retrying the same lookup", async () => {
    const { store, sessions } = fixture();
    const h = sessions.use(request("cookie"));
    const failure = new Error("storage unavailable");
    const find = vi.spyOn(store, "find").mockRejectedValue(failure);
    const results = await Promise.allSettled([h.record, h.record]);
    expect(results).toEqual(
      Array.from({ length: 2 }, () => ({ status: "rejected", reason: failure })),
    );
    expect(find).toHaveBeenCalledTimes(1);
    expect(h.error).toBeUndefined();
  });

  it("preserves a concurrent edit and refuses an update based on an older version", async () => {
    const { sessions } = fixture();
    const token = await sessions.issue(user);
    const late = sessions.use(request(token));
    await late.record;
    await sessions.use(request(token)).update({ workspace: "new" });
    await expect(late.update({ workspace: "stale" })).rejects.toMatchObject({
      code: "ERR_SESSION_CONFLICT",
      cause: { operation: "update" },
    });
    expect((await sessions.open(token)).data.workspace).toBe("new");
  });

  it("does not trust a legacy store row or a derived deadline past the token end", async () => {
    const { sessions, store } = fixture();
    const token = await sessions.issue(user);
    const row = await sessions.open(token);
    for (const invalid of [
      { ...row, expiresAt: at(110) },
      { ...row, credential: undefined },
    ]) {
      vi.spyOn(store, "find").mockResolvedValue(invalid as OpaqueSessionRecord<Data>);
      await expect(sessions.open(token)).rejects.toMatchObject({
        code: "ERR_SESSION_TOKEN_INVALID",
      });
      expect((await sessions.use(request(token)).record).id).toBeUndefined();
    }
  });

  it("does not write or invalidate concurrent readers for an empty patch", async () => {
    const { sessions, store } = fixture();
    const h = sessions.use(request(await sessions.issue(user)));
    const update = vi.spyOn(store, "update");
    const initial = await h.record;
    expect(await h.update({})).toBe(initial);
    expect(await h.update(() => undefined)).toBe(initial);
    expect(update).not.toHaveBeenCalled();
  });

  it("requires each configured deadline, even when another clock still bounds the record", async () => {
    const { sessions, store } = fixture({ idle: 12 });
    const token = await sessions.issue(user);
    const row = await sessions.open(token);
    const find = vi.spyOn(store, "find");

    for (const invalid of [
      { ...row, absoluteExpiresAt: undefined },
      { ...row, credential: { issuedAt: start, expiresAt: undefined } },
      { ...row, idleExpiresAt: undefined, expiresAt: at(30) },
      { ...row, updatedAt: at(1), credential: { issuedAt: at(1), expiresAt: at(30) } },
      { ...row, credential: { issuedAt: start, expiresAt: at(91) } },
    ]) {
      find.mockResolvedValue(invalid);
      await expect(sessions.open(token)).rejects.toMatchObject({
        code: "ERR_SESSION_TOKEN_INVALID",
      });
      const handle = sessions.use(request(token));
      expect((await handle.record).id).toBeUndefined();
      await expect(handle.rotate()).rejects.toMatchObject({ code: "ERR_SESSION_NONE" });
    }
  });

  it("rejects invalid rolling policies before issuing anything", () => {
    const { store } = fixture();
    for (const token of [
      { maxAge: 0 },
      { maxAge: 30, rolling: 30 },
      { maxAge: 30, rolling: 0 },
      { maxAge: 90, rolling: true },
    ]) {
      expect(() => defineOpaqueSession({ store, maxAge: 90, token })).toThrow(
        expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
      );
    }
  });
});

function request(token?: string) {
  return {
    req: new Request("https://app.test/", {
      headers: token ? { cookie: `__Host-unauth=${token}` } : {},
    }),
    res: { headers: new Headers() },
  };
}

function fixture(options: { keep?: boolean; idle?: number; rolling?: number } = {}) {
  const rows = new Map<string, OpaqueSessionRecord<Data>>();
  const remove = (id: string) => {
    for (const [k, r] of rows) if (r.id === id) rows.delete(k);
  };
  const store: OpaqueSessionStore<Data> = {
    find: (k) => rows.get(k) ?? null,
    save(k, r) {
      rows.set(k, r);
    },
    delete(k) {
      rows.delete(k);
    },
    update(k, r, expected) {
      if (rows.get(k)?.version !== expected.version) return false;
      rows.set(k, r);
      return true;
    },
    touch(k, t) {
      const r = rows.get(k);
      if (!r) return false;
      rows.set(k, { ...r, ...t });
      return true;
    },
    rekey(k, n, r) {
      if (!rows.has(k)) return false;
      if (!options.keep) rows.delete(k);
      rows.set(n, r);
      return true;
    },
    end(k, expected) {
      const r = rows.get(k);
      if (!r || r.id !== expected.id || r.version !== expected.version) return false;
      remove(r.id);
      return true;
    },
    replace(k, n, r, expected) {
      const old = rows.get(k);
      if (!old || old.id !== expected.id || old.version !== expected.version) return false;
      remove(old.id);
      rows.set(n, r);
      return true;
    },
  };
  const sessions = defineOpaqueSession<Data>({
    store,
    maxAge: 90,
    inactivity: options.idle,
    token: { maxAge: 30, rolling: options.rolling },
  });
  return { sessions, rows, store };
}
