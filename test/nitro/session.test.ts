import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { defineJWESession, generateJWK } from "unjwt/session";
import type { WebRequestEvent } from "../../src/n/request-event.ts";
import type { OpaqueSessionRecord, OpaqueSessionStore } from "../../src/session/opaque-store.ts";
import { authorization } from "../../src/nitro/runtime/authorization.ts";
import { managedServer } from "../../src/nitro/runtime/index.ts";
import { opaqueSessions } from "../../src/nitro/runtime/managed.ts";
import { publicAuthorization } from "../../src/nitro/runtime/public.ts";
import { sealedSessions } from "../../src/nitro/runtime/sealed.ts";
import type { SessionContents } from "../../src/nitro/runtime/session.ts";
import { defineCatalog, read } from "../../src/z/index.ts";

type User = { id: string };
type Data = { workspace: string };
type Contents = SessionContents<User, Data>;
const start = Date.UTC(2026, 0, 1);
const at = (s: number) => start + s * 1000;
const policy = { maxAge: 90, token: { maxAge: 30, rolling: 15 } };
const user = { id: "a" };
const data = { workspace: "private" };
const grants = read(defineCatalog({ permissions: ["report:read"] })).issue({
  subject: "a",
  rules: [],
});
const key = await generateJWK("A256GCM");

beforeEach(() => {
  vi.useFakeTimers({ now: start });
});
afterEach(() => {
  vi.useRealTimers();
});

function event(cookie?: string) {
  return {
    req: new Request("https://app.test/", { headers: cookie ? { cookie } : {} }),
    res: { headers: new Headers() },
  };
}
function cookieOf(e: WebRequestEvent) {
  const cookies = e.res.headers.getSetCookie();
  expect(cookies).toHaveLength(1);
  return cookies[0]!.split(";")[0]!;
}

function setup(kind: string) {
  const rows = new Map<string, OpaqueSessionRecord<Contents>>();
  const find = vi.fn((token: string) => rows.get(token) ?? null);
  const store: OpaqueSessionStore<Contents> = {
    find,
    save(token, row) {
      rows.set(token, structuredClone(row));
    },
    update(token, row, expected) {
      if (rows.get(token)?.version !== expected.version) return false;
      rows.set(token, structuredClone(row));
      return true;
    },
    touch() {
      throw new Error("unexpected touch");
    },
    rekey(from, to, row, expected) {
      if (rows.get(from)?.version !== expected.version) return false;
      rows.delete(from);
      rows.set(to, structuredClone(row));
      return true;
    },
    replace(from, to, row, expected) {
      if (rows.get(from)?.id !== expected.id) return false;
      rows.delete(from);
      rows.set(to, structuredClone(row));
      return true;
    },
    delete(token) {
      rows.delete(token);
    },
  };
  const sessions =
    kind === "opaque"
      ? opaqueSessions<WebRequestEvent, User, Data>({ ...policy, store })
      : sealedSessions<WebRequestEvent, User, Data>(policy, () => key);
  return { sessions, find };
}

describe.each(["sealed", "opaque"])("%s managed sessions", (kind) => {
  it("shares the managed lookup across separate session and authorization projections", async () => {
    const { sessions, find } = setup(kind);
    const { session } = managedServer(sessions, {
      public: ({ user: account }) => ({ id: account.id }),
    });
    const reader = authorization({ permissions: ["report:read"] });
    const authz = publicAuthorization(
      reader,
      async ({ session: bound }) => {
        const current = await bound.read();
        if (!current?.grants) return undefined;
        return { subject: current.user.id, grants: current.grants };
      },
      session,
    );
    const login = event();
    await session.create(login, { user, data, grants });
    const request = event(cookieOf(login));
    expect(await session.public(request)).toStrictEqual({ signedIn: true, user });
    expect(await authz.public(request)).toStrictEqual({ subject: user.id, grants });
    expect(find).toHaveBeenCalledTimes(kind === "opaque" ? 1 : 0);
    expect(request.res.headers.getSetCookie()).toEqual([]);
    await session.update(request, { grants: undefined });
    expect(await authz.public(request)).toBeUndefined();
    expect(await session.public(request)).toStrictEqual({ signedIn: true, user });
  });

  it("refuses guest writes and account changes, preserves lifetime on edits, rotates and replaces", async () => {
    const { sessions } = setup(kind);
    const guest = event();
    expect(await sessions.sessionRead(guest)).toBeUndefined();
    await expect(sessions.sessionRequire(guest)).rejects.toMatchObject({ status: 401 });
    await expect(sessions.sessionUpdate(guest, { data })).rejects.toMatchObject({ status: 401 });
    expect(guest.res.headers.getSetCookie()).toEqual([]);
    const initial = await sessions.sessionCreate(guest, { user, data, grants });
    expect(initial.expiresAt).toBe(at(90));
    const firstCookie = cookieOf(guest);
    const request = event(firstCookie);
    vi.setSystemTime(at(10));
    // @ts-expect-error -- account changes require a fresh session
    await expect(sessions.sessionUpdate(request, { user: { id: "b" } })).rejects.toMatchObject({
      code: "ERR_UNAUTH_CONFIG_INVALID",
    });
    const edit = await sessions.sessionUpdate(request, { data: { workspace: "next" } });
    expect(edit.credential).toEqual({
      issuedAt: kind === "opaque" ? start : at(10),
      expiresAt: at(30),
    });
    expect(edit.grants).toEqual(grants);
    expect(request.res.headers.getSetCookie()).toHaveLength(kind === "opaque" ? 0 : 1);
    vi.setSystemTime(at(24));
    const second = await sessions.sessionRotateToken(request, { renew: true });
    expect(second.id).toBe(initial.id);
    expect(second.credential).toEqual({ issuedAt: at(24), expiresAt: at(54) });
    const secondCookie = cookieOf(request);
    expect(secondCookie).not.toEqual(firstCookie);
    const next = event(secondCookie);
    await expect(sessions.sessionReplace(next, { id: "wrong" }, { user })).rejects.toMatchObject({
      code: "ERR_SESSION_CONFLICT",
    });
    expect(next.res.headers.getSetCookie()).toHaveLength(0);
    const successor = await sessions.sessionReplace(next, initial, { user });
    expect(successor.id).not.toBe(initial.id);
    expect(successor.expiresAt).toBe(at(114));
    const last = event(cookieOf(next));
    const loaded = await sessions.sessionRequire(last);
    expect(loaded).toEqual(successor);
    expect(loaded.data).toBeUndefined();
    expect(loaded.grants).toBeUndefined();
    await sessions.sessionClear(last);
    expect(await sessions.sessionRead(last)).toBeUndefined();
    expect(cookieOf(last)).toBe("__Host-unauth=");
    const retained = await sessions.sessionRead(event(cookieOf(next)));
    expect(!!retained).toBe(kind === "sealed");
  });

  it("applies getter-backed edits and distinguishes omission from explicit removal", async () => {
    class ChangeWorkspace {
      get data() {
        return { workspace: "next" };
      }
    }

    class RemoveGrants {
      get grants() {
        return undefined;
      }
    }

    const { sessions } = setup(kind);
    const request = event();
    await sessions.sessionCreate(request, { user, data, grants });

    const edited = await sessions.sessionUpdate(request, new ChangeWorkspace());
    expect(edited.data).toEqual({ workspace: "next" });
    expect(edited.grants).toEqual(grants);

    await sessions.sessionUpdate(request, new RemoveGrants());
    const current = await sessions.sessionRequire(request);
    expect(current.data).toEqual(edited.data);
    expect(current.grants).toBeUndefined();
  });

  it("removes grants on an explicit undefined without replacing or renewing the session", async () => {
    const { sessions, find } = setup(kind);
    const login = event();
    const initial = await sessions.sessionCreate(login, { user, data, grants });
    const original = cookieOf(login);
    const request = event(original);
    vi.setSystemTime(at(10));

    const workspace = { workspace: "other" };
    const updated = await sessions.sessionUpdate(request, { data: workspace, grants: undefined });
    expect(updated).toMatchObject({
      id: initial.id,
      user,
      data: workspace,
      expiresAt: initial.expiresAt,
      credential: { expiresAt: initial.credential.expiresAt },
    });
    expect(updated).not.toHaveProperty("grants");
    expect(await sessions.sessionRequire(request)).toEqual(updated);
    expect(find).toHaveBeenCalledTimes(kind === "opaque" ? 1 : 0);

    expect(request.res.headers.getSetCookie()).toHaveLength(kind === "sealed" ? 1 : 0);
    const cookie = kind === "sealed" ? cookieOf(request) : original;
    expect(await sessions.sessionRequire(event(cookie))).toEqual(updated);
    const retained = await sessions.sessionRequire(event(original));
    expect(retained.grants).toEqual(kind === "sealed" ? grants : undefined);
  });

  it("keeps account identity independent of edits to the returned user or sign-in input", async () => {
    const { sessions } = setup(kind);
    const e = event();
    const input = { user: { id: "original" } };
    await sessions.sessionCreate(e, input);
    input.user.id = "changed";
    const session = await sessions.sessionRequire(e);
    expect(session.user.id).toBe("original");
    session.user.id = "other";
    const updated = await sessions.sessionUpdate(e, { data });
    expect(updated.user.id).toBe("original");
    expect((await sessions.sessionRequire(event(cookieOf(e)))).user.id).toBe("original");
  });

  it("keeps managed credentials in cookies, without a second header transport", async () => {
    const { sessions } = setup(kind);
    const e = event();
    await sessions.sessionCreate(e, { user });
    const header = event();
    header.req.headers.set("x-unauth-session", cookieOf(e).split("=")[1]!);
    expect(await sessions.sessionRead(header)).toBeUndefined();
  });

  it("shares reads, renews once, stops at the original ceiling and refuses at the deadline", async () => {
    const { sessions, find } = setup(kind);
    const login = event();
    const first = await sessions.sessionCreate(login, { user });
    let cookie = cookieOf(login);
    for (const [now, end] of [
      [15, 45],
      [40, 70],
      [63, 90],
      [85, 90],
    ] as const) {
      vi.setSystemTime(at(now));
      const e = event(cookie);
      const [a, b] = await Promise.all([sessions.sessionRead(e), sessions.sessionRequire(e)]);
      expect(a).toEqual(b);
      expect(b.id).toBe(first.id);
      expect(b.credential.expiresAt).toBe(at(end));
      expect(e.res.headers.getSetCookie()).toHaveLength(now < 85 ? 1 : 0);
      if (now < 85) cookie = cookieOf(e);
    }
    expect(find).toHaveBeenCalledTimes(kind === "opaque" ? 4 : 0);
    vi.setSystemTime(at(90));
    expect(await sessions.sessionRead(event(cookie))).toBeUndefined();
  });
});

describe("managed sealed sessions", () => {
  it("shares a pending key resolution failure and never treats it as a guest session", async () => {
    const failure = new Error("deployment key unavailable");
    const resolve = vi.fn(async () => {
      throw failure;
    });
    const sessions = sealedSessions<WebRequestEvent, User, Data>(policy, resolve);
    const e = event();
    const results = await Promise.allSettled([sessions.sessionRead(e), sessions.sessionRequire(e)]);
    expect(results).toEqual(
      Array.from({ length: 2 }, () => ({ status: "rejected", reason: failure })),
    );
    expect(resolve).toHaveBeenCalledOnce();
  });

  it("uses the verified session ID and checks time after the application coordinates replacement", async () => {
    const beforeReplace = vi.fn(() => {
      vi.setSystemTime(at(30));
    });
    const sessions = sealedSessions<WebRequestEvent, User, Data>(
      { ...policy, beforeReplace },
      () => key,
    );
    const first = event();
    const previous = await sessions.sessionCreate(first, { user });
    const e = event(cookieOf(first));
    vi.setSystemTime(at(29));
    await expect(sessions.sessionReplace(e, previous, { user })).rejects.toMatchObject({
      code: "ERR_SESSION_NONE",
    });
    expect(beforeReplace).toHaveBeenCalledExactlyOnceWith({
      event: e,
      previous,
      next: expect.objectContaining({ user, id: expect.not.stringMatching(previous.id) }),
    });
    expect(e.res.headers.getSetCookie()).toHaveLength(0);
  });

  it("refuses a credential extending past the authenticated session even if unjwt can open it", async () => {
    const definition = defineJWESession({
      key,
      maxAge: 30,
      jwe: { encryptOptions: { protectedHeader: { typ: "unauth-session+jwt" } } },
    });
    const token = await definition.issue({
      contents: { user },
      sid: "local",
      siat: start / 1000,
      sexp: at(10) / 1000,
    });
    expect((await definition.open(token)).expiresAt).toBe(at(30));
    const sessions = sealedSessions<WebRequestEvent, User, Data>(policy, () => key);
    expect(await sessions.sessionRead(event(`__Host-unauth=${token}`))).toBeUndefined();
  });
});
