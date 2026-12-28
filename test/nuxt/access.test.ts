import { afterEach, expect, it, vi } from "vitest";
import { accessClock, browserReader, canLoad } from "../../src/nuxt/runtime/access.ts";
import { defineCatalog, read } from "../../src/z/index.ts";

const catalog = {
  permissions: ["file:read", "file:edit", "file:share", "member:manage"],
  roles: { writer: ["file:edit"] },
  implies: { "file:edit": ["file:read"] },
  places: { "/": ["folder"], "folder": ["folder"] },
} as const;
const issuer = read(defineCatalog(catalog));
const reader = browserReader(catalog);
const root = reader.place("/");
const a = reader.place({ folder: "a" });
const child = reader.place({ folder: "a" }, { folder: "x" });
const b = reader.place({ folder: "b" });
const allowed = { permission: "file:edit", place: a.key, allowed: true } as const;
const denied = { permission: "member:manage", allowed: false } as const;
const grants = issuer.issue(
  {
    subject: 0,
    rules: [{ kind: "deny", value: "file:read", subject: 0, notBefore: 12, expiresAt: 14 }],
    branches: [
      {
        links: [[0, "team"]],
        rules: [{ kind: "assign", subject: "team", value: "writer", notBefore: 10, expiresAt: 20 }],
      },
    ],
  },
  [
    { permissions: "file:read", subtree: a.key },
    { permissions: "file:edit", target: b.key },
  ],
);

it("keeps exact answers separate from implications, ancestors, siblings and other views", () => {
  const now = vi.fn(() => 11);
  const detail = reader.select({ decisions: [allowed, denied] }, now);
  expect(detail("file:edit", { place: a })).toStrictEqual({ allowed: true });
  expect(detail("file:edit", { place: a.key })).toStrictEqual({ allowed: true });
  expect(detail("file:read", { place: a })).toBeUndefined();
  expect(detail("file:edit", { place: child })).toBeUndefined();
  expect(detail("file:edit", { place: b })).toBeUndefined();
  expect(detail("member:manage", { place: root })).toStrictEqual({ allowed: false });
  expect(detail("member:manage", { place: child })).toBeUndefined();
  for (const view of [undefined, null, { decisions: [] }]) {
    expect(reader.select(view, now)("file:edit", { place: a })).toBeUndefined();
  }
  expect(now).not.toHaveBeenCalled();
});

it("evaluates nested grants with the supplied subject, current time and a surviving witness", () => {
  let at = 9;
  const now = vi.fn(() => at);
  const view = { subject: 0, grants: { ...grants, nbf: 5, exp: 22 }, decisions: [allowed, denied] };
  const check = reader.select(view, now);
  expect(check("file:read", { place: child })).toStrictEqual({ allowed: false });
  expect(now).toHaveBeenCalledWith([5, 10, 12, 14, 20, 22]);
  at = 10;
  expect(check("file:read", { place: child })?.by?.subject).toBe("team");
  expect(check("file:edit", { place: a })).toStrictEqual({ allowed: true });
  expect(check("file:read", { place: b })).toBeUndefined();
  expect(check("file:edit", { place: b })?.allowed).toBe(true);
  expect(reader.select({ grants }, now)("file:read", { place: child })).toBeUndefined();
  at = 12;
  expect(check("file:read", { place: child })).toMatchObject({
    allowed: false,
    by: { subject: 0 },
  });
  at = 14;
  expect(check("file:read", { place: child })?.allowed).toBe(true);
  at = 20;
  expect(check("file:read", { place: child })?.allowed).toBe(false);
  at = 22;
  expect(() => check("file:read", { place: child })).toThrow(
    expect.objectContaining({ code: "ERR_AUTHZ_GRANTS_INACTIVE" }),
  );
  expect(check("member:manage")).toStrictEqual({ allowed: false });
});

it("refuses overlapping sources even if they agree or a snapshot has expired", () => {
  for (const snapshot of [grants, { ...grants, exp: 5 }, issuer.issue({ subject: 0, rules: [] })]) {
    for (const value of [true, false]) {
      const decisions = [{ permission: "file:read", place: child.key, allowed: value }] as const;
      const check = reader.select({ grants: snapshot, subject: 0, decisions }, () => 11);
      expect(() => check("file:read", { place: child })).toThrow(
        expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
      );
    }
  }
});

it("checks questions without a view and validates supplied data before using it", () => {
  const now = () => 11;
  const empty = reader.select(undefined, now);
  expect(reader.isPermission("file:share")).toBe(true);
  expect(reader.isPermission("writer")).toBe(false);
  // @ts-expect-error Unknown permission, including on an empty view.
  expect(() => empty("file:missing")).toThrow(
    expect.objectContaining({ code: "ERR_AUTHZ_PERMISSION_UNKNOWN" }),
  );
  expect(() => empty("file:read", { place: "/tenant=blue" })).toThrow(
    expect.objectContaining({ code: "ERR_AUTHZ_PLACE_OUTSIDE" }),
  );
  expect(() => reader.select({ decisions: [allowed, allowed] }, now)).toThrow(
    expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
  );
  expect(() => reader.select({ grants: {}, decisions: [denied] }, now)).toThrow(
    expect.objectContaining({ code: "ERR_AUTHZ_MALFORMED" }),
  );
  expect(() => reader.select({ grants, subject: "" }, now)).toThrow(
    expect.objectContaining({ code: "ERR_AUTHZ_MALFORMED" }),
  );
});

it("only loads for explicit approval and propagates a refusal", () => {
  const access = vi.fn(() => true);
  expect(canLoad(access)).toBe(true);
  expect(access).toHaveBeenCalledOnce();
  expect(canLoad(() => false)).toBe(false);
  expect(canLoad(() => undefined)).toBe(false);
  for (const input of [undefined, true, () => ({ allowed: false }), () => Promise.resolve(true)]) {
    expect(() => canLoad(input)).toThrow(
      expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
    );
  }
  const refusal = new Error("Unavailable evidence");
  const check = () => {
    throw refusal;
  };
  expect(() => canLoad(check)).toThrow(refusal);
});

afterEach(() => vi.useRealTimers());

it("schedules one invalidation at the first upcoming boundary and stops on disposal", () => {
  vi.useFakeTimers({ now: 10_000 });
  const invalidate = vi.fn();
  const clock = accessClock(invalidate);
  expect(clock.now([9, 10, 100])).toBe(10);
  clock.now([10.25, 30]);
  clock.now([11]);
  expect(vi.getTimerCount()).toBe(1);
  vi.advanceTimersByTime(249);
  expect(invalidate).not.toHaveBeenCalled();
  vi.advanceTimersByTime(1);
  expect(invalidate).toHaveBeenCalledOnce();
  expect(clock.now([10.25, 30])).toBe(10.25);
  expect(vi.getTimerCount()).toBe(1);
  clock.stop();
  expect(vi.getTimerCount()).toBe(0);
});
