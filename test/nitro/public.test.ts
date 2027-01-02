import { mockEvent } from "nitro/h3";
import { expect, expectTypeOf, it, vi } from "vitest";
import { defineUnauthConfig, type ServerFor } from "../../src/nitro/config.ts";
import { authorization } from "../../src/nitro/runtime/authorization.ts";
import { publicAuthorization, type PublicAccess } from "../../src/nitro/runtime/public.ts";
import { requestAuthorization } from "../../src/nitro/runtime/request.ts";

const catalog = {
  permissions: ["profile:edit", "member:manage"],
  roles: { writer: ["profile:edit"] },
  places: { "/": ["tenant"] },
} as const;
const reader = authorization(catalog);
const target = reader.place({ tenant: "blue" });
const event = () => mockEvent("https://app.test/");
const admin = { permission: "member:manage", allowed: false } as const;

it("exposes the configured reader and only the owner's supported reads", () => {
  const external = defineUnauthConfig({
    session: { external: { read: () => ({ user: { name: "A" }, actor: 0 }) } },
    authz: {
      catalog,
      async public({ event: e, authz, session }) {
        const current = await session.require();
        expectTypeOf(current.actor).toEqualTypeOf<number>();
        // @ts-expect-error No resolver is configured.
        authz.for(e);
        // @ts-expect-error The reader inside the callback cannot recursively project.
        authz.public(e);
        // @ts-expect-error No mutation methods are supplied.
        session.clear();
        return { subject: current.actor, decisions: [admin] };
      },
    },
  });
  type Projected = ServerFor<typeof external>["authz"];
  expectTypeOf<Projected["public"]>().returns.resolves.toEqualTypeOf<
    PublicAccess<"profile:edit" | "member:manage"> | undefined
  >();
  const projected = publicAuthorization(reader, () => ({ decisions: [admin] }));
  expectTypeOf<typeof projected.public>().returns.resolves.toEqualTypeOf<
    PublicAccess<"profile:edit" | "member:manage"> | undefined
  >();
  const typo = { ...admin, permission: "member:typo" } as const;
  // @ts-expect-error The runtime factory also checks permissions against its reader.
  publicAuthorization(reader, () => ({ decisions: [typo] }));
  const bare = defineUnauthConfig({ authz: { catalog } });
  expectTypeOf<ServerFor<typeof bare>["authz"]>().not.toHaveProperty("public");
  defineUnauthConfig({
    session: { external: { create() {} } },
    authz: {
      catalog,
      async public(ctx) {
        // @ts-expect-error A write-only owner provides no session to read.
        await ctx.session.read();
        return { decisions: [] };
      },
    },
  });
  defineUnauthConfig({
    authz: {
      catalog,
      // @ts-expect-error The callback cannot widen the application's catalog.
      public: () => ({ decisions: [{ permission: "member:typo", allowed: true }] }),
    },
  });
  defineUnauthConfig({
    authz: {
      catalog,
      // @ts-expect-error Uncovered is not denial. Omit an unavailable decision.
      public: async () => ({ decisions: [{ permission: "profile:edit", allowed: undefined }] }),
    },
  });
});

it("uses existing request work and never publishes a direct witness or session fields", async () => {
  const evidence = vi.fn(() => ({
    rules: [{ subject: 0, kind: "deny" as const, value: admin.permission, employee: "private" }],
  }));
  const authz = requestAuthorization(catalog, { evidence });
  const session = {
    read: vi.fn(async () => ({ user: "private" })),
    require: vi.fn(async () => ({ user: "private" })),
  };
  const app = publicAuthorization(
    authz,
    async (context) => {
      expect(Object.keys(context.session)).toEqual(["read", "require"]);
      expect(context.authz).toBe(authz);
      const answer = await context.authz
        .for(context.event, { subject: 0 })
        .could(admin.permission, target);
      const decision = { permission: admin.permission, place: target.key, ...answer };
      return { subject: 0, decisions: [decision], token: "private" };
    },
    session,
  );
  expect(evidence).not.toHaveBeenCalled();
  const first = event();
  expect(await app.for(first, { subject: 0 }).can(admin.permission, target)).toBe(false);
  const expected = { subject: 0, decisions: [{ ...admin, place: target.key }] };
  expect(await app.public(first)).toStrictEqual(expected);
  expect(evidence).toHaveBeenCalledTimes(1);
  expect(await app.public(event())).toStrictEqual(expected);
  expect(evidence).toHaveBeenCalledTimes(2);
  expect(session.read).not.toHaveBeenCalled();
  expect(session.require).not.toHaveBeenCalled();
});

it("transports scheduled and nested facts without exposing application claims or evaluating an inactive grant", async () => {
  const subject = 0;
  const issued = reader.issue(
    {
      subject,
      rules: [],
      branches: [
        {
          rules: [
            { subject: "team", kind: "assign", value: "writer", notBefore: 10, expiresAt: 20 },
          ],
          links: [[subject, "team"]],
        },
      ],
    },
    [{ permissions: "profile:edit", subtree: "/" }],
  );
  const expected = { ...issued, iat: 0, nbf: 5, exp: 30 };
  const grants = {
    ...expected,
    account: "private",
    toJSON: () => "private",
    b: issued.b.map((layer) => ({ ...layer, notes: "private" })),
  };
  const app = publicAuthorization(reader, (context) => {
    expect(context).not.toHaveProperty("session");
    return { subject, grants, decisions: [admin] };
  });
  const result = await app.public(event());
  expect(result).toStrictEqual({ subject, grants: expected, decisions: [admin] });
  expect(JSON.stringify(result)).not.toContain("private");
  const received = result!.grants!;
  expect(received.b).not.toBe(grants.b);
  for (const at of [9, 10, 19, 20]) {
    const access = reader.with({ subject, grants: received, at });
    expect(access.can("profile:edit", target)).toBe(at >= 10 && at < 20);
    expect(access.can(admin.permission)).toBeUndefined();
  }
  expect(() => reader.with({ subject, grants: received, at: 30 }).can("profile:edit")).toThrow(
    expect.objectContaining({ code: "ERR_AUTHZ_GRANTS_INACTIVE" }),
  );
});

it("validates the same grant fields that it sends", async () => {
  const issued = reader.issue({ subject: 0, rules: [] }, "profile:edit");
  let reads = 0;
  const grants = {
    ...issued,
    get k() {
      return ++reads === 1 ? issued.k : ["private"];
    },
  };
  const app = publicAuthorization(reader, () => ({ grants }));
  expect(await app.public(event())).toStrictEqual({ grants: issued });
  expect(reads).toBe(1);
});

it("keeps omission, an explicitly empty result and failure distinct", async () => {
  const failure = new Error("owner unavailable");
  const project = vi
    .fn<() => PublicAccess<(typeof catalog.permissions)[number]> | undefined>()
    .mockReturnValueOnce(undefined)
    .mockReturnValueOnce({ decisions: [] })
    .mockImplementationOnce(() => {
      throw failure;
    });
  const app = publicAuthorization(reader, project);
  const request = event();
  expect(await app.public(request)).toBeUndefined();
  expect(await app.public(request)).toStrictEqual({ decisions: [] });
  await expect(app.public(request)).rejects.toBe(failure);
});

it.each([
  [{ decisions: [admin, { ...admin, place: "/" }] }, "ERR_UNAUTH_CONFIG_INVALID"],
  [{ decisions: [{ ...admin, allowed: undefined }] }, "ERR_UNAUTH_CONFIG_INVALID"],
  [{ decisions: [{ ...admin, permission: "admin:typo" }] }, "ERR_UNAUTH_CONFIG_INVALID"],
  [{ decisions: [{ ...admin, place: "/folder=7" }] }, "ERR_AUTHZ_PLACE_OUTSIDE"],
  [{ subject: "", decisions: [] }, "ERR_AUTHZ_MALFORMED"],
  [{ grants: {} }, "ERR_AUTHZ_MALFORMED"],
  [{ user: "private" }, "ERR_UNAUTH_CONFIG_INVALID"],
] as const)("refuses an invalid disclosure: %j", async (value, code) => {
  // @ts-expect-error Simulate an untyped application callback.
  const app = publicAuthorization(reader, () => value);
  await expect(app.public(event())).rejects.toMatchObject({ code });
});
