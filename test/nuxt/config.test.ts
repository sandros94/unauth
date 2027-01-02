import type { RequestEvent } from "nuxt/server";
import { expect, expectTypeOf, it } from "vitest";
import { defineUnauthConfig, type ServerFor } from "../../src/nuxt/config.ts";

it("uses Nuxt's event in server callbacks and the generated utilities", () => {
  const config = defineUnauthConfig({
    signIn: {
      providers: { github: true },
      account({ identity, event }) {
        expectTypeOf(event).toEqualTypeOf<RequestEvent>();
        return { user: { login: identity.profile.login, privateId: 1 } };
      },
    },
    session: {
      maxAge: 60,
      beforeReplace({ event }) {
        expectTypeOf(event).toEqualTypeOf<RequestEvent>();
      },
      public({ user }) {
        return { login: user.login };
      },
    },
    authz: {
      catalog: { permissions: ["draft:read"] },
      resolve: {
        async subjectWithEvidence({ session, event }) {
          expectTypeOf(event).toEqualTypeOf<RequestEvent>();
          return { subject: (await session.require()).user.privateId, rules: [] };
        },
      },
    },
  });
  type Server = ServerFor<typeof config>;
  expectTypeOf<Server["sessionRequire"]>().parameter(0).toEqualTypeOf<RequestEvent>();
  expectTypeOf<Server["authz"]["for"]>().parameter(0).toEqualTypeOf<RequestEvent>();
  expectTypeOf<Server["sessionPublic"]>().returns.resolves.toEqualTypeOf<
    { signedIn: false } | { signedIn: true; user: { login: string } }
  >();
  expect(config.session.public({ user: { login: "lee", privateId: 1 } })).toEqual({ login: "lee" });
});

it("keeps the owner's session and capabilities when binding Nuxt events", () => {
  const config = defineUnauthConfig({
    session: {
      external: {
        read(event) {
          expectTypeOf(event).toEqualTypeOf<RequestEvent>();
          return { user: { id: 0 }, tenant: "one" };
        },
      },
    },
  });
  type Server = ServerFor<typeof config>;
  expectTypeOf<Server["sessionRead"]>().parameter(0).toEqualTypeOf<RequestEvent>();
  expectTypeOf<keyof Server>().toEqualTypeOf<"session" | "sessionRead" | "sessionRequire">();
  expectTypeOf<Server["sessionRequire"]>().returns.resolves.toEqualTypeOf<{
    user: { id: number };
    tenant: string;
  }>();
});
