import { describe, expect, expectTypeOf, it } from "vitest";
import { inspectConfig } from "../../src/nitro/_internal/config.ts";
import { defineUnauthConfig, type ServerFor } from "../../src/nitro/config.ts";
import { managedServer } from "../../src/nitro/runtime/index.ts";
import { sealedSessions } from "../../src/nitro/runtime/sealed.ts";
import { generateJWK } from "unjwt/session";

const file = "server/unauth.config.ts";
const inspect = (fields: string) =>
  inspectConfig(`export default defineUnauthConfig({ session: { ${fields} } })`, file);

describe("server configuration", () => {
  it("selects the carrier without evaluating application code or requiring deployment credentials", () => {
    expect(inspect("maxAge: runtime(), public({user}) { return { ...user } }")).toEqual({
      session: { opaque: false },
    });
    expect(inspect("store, maxAge: ages.max")).toEqual({ session: { opaque: true } });
  });

  it.each([
    "maxAge: 1, ...settings",
    "[key]: store, maxAge: 1",
    "maxAge: 2, maxAge: 3",
    "maxAge: 1, idle: 5",
    "maxAge: 1, rolling: true",
    "maxAge: 1, store, beforeReplace() {}",
    "store",
  ])("rejects ambiguous or unsupported settings: %s", (fields) => {
    expect(() => inspect(fields)).toThrow(
      expect.objectContaining({
        code: "ERR_UNAUTH_CONFIG_INVALID",
        message: expect.stringContaining(file),
      }),
    );
  });

  it("infers both server and projected types from a session-only configuration", () => {
    interface User {
      id: number;
      name: string;
    }
    interface Data {
      tenant: string;
    }
    const config = defineUnauthConfig({
      session: {
        maxAge: "1h",
        public({ user }: { user: User; data?: Data }) {
          return { name: user.name };
        },
      },
    });
    type Server = ServerFor<typeof config>;
    type View = Awaited<ReturnType<Server["sessionPublic"]>>;
    type Private = Awaited<ReturnType<Server["sessionRequire"]>>;
    expectTypeOf<Private["user"]>().toEqualTypeOf<User>();
    expectTypeOf<Private["data"]>().toEqualTypeOf<Data | undefined>();
    expectTypeOf<Extract<View, { signedIn: true }>["user"]>().toEqualTypeOf<{ name: string }>();
  });

  it("accepts explicit session types without giving up catalog or projection inference", () => {
    interface User {
      id: number;
      name: string;
    }
    interface Data {
      tenant: string;
    }
    const config = defineUnauthConfig<User, Data>()({
      session: {
        maxAge: 60,
        async public({ user, data }) {
          expectTypeOf(user).toEqualTypeOf<User>();
          expectTypeOf(data).toEqualTypeOf<Data | undefined>();
          return { name: user.name };
        },
      },
      authz: { catalog: { permissions: ["draft:read"] } },
    });
    type Server = ServerFor<typeof config>;
    type View = Awaited<ReturnType<Server["sessionPublic"]>>;
    expectTypeOf<Extract<View, { signedIn: true }>["user"]>().toEqualTypeOf<{ name: string }>();
    expectTypeOf<Parameters<Server["authz"]["related"]>[0]>().toEqualTypeOf<
      "draft:read" | readonly "draft:read"[]
    >();
    expect(config.session.maxAge).toBe(60);

    const privateOnly = defineUnauthConfig<User, Data>()({ session: { maxAge: 60 } });
    type Private = ServerFor<typeof privateOnly>;
    type Status = Awaited<ReturnType<Private["sessionPublic"]>>;
    expectTypeOf<keyof Extract<Status, { signedIn: true }>>().toEqualTypeOf<"signedIn">();
    expectTypeOf<Awaited<ReturnType<Private["sessionRequire"]>>["user"]>().toEqualTypeOf<User>();
    expectTypeOf<Parameters<Private["sessionUpdate"]>[1]["data"]>().toEqualTypeOf<
      Data | undefined
    >();
  });

  it("requires a projection when the signed-in view promises a user", () => {
    const define = defineUnauthConfig<{ id: number }>();
    const conditional = (enabled: boolean) => ({
      maxAge: 60,
      public: enabled ? () => ({ name: "Alex" }) : undefined,
    });
    expect(define({ session: { maxAge: 60 } }).session.public).toBeUndefined();
    // @ts-expect-error A possibly absent projection cannot guarantee a public user.
    define({ session: conditional(false) });
  });

  it("checks explicit account contents while inferring the provider identity", () => {
    const define = defineUnauthConfig<{ id: string }, { source: string }>();
    const config = define({
      signIn: {
        providers: { github: true },
        account(_event, identity) {
          expectTypeOf(identity.profile.login).toEqualTypeOf<string>();
          return { user: { id: identity.subject }, data: { source: identity.provider } };
        },
      },
      session: { maxAge: 60 },
    });
    expect(config.signIn.providers.github).toBe(true);
    const wrong = { providers: { github: true }, account: () => ({ user: { id: 2 } }) } as const;
    // @ts-expect-error The configured account ID is a string.
    define({ signIn: wrong, session: { maxAge: 60 } });
  });

  it("inspects only the configuration object in the explicit form", () => {
    const source = "export default defineUnauthConfig<User, Data>()({session:{maxAge:60}})";
    expect(inspectConfig(source, file)).toEqual({ session: { opaque: false } });
    for (const invalid of [
      "another<User>()",
      "defineUnauthConfig(opts)",
      "defineUnauthConfig()()",
    ]) {
      expect(() => inspectConfig(`export default ${invalid}({session:{maxAge:60}})`, file)).toThrow(
        expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
      );
    }
  });

  it("returns status by default and passes only user and data to the projection", async () => {
    const key = await generateJWK("A256GCM");
    const actions = sealedSessions({ maxAge: "1h" }, () => key);
    const event = { req: new Request("https://app.test/"), res: { headers: new Headers() } };
    const { session } = managedServer(actions, {});
    expect(await session.public(event)).toEqual({ signedIn: false });
    await session.create(event, { user: { id: 3 }, data: { private: true } });
    expect(await session.public(event)).toEqual({ signedIn: true });
    const projected = managedServer(actions, { public: (input) => Object.keys(input) });
    expect(await projected.sessionPublic(event)).toEqual({
      signedIn: true,
      user: ["user", "data"],
    });
  });
});
