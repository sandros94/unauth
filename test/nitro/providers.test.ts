import { describe, expect, expectTypeOf, it } from "vitest";
import type { H3Event } from "nitro";
import { defineOidcProvider } from "../../src/n/flow/oidc.ts";
import { defineUnauthConfig, type ServerFor } from "../../src/nitro/config.ts";
import { inspectConfig } from "../../src/nitro/_internal/config.ts";

const company = defineOidcProvider({
  id: "company",
  issuer: "https://example.test",
  clientId: "employees",
  profile({ claims }) {
    if (!claims) throw new Error("Missing employee ID");
    return { subject: claims.sub, profile: { employee: claims.sub } };
  },
});

describe("Nitro provider configuration", () => {
  it("narrows identities by route and infers the authenticated session for later hooks", () => {
    const config = defineUnauthConfig({
      signIn: {
        providers: { github: true, google: { scopes: ["openid"] }, company },
        account({ identity, event }) {
          expectTypeOf(event).toEqualTypeOf<H3Event>();
          expectTypeOf(identity.provider).toEqualTypeOf<"github" | "google" | "company">();
          if (identity.provider === "github")
            expectTypeOf(identity.profile.login).toEqualTypeOf<string>();
          if (identity.provider === "google")
            expectTypeOf(identity.profile.sub).toEqualTypeOf<string>();
          if (identity.provider === "company")
            expectTypeOf(identity.profile.employee).toEqualTypeOf<string>();
          return {
            user: { id: identity.subject, name: "Name" },
            data: { source: identity.provider },
          };
        },
        link({ identity, user, event }) {
          expectTypeOf(event).toEqualTypeOf<H3Event>();
          expectTypeOf(user.name).toEqualTypeOf<string>();
          expectTypeOf(identity.provider).toEqualTypeOf<"github" | "google" | "company">();
        },
        reauthenticate({ identity, user }) {
          return user.id === identity.subject;
        },
      },
      session: {
        maxAge: "1h",
        public({ user, data }) {
          return { name: user.name, source: data?.source };
        },
      },
    });
    type Session = Awaited<ReturnType<ServerFor<typeof config>["sessionRequire"]>>;
    expectTypeOf<Session["user"]>().toEqualTypeOf<{ id: string; name: string }>();
    type Account = Parameters<typeof config.signIn.account>;
    expectTypeOf<Account["length"]>().toEqualTypeOf<1>();
    expectTypeOf<keyof Account[0]>().toEqualTypeOf<"identity" | "event">();
    expectTypeOf<Session["data"]>().toEqualTypeOf<
      { source: "github" | "company" | "google" } | undefined
    >();
  });
  it("offers the configured catalog before creating managed or external sessions", () => {
    const config = defineUnauthConfig({
      signIn: {
        providers: { github: true, company },
        async account({ identity, authz }) {
          const name =
            identity.provider === "github" ? identity.profile.login : identity.profile.employee;
          const subject = identity.subject;
          const target = authz.place({ tenant: "north" });
          const question = authz.related("profile:read");
          const grants = authz.issue({ subject, rules: [] }, [
            { permissions: question.input, target: target.key },
          ]);
          // @ts-expect-error Coverage must use this catalog's permissions.
          authz.issue({ subject, rules: [] }, "profile:write");
          return { user: { id: subject, name }, data: { tenant: "north" }, grants };
        },
      },
      session: {
        maxAge: 60,
        public({ user }) {
          return user.name;
        },
      },
      authz: {
        catalog: { permissions: ["profile:read"], places: { "/": ["tenant"] } },
        resolve: {
          async subject({ session }) {
            return (await session.require()).user.id;
          },
        },
      },
    });
    type Session = Awaited<ReturnType<ServerFor<typeof config>["sessionRequire"]>>;
    expectTypeOf<Session["user"]>().toEqualTypeOf<{ id: string; name: string }>();
    expectTypeOf<Session["data"]>().toEqualTypeOf<{ tenant: string } | undefined>();
    const external = defineUnauthConfig({
      signIn: {
        providers: { company },
        account({ identity, authz }) {
          const subject = identity.profile.employee;
          return {
            user: { id: subject },
            grants: authz.issue({ subject, rules: [] }, "profile:read"),
          };
        },
      },
      session: {
        external: {
          create(_, contents: { user: { id: string } }) {
            return contents.user.id;
          },
        },
      },
      authz: { catalog: { permissions: ["profile:read"] } },
    });
    expectTypeOf<ServerFor<typeof external>["sessionCreate"]>().returns.toEqualTypeOf<
      Promise<string>
    >();
  });
  it("checks what each provider operation actually passes to an external owner", () => {
    const user = { id: 1 };
    const current = { user, id: "instance" };
    const signIn = { providers: { company }, account: () => ({ user, data: { team: 1 } }) };
    const create = (_event: H3Event, contents: ReturnType<typeof signIn.account>) =>
      contents.data.team;
    const link = { ...signIn, link() {} };
    const confirm = { ...link, reauthenticate: () => true };
    const read = () => current;
    const replace = (_event: H3Event, previous: typeof current, next: { user: typeof user }) =>
      previous.user.id === next.user.id;
    const config = defineUnauthConfig({
      signIn: confirm,
      session: { external: { read, create, replace } },
    });
    type Api = ServerFor<typeof config>;
    expectTypeOf<Api["sessionCreate"]>().returns.toEqualTypeOf<Promise<number>>();
    expectTypeOf<Api["sessionReplace"]>().returns.toEqualTypeOf<Promise<boolean>>();

    const missingData = { ...signIn, account: () => ({ user }) };
    // @ts-expect-error The account callback doesn't supply the data required by create.
    defineUnauthConfig({ signIn: missingData, session: { external: { create } } });
    // @ts-expect-error A create-only owner cannot verify the initiating session.
    defineUnauthConfig({ signIn: link, session: { external: { create } } });
    const unidentified = { create, read: () => ({ user }) };
    // @ts-expect-error Linking requires an authenticated-instance ID.
    defineUnauthConfig({ signIn: link, session: { external: unidentified } });
    const other = { create, read: () => ({ id: "another", user: { id: "different" } }) };
    // @ts-expect-error The link hook expects the account's user type.
    defineUnauthConfig({ signIn: link, session: { external: other } });
    // @ts-expect-error Reauthentication requires replacement.
    defineUnauthConfig({ signIn: confirm, session: { external: { read, create } } });
    const needsData = {
      read,
      create,
      replace(_event: H3Event, _previous: typeof current, next: ReturnType<typeof signIn.account>) {
        return next.data.team;
      },
    };
    const invalid = { signIn: confirm, session: { external: needsData } };
    // @ts-expect-error Reauthentication supplies only the user, even for a named config.
    defineUnauthConfig(invalid);
  });
  it("allows independent sign-in with no managed session", () => {
    const config = defineUnauthConfig({
      signIn: {
        providers: { company },
        onSuccess({ identity, event }) {
          expectTypeOf(identity.profile.employee).toEqualTypeOf<string>();
          expectTypeOf(event).toEqualTypeOf<H3Event>();
        },
      },
    });
    expectTypeOf<ServerFor<typeof config>>().toBeNever();
    expect(config.signIn.providers.company.id).toBe("company");
  });
  it("keeps preset keys distinct from direct provider registrations", () => {
    const onSuccess = () => {};
    const wrongPreset = { providers: { github: company }, onSuccess };
    const missingProvider = { providers: { company: true }, onSuccess };
    // @ts-expect-error Built-in route keys take only their own preset options.
    defineUnauthConfig({ signIn: wrongPreset });
    // @ts-expect-error A custom route requires a concrete provider.
    defineUnauthConfig({ signIn: missingProvider });
    expect(() =>
      inspectConfig(
        "export default defineUnauthConfig({signIn:{providers:{company:true},onSuccess}})",
        "app.ts",
      ),
    ).toThrow(expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }));
  });
  it("selects routes without running provider definitions", () => {
    const config =
      "export default defineUnauthConfig({signIn:{providers:{github:true,company:load()},onSuccess}})";
    expect(inspectConfig(config, "app.ts")).toMatchObject({
      signIn: { providers: ["github", "company"], account: false },
    });
  });
  it.each([
    "providers: {}, onSuccess",
    "providers: {github:true}, account",
    "providers: {company}, onSuccess, link",
    'providers: {"../path":company}, onSuccess',
    "providers: { ...providers }, onSuccess",
    "providers: {github:true}, onSuccess, account",
  ])("rejects invalid registration: %s", (fields) => {
    expect(() =>
      inspectConfig(`export default defineUnauthConfig({signIn:{${fields}}})`, "app.ts"),
    ).toThrow(expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }));
  });
});
