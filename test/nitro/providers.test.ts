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
        account(event, identity) {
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
        link(event, { identity, user }) {
          expectTypeOf(event).toEqualTypeOf<H3Event>();
          expectTypeOf(user.name).toEqualTypeOf<string>();
          expectTypeOf(identity.provider).toEqualTypeOf<"github" | "google" | "company">();
        },
        reauthenticate(_event, { identity, user }) {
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
    expectTypeOf<Session["data"]>().toEqualTypeOf<
      { source: "github" | "company" | "google" } | undefined
    >();
  });
  it("allows independent sign-in with no managed session", () => {
    const config = defineUnauthConfig({
      signIn: {
        providers: { company },
        onSuccess(event, identity) {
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
