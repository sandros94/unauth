import { describe, expect, it } from "vitest";
import { resolveConfig } from "../../src/nuxt/config.ts";
import { resolveRoutes } from "../../src/nuxt/options.ts";
import { refused } from "../z/_expect.ts";

const catalog = { permissions: ["post:read"], presets: { reader: ["post:read"] } };

describe("resolveConfig", () => {
  it("resolves the auth settings of `unauth`", () => {
    const config = resolveConfig(
      {
        signIn: { providers: { github: true } },
        session: { kind: "opaque", maxAge: "30D" },
        authz: { catalog, grants: { maxAge: "5m" } },
      },
      {},
    );

    expect(config).toMatchObject({
      providers: { github: true },
      session: { kind: "opaque", name: "unauth", maxAge: "30D" },
      authz: { maxAge: 300, grants: { omit: [], client: true } },
    });
  });

  it("keeps a `jwe` session and no authorization without settings", () => {
    const config = resolveConfig({}, {});

    expect(config).toEqual({
      session: { kind: "jwe", name: "unauth" },
      authz: false,
      providers: {},
    });
  });

  it.each([
    [
      "a function",
      { authz: { catalog, statements: () => [] } },
      "`unauth.authz.statements` in nuxt.config.ts must be plain data: functions go in server/unauth.config.ts.",
    ],
    [
      "a function in a list",
      { authz: { catalog, grants: { bases: [() => "/"] } } },
      "`unauth.authz.grants.bases[0]` in nuxt.config.ts must be plain data: functions go in server/unauth.config.ts.",
    ],
    [
      "a value JSON does not carry",
      { session: { maxAge: new Date(0) } },
      "`unauth.session.maxAge` in nuxt.config.ts must be plain data: functions go in server/unauth.config.ts.",
    ],
    [
      "providers with an external session",
      { signIn: { providers: { github: true } }, session: { kind: "external" } },
      "`signIn.providers` sign in to the module's session: with `session.kind: \"external\"` the sign-in is the application's own.",
    ],
  ])("refuses %s", (_, options, message) => {
    const error = refused(() => resolveConfig(options, {}));

    expect(error).toMatchObject({ code: "ERR_UNAUTH_CONFIG_INVALID" });
    expect(error.message).toBe(`[unauth/nuxt] ${message}`);
  });

  describe("beside another session module", () => {
    it("requires `session.kind`", () => {
      const error = refused(() => resolveConfig({}, { sessionModule: "nuxt-auth-utils" }));

      expect(error.message).toBe(
        "[unauth/nuxt] `nuxt-auth-utils` is installed and registers the same session utils: write `unauth.session.kind` in nuxt.config.ts to say which of the two keeps the session.",
      );
    });

    it("takes the kind it is told", () => {
      const config = resolveConfig({ session: { kind: "external" } }, { sessionModule: "x" });

      expect(config.session).toBe(false);
    });
  });
});

describe("resolveRoutes", () => {
  it("applies the defaults", () => {
    expect(resolveRoutes(undefined)).toEqual({ api: "/api/_unauth", signIn: "/auth" });
  });

  it.each([
    ["an unknown key", { sign: "/login" }, "`routes` takes api and signIn, got sign."],
    [
      "a trailing slash",
      { api: "/api/" },
      '`routes.api` must be a path such as "/auth", without a trailing slash, got "/api/".',
    ],
  ])("refuses %s", (_, routes, message) => {
    const error = refused(() => resolveRoutes(routes));

    expect(error.message).toBe(`[unauth/nuxt] ${message}`);
  });
});
