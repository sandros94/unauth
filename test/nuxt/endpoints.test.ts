import { describe, expect, it } from "vitest";
import { sessionEndpoints } from "../../src/nuxt/_internal/endpoints.ts";

const managed = { session: { opaque: false } };
const external = { session: { external: [] } };

describe("Nuxt session endpoint ownership", () => {
  it("only generates defaults for managed owners", () => {
    for (const opaque of [true, false]) {
      expect(sessionEndpoints({ session: { opaque } })).toEqual({
        session: { path: "/api/_unauth/session", owner: "unauth" },
        logout: { path: "/api/_unauth/logout", owner: "unauth" },
      });
    }
    expect(sessionEndpoints(external)).toEqual({});
    expect(sessionEndpoints({ authz: { resolve: false, public: true } })).toEqual({});
    expect(sessionEndpoints(managed, false)).toEqual({});
    expect(sessionEndpoints(managed, { session: false, logout: false })).toEqual({});
  });

  it("separates using a route from supplying its handler", () => {
    expect(sessionEndpoints(managed, { session: false, logout: { path: "/sign-out" } })).toEqual({
      logout: { path: "/sign-out", owner: "unauth" },
    });
    const session = { path: "/api/v1.1/me", owner: "app" } as const;
    expect(sessionEndpoints(external, { session })).toEqual({ session });
    expect(sessionEndpoints(managed, { session, logout: false })).toEqual({ session });
    expect(() => sessionEndpoints(external, { session: { path: "/me" } })).toThrow(
      expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
    );
  });

  it("refuses ambiguous, dynamic and non-local paths before registering handlers", () => {
    const plan = { ...managed, signIn: { providers: ["github"], account: true } };
    for (const path of [
      "",
      "/",
      "me",
      "https://other.invalid/me",
      "//other.invalid",
      "/\\other.invalid",
      "/a//b",
      "/a/",
      "/a/../b",
      "/:name",
      "/**",
      "/%2f",
      "/api/me?x",
      "/me#x",
      "/auth/github",
      "/api/_unauth/logout",
    ]) {
      expect(() => sessionEndpoints(plan, { session: { path } })).toThrow(
        expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
      );
    }
  });

  it("does not silently enable defaults for invalid overrides", () => {
    for (const invalid of [
      null,
      true,
      [],
      { signOut: false },
      { session: "/me" },
      { session: null },
      { logout: { owner: "external" } },
      { logout: { route: "/me" } },
    ]) {
      // @ts-expect-error Untyped application configuration still needs validation.
      expect(() => sessionEndpoints(managed, invalid)).toThrow(
        expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
      );
    }
  });
});
