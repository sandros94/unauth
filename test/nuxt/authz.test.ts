import { describe, expect, it } from "vitest";
import { resolveAuthz } from "../../src/nuxt/authz.ts";
import { resolveSession } from "../../src/nuxt/session.ts";
import { refused } from "../z/_expect.ts";

const catalog = { permissions: ["post:read"], presets: { reader: ["post:read"] } };

describe("resolveAuthz", () => {
  describe("grants of a jwe session", () => {
    it("are issued again at each roll", () => {
      const session = resolveSession({ maxAge: "7D", rolling: "5m" });

      const authz = resolveAuthz({ catalog, grants: {} }, { session });

      expect(authz).toMatchObject({ maxAge: 300, clockTolerance: 30 });
    });

    it("live as long as the session without a roll", () => {
      const session = resolveSession({ maxAge: "7D" });

      const authz = resolveAuthz({ catalog, grants: {} }, { session });

      expect(authz).not.toHaveProperty("maxAge");
    });

    it("refuse an age of their own", () => {
      const session = resolveSession({ maxAge: "7D", rolling: "5m" });

      const error = refused(() => resolveAuthz({ catalog, grants: { maxAge: "5m" } }, { session }));

      expect(error).toMatchObject({ code: "ERR_UNAUTH_CONFIG_INVALID" });
      expect(error.message).toBe(
        '[unauth/nuxt] `authz.grants.maxAge` is refused with `session.kind: "jwe"`: its grants live in the cookie, and `session.rolling` issues them again.',
      );
    });
  });

  describe("grants of an opaque session", () => {
    const session = resolveSession({ kind: "opaque", maxAge: "30D" });

    it("are issued again at their own age", () => {
      const authz = resolveAuthz({ catalog, grants: { maxAge: "5m" } }, { session });

      expect(authz).toMatchObject({ maxAge: 300 });
    });

    it("refuse no age", () => {
      const error = refused(() => resolveAuthz({ catalog, grants: {} }, { session }));

      expect(error.message).toBe(
        '[unauth/nuxt] `authz.grants.maxAge` is required with `session.kind: "opaque"`: its token carries no grants, so they need an age at which they are issued again.',
      );
    });

    it("refuse an age longer than the session's", () => {
      const error = refused(() =>
        resolveAuthz({ catalog, grants: { maxAge: "31D" } }, { session }),
      );

      expect(error.message).toBe(
        "[unauth/nuxt] `authz.grants.maxAge` (2678400 s) is longer than the session's `maxAge` (2592000 s): grants never outlive their session.",
      );
    });
  });

  describe("client", () => {
    const session = resolveSession({ maxAge: "7D", rolling: "5m" });

    it("sends the grants to the browser by default, and not with `grants: false`", () => {
      const sent = resolveAuthz({ catalog, grants: {} }, { session });
      const kept = resolveAuthz({ catalog, grants: {}, client: { grants: false } }, { session });

      expect(sent).toMatchObject({ grants: { client: true } });
      expect(kept).toMatchObject({ grants: { client: false } });
    });

    it.each([
      ["questions", { questions: [{ permission: "post:read" }] }],
      ["roles", { roles: ["/"] }],
    ])("refuses `%s`", (_, client) => {
      const error = refused(() => resolveAuthz({ catalog, grants: {}, client }, { session }));

      expect(error.message).toBe("[unauth/nuxt] `authz.client` takes `grants` only.");
    });

    it("refuses `grants: true` without grants", () => {
      const error = refused(() => resolveAuthz({ catalog, client: { grants: true } }, { session }));

      expect(error.message).toBe(
        "[unauth/nuxt] `authz.client.grants` sends the session's grants: it needs `authz.grants`.",
      );
    });
  });
});
