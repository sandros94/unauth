import { describe, expect, it, vi } from "vitest";

const statements = () => ({ statements: [] });
const store = () => ({});
const account = () => ({ id: "1" });
const user = () => undefined;
const bases = () => ["/"];

const jwe = { session: { kind: "jwe" }, authz: false, presets: false };
const signIn = { ...jwe, presets: true };
const opaque = { ...jwe, session: { kind: "opaque" } };
const external = { ...jwe, session: false };
const authz = { ...jwe, authz: { grants: false } };
const grants = { ...jwe, authz: { grants: {} } };
const listed = { ...jwe, authz: { grants: { bases: ["/"] } } };

describe("assertFunctions", () => {
  it.each([
    ["no function for a sealed session", jwe, {}],
    ["a sign-in with its account and link", signIn, { signIn: { account, link: account } }],
    ["an opaque store", opaque, { session: { store } }],
    ["an external user", external, { session: { user } }],
    ["the statements", authz, { authz: { statements } }],
    ["bases of grants", grants, { authz: { statements, grants: { bases } } }],
  ])("accepts %s", async (_, settings, file) => {
    const { assertFunctions } = await withSettings(settings, file);

    expect(() => assertFunctions()).not.toThrow();
  });

  it.each([
    [
      "a provider without account",
      signIn,
      {},
      "server/unauth.config.ts needs `signIn.account`: `signIn.providers` mount a sign-in that ends there.",
    ],
    [
      "an opaque session without store",
      opaque,
      {},
      'server/unauth.config.ts needs `session.store`: `session.kind: "opaque"` keeps its sessions in it.',
    ],
    [
      "an external session without user",
      external,
      {},
      'server/unauth.config.ts needs `session.user`: `session.kind: "external"` asks it who is asking.',
    ],
    [
      "authorization without statements",
      authz,
      {},
      "server/unauth.config.ts needs `authz.statements`: `authz` answers from it.",
    ],
    [
      "a store with a sealed session",
      jwe,
      { session: { store } },
      '`session.store` in server/unauth.config.ts is never read: only `session.kind: "opaque"` keeps a store.',
    ],
    [
      "an account with an external session",
      external,
      { signIn: { account }, session: { user } },
      '`signIn.account` in server/unauth.config.ts is never read: `session.kind: "external"` signs in by itself.',
    ],
    [
      "statements without authorization",
      jwe,
      { authz: { statements } },
      "`authz.statements` in server/unauth.config.ts is never read: `unauth.authz` is not set in nuxt.config.ts.",
    ],
    [
      "bases beside a list of bases",
      listed,
      { authz: { statements, grants: { bases } } },
      "`authz.grants.bases` in server/unauth.config.ts is never read: grants are off, or `authz.grants.bases` is a list in nuxt.config.ts.",
    ],
  ])("refuses %s", async (_, settings, file, message) => {
    const { assertFunctions } = await withSettings(settings, file);

    expect(() => assertFunctions()).toThrow(refusal(`[unauth/nuxt] ${message}`));
  });
});

describe("getFunctions", () => {
  it("reads the functions at their keys", async () => {
    const { getFunctions } = await withSettings(grants, {
      authz: { statements, grants: { bases } },
    });

    expect(getFunctions()).toEqual({ statements, bases });
  });

  it.each([
    [
      "a default export that is no object",
      undefined,
      "server/unauth.config.ts must `export default defineUnauthConfig({ ... })` with an object.",
    ],
    [
      "a setting at a function's key",
      { authz: { statements: [] } },
      "`authz.statements` in server/unauth.config.ts must be a function.",
    ],
    [
      "a setting beside the functions",
      { authz: { statements, catalog: {} } },
      "`authz.catalog` in server/unauth.config.ts is not a function it takes: settings go under `unauth` in nuxt.config.ts.",
    ],
    [
      "an unknown topic",
      { routes: {} },
      "`routes` in server/unauth.config.ts is not a function it takes: settings go under `unauth` in nuxt.config.ts.",
    ],
  ])("refuses %s", async (_, file, message) => {
    const { getFunctions } = await withSettings(authz, file);

    expect(() => getFunctions()).toThrow(refusal(`[unauth/nuxt] ${message}`));
  });
});

describe("required", () => {
  it("gives a function the file holds", async () => {
    const { required } = await withSettings(signIn, { signIn: { account } });

    expect(required("account")).toBe(account);
  });

  it("refuses a function the file lacks", async () => {
    const { required } = await withSettings(signIn, { signIn: { account } });

    expect(() => required("link")).toThrow(
      refusal("[unauth/nuxt] server/unauth.config.ts gives no `signIn.link` function."),
    );
  });
});

/** An `ERR_UNAUTH_CONFIG_INVALID` reading `message`, matched by shape: each load brings its own `UnauthError` class. */
function refusal(message: string) {
  return expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID", message });
}

/** The functions module, loaded against `settings` as the build writes them and `file` as the default export of `server/unauth.config.ts`. */
async function withSettings(settings: Record<string, unknown>, file: unknown) {
  vi.resetModules();
  vi.doMock("#unauth/config", () => ({ ...settings, config: file }));

  return import("../../../src/nuxt/runtime/server/_internal/functions.ts");
}
