import { describe, expect, expectTypeOf, it, vi } from "vitest";
import type { H3Event } from "nitro";
import { defineUnauthConfig, type ServerFor } from "../../src/nitro/config.ts";
import { inspectConfig } from "../../src/nitro/_internal/config.ts";
import { externalSessions } from "../../src/nitro/runtime/external.ts";

const event = { req: new Request("https://app.test"), res: { headers: new Headers() } };
const caller = { id: "instance-1", user: { id: 1 }, data: { cart: 3 } };

describe("application-owned sessions", () => {
  it("generates only the configured capabilities", () => {
    const config = defineUnauthConfig({
      session: {
        external: {
          read(request) {
            expectTypeOf(request).toEqualTypeOf<H3Event>();
            return caller;
          },
        },
      },
    });
    type Api = ServerFor<typeof config>;
    expectTypeOf<keyof Api>().toEqualTypeOf<"session" | "sessionRead" | "sessionRequire">();
    expectTypeOf<keyof Api["session"]>().toEqualTypeOf<"read" | "require">();
    expectTypeOf<Awaited<ReturnType<Api["sessionRequire"]>>>().toEqualTypeOf<typeof caller>();
    const createOnly = defineUnauthConfig({
      session: {
        external: {
          create(request, input: { user: { id: number } }) {
            expectTypeOf(request).toEqualTypeOf<H3Event>();
            return input.user.id;
          },
        },
      },
    });
    expectTypeOf<keyof ServerFor<typeof createOnly>>().toEqualTypeOf<"session" | "sessionCreate">();
    const noInstance = { read: () => ({ user: caller.user }), replace() {} };
    // @ts-expect-error Replacement requires a distinct authenticated-instance ID.
    defineUnauthConfig({ session: { external: noInstance } });
    const mismatched = {
      read: () => caller,
      replace(_event: H3Event, previous: typeof caller & { revision: number }) {
        return previous.revision;
      },
    };
    // @ts-expect-error The reader doesn't supply the revision needed for replacement.
    defineUnauthConfig({ session: { external: mismatched } });
    // @ts-expect-error External and managed session ownership cannot be combined.
    defineUnauthConfig({ session: { maxAge: 60, external: { read: () => caller } } });
  });

  it("selects only the external capabilities, without loading a managed carrier", () => {
    const source = "export default defineUnauthConfig({session:{external:{read,create}}})";
    expect(inspectConfig(source, "app/unauth.config.ts")).toEqual({
      session: { external: ["read", "create"] },
    });
  });

  it.each([
    "external: {}",
    "external: { replace }",
    "external: { read }, public",
    "external: { read }, maxAge: 30",
    "external: { ...owner }",
    "external: { read, clear }",
  ])("rejects ambiguous ownership: %s", (fields) => {
    const source = `export default defineUnauthConfig({session:{${fields}}})`;
    expect(() => inspectConfig(source, "app/unauth.config.ts")).toThrow(
      expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
    );
  });

  it("shares concurrent reads, not stale data after the owner changes the session", async () => {
    let current: typeof caller | null = caller;
    const read = vi.fn(async () => current);
    const actions = externalSessions({ read });
    expect(await Promise.all([actions.sessionRead(event), actions.sessionRequire(event)])).toEqual([
      caller,
      caller,
    ]);
    expect(read).toHaveBeenCalledOnce();
    current = null;
    await expect(actions.sessionRequire(event)).rejects.toMatchObject({ status: 401 });
    expect(await actions.sessionRead(event)).toBeUndefined();
    expect(event.res.headers.getSetCookie()).toEqual([]);
    expect(Object.keys(actions).toSorted()).toEqual(["sessionRead", "sessionRequire"]);
  });

  it("refuses an unavailable operation instead of silently omitting it", () => {
    expect(() => externalSessions({ read: () => caller, create: undefined })).toThrow(
      expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }),
    );
  });

  it("does not turn a failed owner lookup into a guest", async () => {
    const failure = new Error("storage unavailable");
    const actions = externalSessions({
      read() {
        throw failure;
      },
    });
    await expect(actions.sessionRead(event)).rejects.toBe(failure);
  });

  it("checks the initiating instance before passing the verified state to the owner", async () => {
    const replace = vi.fn(async () => {});
    const actions = externalSessions({ read: () => caller, replace });
    const contents = { user: { id: 1 } };
    await expect(
      actions.sessionReplace(event, { id: "different" }, contents),
    ).rejects.toMatchObject({ code: "ERR_SESSION_CONFLICT" });
    expect(replace).not.toHaveBeenCalled();
    await actions.sessionReplace(event, { id: caller.id }, contents);
    expect(replace).toHaveBeenCalledWith(event, caller, contents);
  });
});
