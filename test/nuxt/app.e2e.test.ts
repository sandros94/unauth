import { fileURLToPath } from "node:url";
import { setup, url } from "@nuxt/test-utils/e2e";
import { describe, expect, it } from "vitest";

process.env.NUXT_APP_SECRET = btoa("a secret of the fixture app only");

describe("a built app", async () => {
  await setup({ rootDir: fileURLToPath(new URL("fixtures/app", import.meta.url)) });

  it("answers no user without a session", async () => {
    const response = await fetch(url("/api/_unauth/session"));

    expect(await response.json()).toEqual({ user: null });
  });

  it("answers a route from the statements of `server/unauth.config.ts`", async () => {
    const reader = await signIn("cy");

    expect((await fetch(url("/api/posts"), { headers: { cookie: reader } })).status).toBe(200);
    expect(
      (await fetch(url("/api/posts/1/publish"), { method: "POST", headers: { cookie: reader } }))
        .status,
    ).toBe(403);
  });

  it("drops the cookie of a session a route clears before it throws", async () => {
    const editor = await signIn("bo");
    const admin = await signIn("ada");
    await fetch(url("/api/people/bo/disable"), { method: "POST", headers: { cookie: admin } });

    const response = await fetch(url("/api/me"), { headers: { cookie: editor } });

    expect(response.status).toBe(401);
    expect(response.headers.getSetCookie().join("\n")).toMatch(/^unauth=;.*Max-Age=0/m);
  });
});

/** The cookie of a session signed in as `name`. */
async function signIn(name: string): Promise<string> {
  const response = await fetch(url("/auth/login"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name }),
  });

  return response.headers
    .getSetCookie()
    .map((cookie) => cookie.split(";")[0])
    .join("; ");
}
