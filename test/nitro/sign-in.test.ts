import { describe, expect, it, vi } from "vitest";
import { generateJWK } from "unjwt/session";
import { defineOAuth2Provider } from "../../src/n/flow/oauth2.ts";
import type { WebRequestEvent } from "../../src/n/request-event.ts";
import { sealedSessions } from "../../src/nitro/runtime/sealed.ts";
import { providerRoute } from "../../src/nitro/runtime/sign-in.ts";
import { cookieJar } from "../n/_cookies.ts";
import { CLIENT_ID, CLIENT_SECRET, ISSUER, createFakeProvider } from "../n/flow/_fake-provider.ts";

const origin = "https://app.test";
const provider = defineOAuth2Provider({
  id: "employees",
  clientId: CLIENT_ID,
  clientSecret: CLIENT_SECRET,
  authorization: `${ISSUER}/authorize`,
  token: `${ISSUER}/token`,
  userinfo: `${ISSUER}/userinfo`,
});
const key = await generateJWK("A256GCM");
const sessionKey = await generateJWK("A256GCM");
const user = { id: "user-1" };

async function setup() {
  const jar = cookieJar();
  const fake = await createFakeProvider();
  const sessions = sealedSessions<WebRequestEvent, typeof user, { tenant: string }>(
    { maxAge: 600 },
    () => sessionKey,
  );
  const account = vi.fn(() => ({ user, data: { tenant: "private" } }));
  const link = vi.fn();
  const reauthenticate = vi.fn((_proof: { user: typeof user }) => true);
  const route = providerRoute(provider, {
    name: "employees",
    origin,
    key,
    fetch: fake.fetch,
    sessions,
    account,
    link,
    reauthenticate,
  });
  function event(path = "/auth/employees", method = "GET", from = origin) {
    return {
      req: new Request(new URL(path, origin), {
        method,
        headers: { cookie: jar.toString(), origin: from },
      }),
      res: { headers: new Headers() },
    };
  }
  async function send(path: string, method?: string, from?: string) {
    const e = event(path, method, from);
    const response = await route(e);
    jar.update(e.res.headers);
    jar.update(response.headers);
    return response;
  }
  async function signIn() {
    const e = event();
    const current = await sessions.sessionCreate(e, { user, data: { tenant: "private" } });
    jar.update(e.res.headers);
    return current;
  }
  async function start(intent?: string) {
    const query = intent ? `?intent=${intent}` : "";
    const startResponse = await send(`/auth/employees${query}`, intent ? "POST" : "GET");
    expect(startResponse.status).toBe(302);
    const location = startResponse.headers.get("location");
    if (!location) throw new Error("Missing provider redirect");
    return fake.approve(location);
  }
  return {
    send,
    start,
    account,
    link,
    reauthenticate,
    signIn,
    current: () => sessions.sessionRequire(event()),
  };
}

describe("provider operations", () => {
  it("resolves an account even with a session and ignores intent added to the callback", async () => {
    const app = await setup();
    const previous = await app.signIn();
    const callback = await app.start();
    callback.searchParams.set("intent", "link");
    expect((await app.send(callback.href)).status).toBe(302);
    expect(app.account).toHaveBeenCalledExactlyOnceWith({
      event: expect.objectContaining({ req: expect.any(Request) }),
      identity: expect.objectContaining({ provider: "employees", subject: "user-1" }),
    });
    expect(app.link).not.toHaveBeenCalled();
    expect((await app.current()).id).not.toBe(previous.id);
  });

  it("links only after a same-origin form start and never calls the account resolver", async () => {
    const app = await setup();
    const previous = await app.signIn();
    expect((await app.send("/auth/employees?intent=link")).status).toBe(403);
    expect(
      (await app.send("/auth/employees?intent=link", "POST", "https://foreign.test")).status,
    ).toBe(403);
    const callback = await app.start("link");
    callback.searchParams.set("intent", "reauthenticate");
    expect((await app.send(callback.href)).status).toBe(302);
    expect(app.link).toHaveBeenCalledWith({
      event: expect.objectContaining({ req: expect.any(Request) }),
      user,
      identity: expect.objectContaining({ provider: "employees", subject: "user-1" }),
    });
    expect(app.account).not.toHaveBeenCalled();
    expect(app.reauthenticate).not.toHaveBeenCalled();
    expect((await app.current()).id).toBe(previous.id);
  });

  it.each(["link", "reauthenticate"])(
    "refuses %s after another sign-in even to the same account",
    async (intent) => {
      const app = await setup();
      await app.signIn();
      const callback = await app.start(intent);
      const other = await app.signIn();
      expect((await app.send(callback.href)).status).toBe(409);
      expect(app.link).not.toHaveBeenCalled();
      expect(app.reauthenticate).not.toHaveBeenCalled();
      expect(app.account).not.toHaveBeenCalled();
      expect((await app.current()).id).toBe(other.id);
    },
  );

  it("requires explicit proof for replacement and drops stale data on success", async () => {
    const app = await setup();
    const previous = await app.signIn();
    app.reauthenticate.mockReturnValueOnce(false);
    expect((await app.send((await app.start("reauthenticate")).href)).status).toBe(403);
    expect(await app.current()).toEqual(previous);
    app.reauthenticate.mockImplementationOnce((proof) => {
      proof.user.id = "another-account";
      return true;
    });
    expect((await app.send((await app.start("reauthenticate")).href)).status).toBe(302);
    const successor = await app.current();
    expect(successor.user).toEqual(previous.user);
    expect(successor.data).toBeUndefined();
    expect(successor.id).not.toBe(previous.id);
    expect(app.account).not.toHaveBeenCalled();
  });

  it("leaves the existing session and account untouched on provider cancellation", async () => {
    const app = await setup();
    const previous = await app.signIn();
    const callback = await app.start("reauthenticate");
    callback.searchParams.delete("code");
    callback.searchParams.set("error", "access_denied");
    expect((await app.send(callback.href)).status).toBe(401);
    expect(await app.current()).toEqual(previous);
    expect(app.reauthenticate).not.toHaveBeenCalled();
    expect(app.account).not.toHaveBeenCalled();
  });

  it("passes the callback request and proven identity to independent sign-in", async () => {
    const fake = await createFakeProvider();
    const onSuccess = vi.fn(() => new Response("signed in"));
    const route = providerRoute(provider, {
      name: "employees",
      origin,
      key,
      fetch: fake.fetch,
      onSuccess,
    });
    const start = { req: new Request(`${origin}/auth/employees`), res: { headers: new Headers() } };
    const redirect = await route(start);
    const jar = cookieJar();
    jar.update(start.res.headers);
    jar.update(redirect.headers);
    const callback = fake.approve(redirect.headers.get("location")!);
    const event = {
      req: new Request(callback, { headers: { cookie: jar.toString() } }),
      res: { headers: new Headers() },
    };
    expect(await (await route(event)).text()).toBe("signed in");
    expect(onSuccess).toHaveBeenCalledExactlyOnceWith({
      event,
      identity: expect.objectContaining({ provider: "employees", subject: "user-1" }),
    });
  });

  it("refuses ambiguous or unsupported starts and provider key mismatches", async () => {
    const app = await setup();
    expect((await app.send("/auth/employees?intent=link", "POST")).status).toBe(401);
    expect((await app.send("/auth/employees?intent=link&intent=link", "POST")).status).toBe(400);
    expect((await app.send("/auth/employees?intent=other", "POST")).status).toBe(400);
    expect(() =>
      providerRoute(provider, { name: "other", origin, key, onSuccess: () => {} }),
    ).toThrow(expect.objectContaining({ code: "ERR_UNAUTH_CONFIG_INVALID" }));
  });
});
