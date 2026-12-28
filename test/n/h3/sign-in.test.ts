import { beforeAll, describe, expect, expectTypeOf, it } from "vitest";
import { H3, type H3Event, HTTPError } from "h3";

import {
  type JWK_oct,
  defineJWESession,
  defineOpaqueSession,
  generateJWK,
  kvSessionStore,
} from "../../../src/session/index.ts";
import {
  type Grants,
  type Rule,
  defineCatalog,
  prepareCatalog,
  read,
  validateGrants,
} from "../../../src/z/index.ts";
import {
  type Provider,
  type WebRequestEvent,
  defineSignInHandler,
  defineOAuth2Provider,
} from "../../../src/n/index.ts";
import { type GitHubProfile, defineGitHubHandler } from "../../../src/n/providers/github.ts";
import { cookieJar } from "../_cookies.ts";
import { CLIENT_ID, CLIENT_SECRET, ISSUER, createFakeProvider } from "../flow/_fake-provider.ts";

const REDIRECT_URI = "http://localhost/auth/fake";

let key: JWK_oct<"A256GCM">;
let flowKey: JWK_oct<"A256GCM">;

beforeAll(async () => {
  key = await generateJWK("A256GCM");
  flowKey = await generateJWK("A256GCM");
});

interface User {
  userId: string;
}

interface SignedIn {
  provider: string;
  subject: string;
}

function fakeProvider(): Provider {
  return defineOAuth2Provider({
    id: "fake",
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    authorization: `${ISSUER}/authorize`,
    token: `${ISSUER}/token`,
    userinfo: `${ISSUER}/userinfo`,
  });
}

/** The handler's event is the h3 event as it is: no adapter, no `h3` dependency in `unauth`. */
describe("h3 v2", () => {
  let app: H3;
  let fake: Awaited<ReturnType<typeof createFakeProvider>>;

  async function setup() {
    fake = await createFakeProvider();
    const auth = defineJWESession<User, undefined, H3Event>({ key, name: "__Host-unauth" });
    app = new H3();
    app.get(
      "/auth/fake",
      defineSignInHandler(fakeProvider(), {
        key: flowKey,
        redirectUri: REDIRECT_URI,
        fetch: fake.fetch,
        onSuccess: async (event: H3Event, result) => {
          const session = await auth.use(event);
          await session.update({ userId: result.identity.subject });
          return { subject: result.identity.subject, redirect: result.redirect ?? null };
        },
      }),
    );
    app.get("/me", async (event) => {
      const session = await auth.use(event);
      if (!session.id) throw new HTTPError({ status: 401 });
      return session.data;
    });
  }

  async function signInFlow(jar = cookieJar()) {
    const start = await app.request("/auth/fake");
    jar.update(start.headers);
    const back = fake.approve(start.headers.get("location")!);
    const done = await app.request(`${back.pathname}${back.search}`, {
      headers: { cookie: jar.toString() },
    });
    jar.update(done.headers);
    return { start, back, done, jar };
  }

  it("runs both legs of a sign-in on the h3 event", async () => {
    await setup();
    const start = await app.request("/auth/fake");
    expect(start.status).toBe(302);
    expect(new URL(start.headers.get("location")!).origin).toBe(ISSUER);
    expect(start.headers.getSetCookie().join("\n")).toMatch(/__Host-unauth-flow=/);

    const { done, jar } = await signInFlow();
    expect(done.status).toBe(200);
    expect(await done.json()).toEqual({ subject: "user-1", redirect: null });
    const cookies = done.headers.getSetCookie();
    expect(cookies.some((line) => /^__Host-unauth-flow=[^;]*;.*Max-Age=0/i.test(line))).toBe(true);
    expect(cookies.some((line) => line.startsWith("__Host-unauth="))).toBe(true);

    const me = await app.request("/me", { headers: { cookie: jar.toString() } });
    expect(me.status).toBe(200);
    expect(await me.json()).toMatchObject({ userId: "user-1" });
  });

  it("answers a stray callback with the error's status, the flow cookie left alone", async () => {
    await setup();
    const jar = cookieJar();
    const start = await app.request("/auth/fake");
    jar.update(start.headers);
    const back = fake.approve(start.headers.get("location")!);
    back.searchParams.set("state", "forged");

    const res = await app.request(`${back.pathname}${back.search}`, {
      headers: { cookie: jar.toString() },
    });

    expect(res.status).toBe(401);
    expect(res.headers.getSetCookie().join("\n")).not.toMatch(/__Host-unauth-flow=/);
  });

  it("expires the flow cookie when onError answers an error Response or throws: h3 keeps those headers apart", async () => {
    fake = await createFakeProvider();
    const errors = new H3();
    errors.all(
      "/auth/fake",
      defineSignInHandler(fakeProvider(), {
        key: flowKey,
        redirectUri: REDIRECT_URI,
        fetch: fake.fetch,
        onSuccess: () => "ok",
        onError: (event: H3Event, error) => {
          if (event.url.searchParams.has("throw")) throw new HTTPError({ status: 401 });
          return new Response(error.message, { status: error.status });
        },
      }),
    );
    for (const mode of ["", "&throw=1"]) {
      const jar = cookieJar();
      const start = await errors.request("/auth/fake");
      jar.update(start.headers);
      const back = fake.approve(start.headers.get("location")!);
      back.searchParams.set("error", "access_denied");

      const res = await errors.request(`${back.pathname}${back.search}${mode}`, {
        headers: { cookie: jar.toString() },
      });

      expect(res.status).toBe(401);
      const lines = res.headers.getSetCookie();
      expect(lines.filter((l) => l.startsWith("__Host-unauth-flow=;"))).toHaveLength(1);
    }
  });

  it("writes the session through a util typed on the h3 event", async () => {
    fake = await createFakeProvider();
    const auth = defineJWESession<SignedIn, "1h", H3Event>({
      key,
      name: "__Host-unauth",
      maxAge: "1h",
    });
    const useAuthSession = (event: H3Event) => auth.use(event);
    const handler = defineSignInHandler(fakeProvider(), {
      key: flowKey,
      redirectUri: REDIRECT_URI,
      fetch: fake.fetch,
      onSuccess: async (event: H3Event, { identity }) => {
        expectTypeOf(event).toEqualTypeOf<H3Event>();
        const session = await useAuthSession(event);
        await session.clear();
        await session.update({ provider: identity.provider, subject: identity.subject });
      },
    });
    expectTypeOf(handler).parameter(0).toEqualTypeOf<H3Event>();
    expectTypeOf(handler).returns.resolves.toEqualTypeOf<Response>();
    app = new H3().get("/auth/fake", handler).get("/me", async (event) => {
      const session = await useAuthSession(event);
      if (!session.id) throw new HTTPError({ status: 401 });
      return session.data;
    });

    const { done, jar } = await signInFlow();
    expect(done.status).toBe(302);
    expect(done.headers.get("location")).toBe("/");
    const cookies = done.headers.getSetCookie();
    expect(cookies.some((line) => /^__Host-unauth-flow=[^;]*;.*Max-Age=0/i.test(line))).toBe(true);
    expect(cookies.some((line) => line.startsWith("__Host-unauth="))).toBe(true);

    const me = await app.request("/me", { headers: { cookie: jar.toString() } });
    expect(await me.json()).toMatchObject({ provider: "fake", subject: "user-1" });
  });

  it.each(["sealed", "opaque"])("enforces grants after sign-in with %s sessions", async (kind) => {
    interface Session {
      subject: string;
      grants: Grants;
    }

    fake = await createFakeProvider();
    const records = new Map<string, string>();
    let reads = 0;
    const sessions =
      kind === "sealed"
        ? defineJWESession<Session, "1h", H3Event>({ key, maxAge: "1h" })
        : defineOpaqueSession<Session, H3Event>({
            maxAge: "1h",
            store: kvSessionStore({
              get(id) {
                reads++;
                return JSON.parse(records.get(id) ?? "null");
              },
              set(id, record) {
                if (record === null) records.delete(id);
                else records.set(id, JSON.stringify(record));
              },
            }),
          });
    const catalog = defineCatalog({
      permissions: ["event:edit"],
      roles: { editor: ["event:edit"] },
    });
    const issuer = read(catalog);
    const auth = read(prepareCatalog(catalog));
    const edit = issuer.related("event:edit");
    const night = issuer.place({ event: "night" });
    const matinee = auth.place({ event: "matinee" });
    const handler = defineSignInHandler(fakeProvider(), {
      key: flowKey,
      redirectUri: REDIRECT_URI,
      fetch: fake.fetch,
      onSuccess: async (event: H3Event, { identity: { subject } }) => {
        const grants = issuer.issue(
          {
            subject,
            rules: [
              { subject: "crew", kind: "assign", value: "editor", place: night.key },
              { subject, kind: "deny", value: "event:edit", notBefore: 20, expiresAt: 21 },
            ],
            links: subject === "user-1" ? [[subject, "crew"]] : [],
          },
          [{ permissions: edit.input, target: night.key }],
        );
        const session = await sessions.use(event);
        await session.clear();
        if ("create" in session) await session.create({ subject, grants });
        else await session.update({ subject, grants });
      },
    });

    let at = 19;
    const support: Rule[] = [];
    const stops: Rule[] = [];
    const edits: string[] = [];
    const lookups: string[] = [];
    app = new H3().all("/auth/fake", handler);
    for (const show of [night, matinee]) {
      app.post(show.key, async (event) => {
        const session = await sessions.use(event);
        const { id, data } = "record" in session ? await session.record : session;
        if (!id || !data) throw new HTTPError({ status: 401 });
        const { subject, grants } = data;
        validateGrants(grants);
        const common = { subject, at, rules: stops };
        let allowed = auth
          .with({ ...common, branches: [{ grants }, { rules: support }] })
          .can(edit, show);
        if (allowed === undefined) {
          lookups.push(show.key);
          const tenant = {
            rules: [{ subject: "user-1", kind: "assign", value: "editor", place: matinee.key }],
            links: [],
          } as const;
          allowed = auth
            .with({ ...common, branches: [tenant, { rules: support }] })
            .can(edit, show);
        }
        if (!allowed) throw new HTTPError({ status: 403 });
        edits.push(show.key);
        return new Response(null, { status: 204 });
      });
    }

    expect((await app.request(night.key, { method: "POST" })).status).toBe(401);
    const { done, jar } = await signInFlow();
    expect(done.status).toBe(302);
    const submit = async (path = night.key) =>
      (await app.request(path, { method: "POST", headers: { cookie: jar.toString() } })).status;
    expect(await submit()).toBe(204);
    at = 20;
    expect(await submit()).toBe(403);
    support.push({ subject: "support", kind: "assign", value: "event:edit" });
    expect(await submit()).toBe(204);
    stops.push({ subject: "user-1", kind: "deny", value: "event:edit" });
    expect(await submit()).toBe(403);
    expect(lookups).toEqual([]);
    expect(await submit(matinee.key)).toBe(403);
    stops.pop();
    support.pop();
    expect(await submit(matinee.key)).toBe(204);
    at = 21;
    expect(await submit()).toBe(204);
    expect(reads).toBe(kind === "sealed" ? 0 : 7);

    fake.userinfo = { sub: "user-2" };
    expect((await signInFlow(jar)).done.status).toBe(302);
    expect(await submit()).toBe(403);
    expect(await submit(matinee.key)).toBe(403);
    expect(lookups).toEqual([matinee.key, matinee.key, matinee.key]);
    expect(edits).toEqual([night.key, night.key, matinee.key, night.key]);
  });

  it("narrows TEvent from one annotation on the event of a hook, the result still inferred", () => {
    const fromSuccess = defineGitHubHandler({
      clientId: "c",
      clientSecret: "s",
      key: flowKey,
      onStart: () => ({ memo: { userId: "u1" } }),
      onSuccess: (event: H3Event, { identity, memo }) => {
        expectTypeOf(identity.profile).toEqualTypeOf<GitHubProfile>();
        expectTypeOf(memo).toEqualTypeOf<{ userId: string } | undefined>();
        return identity.subject;
      },
      onError: (event, error) => {
        expectTypeOf(event).toEqualTypeOf<H3Event>();
        return new Response(null, { status: error.status ?? 500 });
      },
    });
    expectTypeOf(fromSuccess).parameter(0).toEqualTypeOf<H3Event>();
    expectTypeOf(fromSuccess).returns.resolves.toEqualTypeOf<Response | string>();

    const fromStart = defineSignInHandler(fakeProvider(), {
      key: flowKey,
      onStart: (event: H3Event) => (event.req.url ? { memo: { userId: "u1" } } : undefined),
      onSuccess: (event, { identity, memo }) => {
        expectTypeOf(event).toEqualTypeOf<H3Event>();
        expectTypeOf(identity.profile).toEqualTypeOf<Record<string, unknown>>();
        expectTypeOf(memo).toEqualTypeOf<{ userId: string } | undefined>();
      },
      onError: (event) => {
        expectTypeOf(event).toEqualTypeOf<H3Event>();
        return new Response(null, { status: 500 });
      },
    });
    expectTypeOf(fromStart).parameter(0).toEqualTypeOf<H3Event>();

    const plain = defineGitHubHandler({
      clientId: "c",
      clientSecret: "s",
      key: flowKey,
      onStart: (event) => {
        expectTypeOf(event).toEqualTypeOf<WebRequestEvent>();
      },
      onSuccess: (event, { identity }) => {
        expectTypeOf(event).toEqualTypeOf<WebRequestEvent>();
        expectTypeOf(identity.profile).toEqualTypeOf<GitHubProfile>();
      },
    });
    expectTypeOf(plain).parameter(0).toEqualTypeOf<WebRequestEvent>();
  });
});
