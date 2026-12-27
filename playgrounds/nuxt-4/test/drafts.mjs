import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";

await test("a reviewer loses access without signing out", async (t) => {
  process.env.NUXT_APP_SECRET = crypto.randomUUID();
  const server = createServer().listen(0, "127.0.0.1");
  t.after(() => server.close());
  await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;

  process.env.NUXT_UNAUTH_ORIGIN = origin;
  process.env.NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_ID = "test-client";
  process.env.NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_SECRET = "test-secret";
  const { listener } = await import("./.output/server/index.mjs");
  server.on("request", listener);

  function request(path, cookie, method = "GET", body) {
    const headers = { cookie, origin, "content-type": "application/json" };
    const options = { method, headers, body: JSON.stringify(body) };
    return fetch(origin + path, options);
  }

  async function register() {
    const response = await request("/register", "", "POST", {
      user: crypto.randomUUID(),
      password: crypto.randomUUID(),
    });
    assert.equal(response.status, 200);
    const cookies = response.headers.getSetCookie();
    assert.equal(cookies.length, 1);
    assert.match(cookies[0], /^__Host-unauth=.+;.*HttpOnly/i);
    const cookie = cookies[0].split(";")[0];
    const { userId, ...rest } = await response.json();
    assert.deepEqual(rest, {});
    const profile = await request("/me", cookie);
    assert.equal(profile.headers.get("cache-control"), "no-store");
    assert.deepEqual(Object.keys(await profile.json()).toSorted(), [
      "identities",
      "name",
      "userId",
    ]);
    return { cookie, userId };
  }

  const guest = await request("/api/session", "");
  assert.equal(guest.headers.get("cache-control"), "no-store");
  assert.deepEqual(guest.headers.getSetCookie(), []);
  assert.deepEqual(await guest.json(), { signedIn: false });
  assert.equal((await request("/me", "")).status, 401);

  const author = await register();
  const view = await request("/api/session", author.cookie);
  assert.equal(view.headers.get("cache-control"), "no-store");
  const profile = await (await request("/me", author.cookie)).json();
  assert.deepEqual(await view.json(), {
    signedIn: true,
    user: {
      userId: author.userId,
      name: profile.name,
      identities: [{ provider: "password", subject: profile.identities[0].subject }],
    },
  });
  const reader = await register();
  for (const headers of [
    {},
    { origin: "https://other.invalid" },
    { origin, "sec-fetch-site": "cross-site" },
  ]) {
    const response = await fetch(origin + "/logout", {
      method: "POST",
      headers: { cookie: reader.cookie, ...headers },
    });
    assert.equal(response.status, 403);
    assert.equal(response.headers.get("set-cookie"), null);
    assert.equal(response.headers.get("cache-control"), "no-store");
  }
  const link = await fetch(origin + "/auth/github?intent=link", {
    headers: { cookie: author.cookie },
    redirect: "manual",
  });
  assert.equal(link.status, 403);
  const text = "Opening night is on Friday.";
  const anonymous = await request("/api/drafts", "", "POST", { text });
  assert.equal(anonymous.status, 401);
  const oversized = await request("/api/drafts", author.cookie, "POST", { text: "a".repeat(2001) });
  assert.equal(oversized.status, 400);
  const draft = await request("/api/drafts", author.cookie, "POST", {
    text,
    author: reader.userId,
    reviewer: reader.userId,
  });
  assert.equal(draft.status, 200);
  assert.match(draft.headers.get("content-type"), /^application\/json/);
  const { id } = await draft.json();
  const path = `/api/drafts/${id}`;
  const share = (cookie, reviewer) => request(`${path}/reviewer`, cookie, "PUT", { reviewer });

  assert.equal((await request(path, "")).status, 401);
  assert.deepEqual(await (await request(path, author.cookie)).json(), { text, canShare: true });
  assert.equal((await request(path, reader.cookie)).status, 404);
  assert.equal((await share(reader.cookie, reader.userId)).status, 404);
  assert.equal((await share(author.cookie, reader.userId)).status, 200);
  const preview = await request(path, reader.cookie);
  assert.equal(preview.headers.get("cache-control"), "no-store");
  assert.deepEqual(await preview.json(), { text, canShare: false });
  assert.equal((await share(reader.cookie, null)).status, 403);
  assert.equal((await share(author.cookie, undefined)).status, 400);
  assert.equal((await share(author.cookie, crypto.randomUUID())).status, 404);
  assert.equal((await request(path, reader.cookie)).status, 200);

  const other = await request("/api/drafts", author.cookie, "POST", { text: "Private" });
  const { id: otherId } = await other.json();
  assert.equal((await request(`/api/drafts/${otherId}`, reader.cookie)).status, 404);
  assert.equal((await share(author.cookie, null)).status, 200);
  const refused = await request(path, reader.cookie);
  assert.equal(refused.status, 404);
  assert.ok(!(await refused.text()).includes(text));
  assert.equal((await request(path, author.cookie)).status, 200);
  assert.equal((await request("/me", reader.cookie)).status, 200);

  const replacement = await register();
  assert.equal((await share(author.cookie, reader.userId)).status, 200);
  assert.equal((await share(author.cookie, replacement.userId)).status, 200);
  assert.equal((await request(path, reader.cookie)).status, 404);
  assert.equal((await request(path, replacement.cookie)).status, 200);
  assert.equal((await request("/delete", replacement.cookie, "POST")).status, 200);
  assert.equal((await request(path, replacement.cookie)).status, 404);
  assert.equal((await share(author.cookie, reader.userId)).status, 200);
  assert.equal((await request("/delete", author.cookie, "POST")).status, 200);
  assert.equal((await request(path, reader.cookie)).status, 404);
  const stale = await request("/api/drafts", author.cookie, "POST", { text });
  assert.equal(stale.status, 401);
  const cleared = await request("/throw-after-clear", reader.cookie);
  assert.equal(cleared.status, 401);
  assert.match(cleared.headers.get("set-cookie"), /^__Host-unauth=;/);
  // A sealed cookie copied before sign-out still opens until its deadline.
  assert.equal((await request("/me", reader.cookie)).status, 200);

  t.mock.timers.enable({ apis: ["Date"], now: Date.now() + 16 * 60_000 });
  assert.equal((await request("/me", reader.cookie)).headers.getSetCookie().length, 1);
  const page = await request("/", reader.cookie);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("cache-control"), "no-store");
  const html = await page.text();
  assert.ok(html.includes(reader.userId));
  assert.ok(html.includes("unauth:view"));
  assert.ok(!html.includes("linkedAt"));
  assert.ok(!html.includes(reader.cookie.split("=")[1]));
  assert.equal(page.headers.getSetCookie().length, 1, "Forward the rolled cookie during SSR");
  const rolled = page.headers.getSetCookie()[0].split(";")[0];
  assert.notEqual(rolled, reader.cookie);
  t.mock.timers.tick(45 * 60_000);
  assert.equal((await request("/me", reader.cookie)).status, 401);
  assert.equal((await request("/me", rolled)).status, 200);
  const logout = await request("/logout", rolled, "POST");
  assert.deepEqual(await logout.json(), { ok: true });
  assert.match(logout.headers.get("set-cookie"), /^__Host-unauth=;/);
});
