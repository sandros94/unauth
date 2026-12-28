import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";

await test("a reviewer loses access without signing out", async (t) => {
  process.env.NUXT_APP_SECRET = crypto.randomUUID();
  const { listener } = await import("./.output/server/index.mjs");
  const server = createServer(listener).listen(0, "127.0.0.1");
  t.after(() => server.close());
  await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;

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
    const cookie = response.headers.getSetCookie().at(-1).split(";")[0];
    const { userId } = await response.json();
    return { cookie, userId };
  }

  const author = await register();
  const reader = await register();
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
});
