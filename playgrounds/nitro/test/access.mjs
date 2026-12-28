import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";
import { build, createNitro, prepare } from "nitro/builder";

await test("notebook access follows the active account and workspace", async (t) => {
  const nitro = await createNitro({
    preset: "node-middleware",
    output: { dir: "./node_modules/.nitro/test-access" },
    database: { default: { connector: "node-sqlite", options: { name: ":memory:" } } },
  });
  try {
    assert.equal(nitro.options.database.default.options.name, ":memory:");
    await prepare(nitro);
    await build(nitro);
  } finally {
    await nitro.close();
  }

  const server = createServer().listen(0, "127.0.0.1");
  t.after(() => server.close());
  await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;
  process.env.NITRO_UNAUTH_SECRET = crypto.randomUUID();
  process.env.NITRO_UNAUTH_ORIGIN = origin;
  process.env.NITRO_UNAUTH_PROVIDERS_GITHUB_CLIENT_ID = "test-client";
  process.env.NITRO_UNAUTH_PROVIDERS_GITHUB_CLIENT_SECRET = "test-secret";
  const { middleware } = await import("../node_modules/.nitro/test-access/server/index.mjs");
  server.on("request", middleware);

  let cookie = "";
  async function request(path, status, body, method = body ? "POST" : "GET") {
    const response = await fetch(origin + path, {
      method,
      headers: { cookie, origin, "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      redirect: "manual",
    });
    const text = await response.text();
    assert.equal(response.status, status, `${method} ${path}: ${text}`);
    if (path === "/note") assert.equal(response.headers.get("cache-control"), "no-store");
    const issued = response.headers
      .getSetCookie()
      .filter((value) => value.startsWith("__Host-unauth="));
    if (issued.length) {
      assert.equal(issued.length, 1);
      assert.match(issued[0], /HttpOnly/i);
      assert.match(issued[0], /Secure/i);
      cookie = /Max-Age=0/i.test(issued[0]) ? "" : issued[0].split(";")[0];
    }
    assert.doesNotMatch(text, /grants|credential|password_hash|sessionId|test-secret/);
    return status === 200 ? JSON.parse(text) : response;
  }

  const alice = { user: "alice", password: crypto.randomUUID() };
  const bob = { user: "bob", password: crypto.randomUUID() };
  await request("/note", 401);
  await request("/auth/github?intent=link", 401, {});
  await request("/auth/github", 405, undefined, "PUT");
  const start = await request("/auth/github", 302);
  assert.equal(new URL(start.headers.get("location")).searchParams.get("client_id"), "test-client");
  await request("/auth/atproto", 400);
  await request("/register", 413, { ...alice, password: "a".repeat(20_000) });
  const signedIn = { signedIn: true, user: { name: "alice" } };
  assert.deepEqual(await request("/register", 200, alice), signedIn);
  assert.deepEqual(await request("/me", 200), {
    ...signedIn,
    identities: [{ provider: "password", subject: "alice", name: null }],
  });
  assert.ok(cookie);
  const first = cookie;
  const own = await request("/note", 200);
  assert.deepEqual(own, { workspace: "personal", view: own.view, text: "", canEdit: true });
  assert.equal(typeof own.view, "string");
  const save = (view, text, status) => request("/note", status, { view, text }, "PUT");
  await save(own.view, "x".repeat(2001), 400);
  await save(own.view, "Private notebook", 200);
  assert.equal(cookie, first);
  await request("/workspace", 400, { view: own.view, workspace: "someone-else" });
  await request("/workspace", 200, { view: own.view, workspace: "example" });
  assert.notEqual(cookie, first);
  const example = await request("/note", 200);
  assert.equal(example.canEdit, false);
  assert.notEqual(example.text, "Private notebook");
  await save(own.view, "stale", 409);
  await save(example.view, "forbidden", 403);
  await request("/workspace", 200, { view: example.view, workspace: "personal" });
  assert.equal((await request("/note", 200)).text, "Private notebook");
  await request("/unlink", 409, { provider: "password", subject: "alice" });
  await request("/logout", 200, {});
  assert.equal(cookie, "");
  await request("/register", 200, bob);
  assert.equal((await request("/note", 200)).text, "");
  await save(own.view, "wrong account", 409);
  await request("/throw-after-clear", 401);
  assert.equal(cookie, "");
  await request("/login", 401, { ...alice, password: bob.password });
  await request("/login", 200, alice);
  const restored = await request("/note", 200);
  assert.equal(restored.text, "Private notebook");
  const retained = cookie;
  await request("/delete", 200, {});
  cookie = retained;
  await request("/note", 404);
  await save(restored.view, "deleted", 404);
});
