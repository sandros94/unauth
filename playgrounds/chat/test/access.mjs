import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";
import { defineCatalog, read } from "unauth/z";

import { catalog } from "../.nuxt/unauth/catalog.ts";

await test("chat access follows the selected room and current membership", async (t) => {
  const server = createServer().listen(0, "127.0.0.1");
  t.after(() => server.close());
  await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;
  process.env.NUXT_UNAUTH_ORIGIN = origin;
  const { middleware } = await import("../.output/server/index.mjs");
  server.on("request", middleware);

  async function call(path, cookie = "", body, status = 200, site = origin) {
    const response = await fetch(origin + path, {
      method: body ? "POST" : "GET",
      headers: { cookie, "origin": site, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    assert.equal(
      response.status,
      status,
      `${path}: expected ${status}, received ${response.status}`,
    );
    if (path.startsWith("/api/") && status === 200)
      assert.match(response.headers.get("content-type"), /application\/json/);
    assert.equal(response.headers.get("cache-control"), "no-store");
    return response;
  }

  async function login(name) {
    const response = await call("/api/login", "", { name, password: "pw" });
    const cookie = response.headers.getSetCookie().at(-1);
    assert.match(cookie, /chat=[\w-]{43};.*HttpOnly/i);
    return cookie.split(";")[0];
  }

  const bob = await login("bob");
  const session = await call("/api/_unauth/session", bob);
  assert.deepEqual(await session.json(), { signedIn: true, user: { id: "bob" } });
  const chat = "/api/messages?server=acme&room=chat";
  const thread = "/api/messages?server=acme&room=faq";
  const panel = "/api/moderation?server=acme";
  const directory = "/api/rooms?server=acme";
  const post = { action: "send", text: "Where are the notes?" };
  const react = { action: "react", reaction: "heart" };

  await call(chat, "", undefined, 401);
  await call("/api/login", "", { name: "bob", password: "wrong" }, 401);
  await call("/api/login", "", { name: "alice", password: "pw" }, 403, "https://other.invalid");
  await call(chat, bob, post, 403, "https://other.invalid");
  await call(panel, bob, undefined, 403);
  await call("/api/rooms?server=globex", bob, undefined, 404);
  await call("/api/messages?server=initech&room=chat", bob, undefined, 404);
  await call("/api/messages?server=acme&room=staff-room", bob, post, 404);
  await call("/api/messages?server=acme&room=welcome", bob, post, 403);
  await call("/api/messages?server=acme&room=hall-of-fame", bob, post, 403);
  await call("/api/messages?server=acme&room=hall-of-fame", bob);
  await call(chat, bob, { ...post, text: "x".repeat(1001) }, 400);
  const index = await (await call(`${directory}&room=chat`, bob)).json();
  assert.deepEqual(index.servers, ["acme", "initech"]);
  assert.deepEqual(
    index.rooms.map((room) => room.id),
    ["welcome", "chat", "faq", "hall-of-fame", "random"],
  );
  assert.equal(index.selected.access.subject, "bob");
  const reader = read(defineCatalog(catalog));
  const room = "/server=acme/category=lobby/channel=chat";
  const before = reader.with(index.selected.access);
  assert.equal(before.can("message:send", room), true);
  assert.equal(before.can("message:send", `${room}/thread=faq`), undefined);
  assert.equal(before.can("thread:send", room), undefined);
  assert.equal(before.can("member:kick", room), undefined);
  assert.equal(reader.with(index.access).can("member:kick", "/server=acme"), false);
  assert.equal(reader.with(index.access).can("member:kick", "/server=initech"), undefined);
  assert.ok(!Object.hasOwn(catalog.roles, "helpers"));
  assert.doesNotMatch(JSON.stringify(index), /staff|old-news|quarantine|helpers|alice|globex/);

  const { id } = await (await call(chat, bob, { ...post, author: "alice" })).json();
  await call(chat, bob, { ...react, id });
  await call(chat, bob, { ...react, id });
  const messages = await (await call(chat, bob)).json();
  assert.deepEqual(messages, [{ id, text: post.text, author: "bob", reactions: { heart: 1 } }]);
  await call(thread, bob, { ...react, id }, 404);
  assert.deepEqual(await (await call(thread, bob)).json(), []);
  await call(thread, bob, post);

  const page = await (await call("/?server=acme&room=chat", bob)).text();
  assert.ok(page.includes(post.text));
  assert.ok(page.includes("Send message"));
  assert.doesNotMatch(page, /staff-room|old-news|quarantine/);
  assert.ok(!page.includes(bob.split("=")[1]));
  const dave = await login("dave");
  const muted = await (await call("/?server=acme&room=chat", dave)).text();
  assert.ok(muted.includes(post.text));
  assert.ok(!muted.includes("Send message"));
  await call(chat, dave, post, 403);
  await call(thread, dave, post, 403);
  await call("/api/messages?server=acme&room=staff-room", dave);
  const alice = await login("alice");
  const controls = await (await call("/?server=acme&panel=moderation", alice)).text();
  assert.ok(controls.includes("Save role"));
  await call("/api/rooms?server=initech", alice, undefined, 404);
  await call("/api/messages?server=globex&room=lounge", alice, post);
  const erin = await login("erin");
  const timeout = { action: "timeout", member: "bob", seconds: 3 };
  const assign = { action: "add", role: "helpers", member: "erin" };
  await call(panel, erin, timeout, 403);
  await call(panel, bob, assign, 403);
  await call(panel, alice, assign);
  await call(panel, erin);
  await call(panel, erin, assign, 403);
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const mutedAt = Date.now() / 1000;
  await call(panel, erin, timeout);
  const timed = await (await call(`${directory}&room=chat`, bob)).json();
  const restricted = reader.with(timed.selected.access);
  assert.equal(before.can("message:send", room), true, "Open tabs have the old view");
  assert.equal(restricted.can("message:send", room), false);
  await call(chat, bob);
  await call(chat, bob, post, 403);
  await call(chat, bob, { ...react, id }, 403);
  await call(thread, bob, post, 403);
  t.mock.timers.tick(3000);
  assert.equal(
    restricted.can("message:send", room),
    true,
    "A refreshed grant follows the deadline",
  );
  await call(thread, bob, post);
  await call(chat, bob, post);

  const edit = { action: "edit", role: "helpers", permissions: ["member:kick"] };
  await call(panel, alice, { ...edit, permissions: ["*"] }, 400);
  await call(panel, alice, { ...edit, role: "everyone" }, 400);
  await call(panel, alice, edit);
  const refreshed = await (await call(`${directory}&room=chat`, bob)).json();
  const selection = refreshed.selected.access;
  assert.equal(reader.with(selection).can("message:send", room), true);
  assert.equal(
    reader.with({ ...selection, at: mutedAt }).can("message:send", room),
    false,
    "A new selection retains the timeout and leaves its evaluation to the reader",
  );
  await call(panel, erin, timeout, 403);
  const overwrite = {
    action: "overwrite",
    target: "faq",
    subject: "bob",
    value: "thread:send",
    kind: "deny",
  };
  await call(panel, erin, overwrite, 403);
  await call(panel, erin, { ...overwrite, target: "unknown" }, 403);
  await call(panel, alice, overwrite);
  await call(thread, bob, post, 403);
  await call(chat, bob, post);
  await call(panel, alice, { ...overwrite, kind: "remove" });
  await call(thread, bob, post);
  const hide = {
    ...overwrite,
    value: "channel:view",
    subject: "role:acme:everyone",
    target: "lobby",
    kind: "exclude",
  };
  await call(panel, alice, hide);
  await call(chat, bob, undefined, 404);
  await call(thread, bob, post, 404);
  await call(chat, dave);
  const narrower = { ...overwrite, value: "message:read", kind: "assign" };
  await call(panel, alice, narrower);
  await call(thread, bob, undefined, 404);
  await call(thread, bob, post, 404);
  await call(panel, alice, { ...narrower, kind: "remove" });
  await call(panel, alice, { ...hide, kind: "remove" });
  await call(chat, bob);

  const kick = { action: "kick", member: "gina" };
  const frank = await login("frank");
  const gina = await login("gina");
  await call(chat, gina);
  await call(panel, frank);
  await call(panel, alice, { action: "remove", role: "mods", member: "frank" });
  await call(panel, frank, kick, 403);
  await call(panel, frank, undefined, 403);
  await call(panel, erin, kick);
  await call(chat, gina, post, 404);
  await call(chat, gina, undefined, 404);
  await call("/api/messages?server=globex&room=lounge", gina);
  await call("/api/_unauth/logout", bob, {}, 403, "https://other.invalid");
  await call("/api/_unauth/logout", bob, {}, 204);
  await call(chat, bob, undefined, 401);
});
