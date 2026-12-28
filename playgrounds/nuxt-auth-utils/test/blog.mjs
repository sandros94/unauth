import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";

await test("blog access follows SQLite roles, not the native session cookie", async (t) => {
  process.env.NUXT_BLOG_PATH = ":memory:";
  process.env.NUXT_APP_SECRET = crypto.randomUUID();
  const server = createServer().listen(0, "127.0.0.1");
  t.after(() => server.close());
  await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;
  const { middleware } = await import("../.output/server/index.mjs");
  server.on("request", middleware);

  async function request(path, status, cookie = "", method = "GET", body) {
    const response = await fetch(origin + path, {
      method,
      headers: { origin, cookie, "content-type": "application/json" },
      ...(body && { body: JSON.stringify(body) }),
    });
    assert.equal(
      response.status,
      status,
      `${method} ${path}: expected ${status}, received ${response.status}`,
    );
    assert.equal(response.headers.get("cache-control"), "no-store");
    if (path !== "/auth/login" && !(method === "DELETE" && path === "/api/_auth/session"))
      assert.equal(response.headers.has("set-cookie"), false);
    return response;
  }

  async function signIn(name) {
    const login = await request("/auth/login", 200, "", "POST", { name, password: "pw" });
    const cookies = login.headers.getSetCookie();
    assert.equal(cookies.length, 1);
    assert.ok(/^nuxt-auth-session=.+;.*HttpOnly/i.test(cookies[0]));
    assert.ok(cookies[0].includes("Max-Age=28800"));
    const cookie = cookies[0].split(";")[0];
    const session = await (await request("/api/_auth/session", 200, cookie)).json();
    assert.deepEqual(Object.keys(session).toSorted(), ["id", "user"]);
    assert.deepEqual(session.user, { id: `user:${name}`, name });
    return cookie;
  }

  const draft = { title: "A day at the market", author: "admin" };
  const rolePath = "/api/users/user:rose/role";
  const operations = [
    ["/api/posts", "POST", draft],
    ["/api/posts/roadmap/publish", "POST"],
    ["/api/posts/roadmap", "DELETE"],
    ["/api/users", "GET"],
    [rolePath, "PUT", { role: "admin" }],
  ];
  for (const [path, method, body] of [["/api/posts", "GET"], ...operations]) {
    await request(path, 401, "", method, body);
  }
  assert.deepEqual(await (await request("/api/_auth/session", 200)).json(), {});
  for (const name of ["admin", "nobody"]) {
    const refused = await request("/auth/login", 401, "", "POST", { name, password: "wrong" });
    assert.equal(refused.headers.has("set-cookie"), false);
  }
  for (const path of ["/api/_unauth/session", "/api/_unauth/access", "/api/_unauth/answers"]) {
    await request(path, 404);
  }

  await request("/api/_unauth/answers", 404, "", "POST", {});
  await request("/api/_unauth/logout", 404, "", "POST");
  await request("/auth/login", 413, "", "POST", { name: "rose", password: "p".repeat(4096) });

  const rose = await signIn("rose");
  for (const [path, method, body] of operations) await request(path, 403, rose, method, body);
  const posts = async (cookie) => (await request("/api/posts", 200, cookie)).json();
  assert.deepEqual(await posts(rose), {
    role: "reader",
    posts: [
      { id: "welcome", title: "Welcome to the blog", author: "admin", status: "published" },
      { id: "roadmap", title: "What comes next", author: "erin", status: "draft" },
    ],
    access: {
      decisions: [
        { permission: "post:draft", allowed: false },
        { permission: "post:publish", allowed: false },
        { permission: "user:list", allowed: false },
      ],
    },
  });

  const admin = await signIn("admin");
  const members = await (await request("/api/users", 200, admin)).json();
  assert.deepEqual(members, {
    users: [
      { id: "user:admin", name: "admin", role: "admin" },
      { id: "user:erin", name: "erin", role: "editor" },
      { id: "user:alex", name: "alex", role: "author" },
      { id: "user:rose", name: "rose", role: "reader" },
    ],
    access: { decisions: [{ permission: "user:manage", allowed: true }] },
  });
  for (const role of ["post:publish", "*", "constructor"])
    await request(rolePath, 422, admin, "PUT", { role });
  await request("/api/users/missing/role", 404, admin, "PUT", { role: "author" });
  await request("/api/posts", 400, admin, "POST", { title: "    " });
  await request("/api/posts", 400, admin, "POST", { title: "a".repeat(201) });

  const ownDraft = await (await request("/api/posts", 200, admin, "POST", draft)).json();
  await request(`/api/posts/${ownDraft.id}/publish`, 200, admin, "POST");
  await request(`/api/posts/${ownDraft.id}`, 200, admin, "DELETE");

  const erin = await signIn("erin");
  const alex = await signIn("alex");
  await request("/api/users", 403, erin);
  await request("/api/posts/roadmap/publish", 403, alex, "POST");
  await request("/api/posts/roadmap", 403, alex, "DELETE");
  await request(rolePath, 200, admin, "PUT", { role: "author" });
  const promoted = await posts(rose);
  assert.equal(promoted.role, "author");
  assert.deepEqual(promoted.access.decisions, [
    { permission: "post:draft", allowed: true },
    { permission: "post:publish", allowed: false },
    { permission: "user:list", allowed: false },
  ]);
  const { id } = await (await request("/api/posts", 200, rose, "POST", draft)).json();
  const path = `/api/posts/${id}`;
  await request(`${path}/publish`, 403, rose, "POST");
  await request(`${path}/publish`, 200, erin, "POST");
  assert.deepEqual((await posts(rose)).posts.at(-1), {
    id,
    title: draft.title,
    author: "rose",
    status: "published",
  });
  await request(rolePath, 200, admin, "PUT", { role: "reader" });
  await request("/api/posts", 403, rose, "POST", draft);
  await request(path, 200, erin, "DELETE");
  await request(path, 404, admin, "DELETE");
  await request(`${path}/publish`, 404, admin, "POST");
  assert.equal((await posts(rose)).posts.length, 2);

  for (const [cookie, role, canDraft, canPublish, canManage] of [
    [rose, "reader", false, false, false],
    [alex, "author", true, false, false],
    [erin, "editor", true, true, false],
    [admin, "admin", true, true, true],
  ]) {
    const html = await (await request("/", 200, cookie)).text();
    assert.ok(
      !html.includes("password_hash") &&
        !html.includes('"assign"') &&
        !html.includes(cookie.split("=")[1]),
    );
    const page = html.split("</main>")[0];
    assert.ok(page.includes(`(${role})`) && page.includes("What comes next"), role);
    assert.equal(page.includes("Save draft"), canDraft, role);
    assert.equal(page.includes("Publish"), canPublish, role);
    assert.equal(page.includes("Delete"), canPublish, role);
    assert.equal(page.includes("Role of rose"), canManage, role);
  }

  await request("/api/users/user:admin/role", 200, admin, "PUT", { role: "reader" });
  await request("/api/users", 403, admin);
  await request(rolePath, 403, admin, "PUT", { role: "editor" });
  await request("/api/posts/roadmap", 403, admin, "DELETE");

  for (const headers of [
    {},
    { origin: "https://other.invalid" },
    { origin, "sec-fetch-site": "cross-site" },
  ]) {
    const refused = await fetch(origin + "/api/_auth/session", {
      method: "DELETE",
      headers: { cookie: erin, ...headers },
    });
    assert.equal(refused.status, 403);
    assert.equal(refused.headers.has("set-cookie"), false);
  }
  const logout = await request("/api/_auth/session", 200, erin, "DELETE");
  assert.match(logout.headers.get("set-cookie"), /^nuxt-auth-session=;.*Max-Age=0/i);
  await request("/api/posts", 401);
  const guest = await (await request("/", 200)).text();
  assert.ok(guest.includes("Sign in") && !guest.includes("What comes next"));
});
