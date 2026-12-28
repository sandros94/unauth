import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

process.env.NUXT_DB_DATA_DIR = "memory://";
process.env.NUXT_DB_MIGRATIONS = fileURLToPath(new URL("../server/db/migrations", import.meta.url));
process.env.NUXT_APP_SECRET = crypto.randomUUID();
const password = crypto.randomUUID();
process.env.NUXT_BLOG_ADMIN_PASSWORD = password;
const server = createServer().listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}`;
process.env.NUXT_UNAUTH_ORIGIN = origin;

async function call(path, status, cookie, body, headers = {}) {
  const method =
    body === undefined
      ? "GET"
      : path.startsWith("/api/roles/") || path.endsWith("/role")
        ? "PUT"
        : "POST";
  const response = await fetch(origin + path, {
    method,
    headers: {
      origin,
      ...(cookie ? { cookie } : {}),
      "content-type": "application/json",
      ...headers,
    },
    body: JSON.stringify(body),
    redirect: "manual",
  });
  assert.equal(response.status, status, `${method} ${path}`);
  if (path.startsWith("/api/")) {
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("set-cookie"), null);
  }
  return { data: await response.json(), cookie: response.headers.getSetCookie()[0]?.split(";")[0] };
}

try {
  const { middleware } = await import("../.output/server/index.mjs");
  server.on("request", middleware);
  await call("/api/posts", 401);
  await call("/api/posts", 401, undefined, { title: "First edition" });
  const admin = await call("/login", 200, undefined, { user: "blog-admin", password });
  const account = { user: "Ada", password: crypto.randomUUID() };
  const reader = await call("/register", 200, undefined, account);
  const other = await call("/login", 200, undefined, account);
  const rolePath = `/api/users/${reader.data.userId}/role`;
  const title = { title: "First edition" };
  const role = { entries: ["author", "post:publish"] };
  const roleURL = "/api/roles/contributor";

  const page = await fetch(origin, { headers: { cookie: admin.cookie } });
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.ok(html.includes("Open blog"));
  assert.ok(!html.includes(password));
  assert.ok(!html.includes("user:manage"));

  assert.deepEqual((await call("/api/blog", 200, reader.cookie)).data, {
    posts: [],
    canDraft: false,
    canPublish: false,
    canList: false,
  });
  await call("/api/users", 403, reader.cookie);
  await call("/api/roles", 403, reader.cookie);
  await call(rolePath, 403, reader.cookie, { role: "admin" });
  await call(roleURL, 403, reader.cookie, role);
  await call("/api/posts", 403, reader.cookie, title);
  await call(rolePath, 403, admin.cookie, { role: "author" }, { origin: "https://other.invalid" });
  await call(rolePath, 422, admin.cookie, { role: "missing" });
  await call("/api/users/missing/role", 404, admin.cookie, { role: "admin" });
  const directory = (await call("/api/users", 200, admin.cookie)).data;
  const next = await call(`/api/users?after=${directory.users[0].id}`, 200, admin.cookie);
  assert.deepEqual(next.data.users, directory.users.slice(1));
  assert.equal(directory.canManage, true);
  assert.deepEqual(
    directory.users.find(({ id }) => id === reader.data.userId),
    {
      id: reader.data.userId,
      name: account.user,
      role: "reader",
    },
  );
  await call(rolePath, 200, admin.cookie, { role: "author" });
  await call("/api/posts", 400, reader.cookie, { title: " " });
  await call("/api/posts", 413, reader.cookie, { title: "a".repeat(2048) });
  const { post } = (await call("/api/posts", 200, other.cookie, title)).data;
  assert.deepEqual(post, {
    id: post.id,
    title: title.title,
    author: reader.data.userId,
    status: "draft",
  });
  const publish = `/api/posts/${post.id}/publish`;
  await call(publish, 403, reader.cookie, {});
  assert.deepEqual((await call("/api/posts", 200, admin.cookie)).data.posts, [post]);
  await call(rolePath, 200, admin.cookie, { role: "editor" });
  await call("/api/users", 403, reader.cookie);
  await call(publish, 403, reader.cookie, {}, { "sec-fetch-site": "cross-site" });
  assert.equal((await call(publish, 200, reader.cookie, {})).data.post.status, "published");
  await call(publish, 409, other.cookie, {});

  await call("/api/roles/admin", 422, admin.cookie, role);
  for (const entries of [["post:typo"], ["contributor"], ["*:*"], ["reader", "reader"], [42]]) {
    await call(roleURL, 422, admin.cookie, { entries });
  }
  await call(roleURL, 200, admin.cookie, role);
  await call(rolePath, 200, admin.cookie, { role: "contributor" });
  const blog = (await call("/api/blog", 200, reader.cookie)).data;
  assert.deepEqual(blog, {
    posts: [{ ...post, status: "published" }],
    canDraft: true,
    canPublish: true,
    canList: false,
  });
  const draft = (await call("/api/posts", 200, other.cookie, title)).data.post;
  const older = await call(`/api/posts?before=${draft.id}`, 200, reader.cookie);
  assert.deepEqual(older.data.posts, blog.posts);
  await call(roleURL, 200, admin.cookie, { entries: ["user:list"] });
  await call("/api/posts", 403, reader.cookie);
  await call("/api/posts", 403, other.cookie, title);
  await call(`/api/posts/${draft.id}/publish`, 403, reader.cookie, {});
  assert.deepEqual((await call("/api/blog", 200, other.cookie)).data, {
    canDraft: false,
    canPublish: false,
    canList: true,
  });
  assert.equal((await call("/api/users", 200, reader.cookie)).data.canManage, false);
  assert.deepEqual((await call("/api/roles", 200, reader.cookie)).data.roles, [
    { name: "contributor", entries: ["user:list"] },
  ]);
  await call(roleURL, 403, reader.cookie, role);
  await call(rolePath, 403, reader.cookie, { role: "admin" });

  // The assigned role reaches one definition through another and subtracts a third.
  await call(roleURL, 200, admin.cookie, { entries: ["*", "-user:*"] });
  await call("/api/roles/desk", 200, admin.cookie, { entries: ["contributor"] });
  await call("/api/roles/hold", 200, admin.cookie, { entries: ["*:publish"] });
  await call("/api/roles/newsroom", 200, admin.cookie, { entries: ["desk", "-hold"] });
  await call(rolePath, 200, admin.cookie, { role: "newsroom" });
  assert.deepEqual((await call("/api/blog", 200, other.cookie)).data, {
    posts: [draft, ...blog.posts],
    canDraft: true,
    canPublish: false,
    canList: false,
  });
  await call(`/api/posts/${draft.id}/publish`, 403, reader.cookie, {});
  await call("/api/users", 403, other.cookie);
  await call(roleURL, 403, reader.cookie, { entries: ["admin"] });

  // Invalid updates must not replace the definitions in use, even for negative references.
  for (const entries of [["newsroom"], ["-newsroom"], ["missing"], ["post:*", "-post:*"]]) {
    await call(roleURL, 422, admin.cookie, { entries });
  }
  await call("/api/roles/hold", 422, admin.cookie, { entries: ["newsroom"] });
  const saved = (await call("/api/roles", 200, admin.cookie)).data.roles;
  assert.deepEqual(saved.find(({ name }) => name === "contributor").entries, ["*", "-user:*"]);
  assert.deepEqual(saved.find(({ name }) => name === "hold").entries, ["*:publish"]);
  await call(`/api/posts/${draft.id}/publish`, 403, other.cookie, {});

  await call("/api/roles/hold", 200, admin.cookie, { entries: [] });
  assert.equal((await call("/api/blog", 200, reader.cookie)).data.canPublish, true);
  await call(roleURL, 200, admin.cookie, { entries: ["post:*", "-post:draft"] });
  assert.deepEqual((await call("/api/blog", 200, other.cookie)).data, {
    posts: [draft, ...blog.posts],
    canDraft: false,
    canPublish: true,
    canList: false,
  });
  await call("/api/posts", 403, reader.cookie, title);
  await call(`/api/posts/${draft.id}/publish`, 200, other.cookie, {});

  for (let i = 4; i < 32; i++) {
    await call(`/api/roles/team-${i}`, 200, admin.cookie, { entries: ["reader"] });
  }
  await call("/api/roles/overflow", 422, admin.cookie, { entries: [] });
  const many = Array.from({ length: 16 }, (_, i) => `team-${i + 4}`);
  await call(roleURL, 422, admin.cookie, { entries: [...many, "admin"] });
  await call(roleURL, 200, admin.cookie, { entries: many });
  await call("/api/posts", 200, reader.cookie);
  await call(roleURL, 200, admin.cookie, { entries: [] });
  await call("/api/posts", 403, reader.cookie);
  await call(rolePath, 200, admin.cookie, { role: "reader" });
  await call("/api/users", 403, other.cookie);
  await call("/delete", 200, reader.cookie, {});
  await call("/api/posts", 401, other.cookie);
  const posts = (await call("/api/posts", 200, admin.cookie)).data.posts;
  assert.deepEqual(
    posts.map(({ author, status }) => ({ author, status })),
    [
      { author: null, status: "published" },
      { author: null, status: "published" },
    ],
  );

  // Each administrator tries to demote the other. Only the first can still be authorized.
  const peer = await call("/register", 200, undefined, {
    user: "Jo",
    password: crypto.randomUUID(),
  });
  await call(`/api/users/${peer.data.userId}/role`, 200, admin.cookie, { role: "admin" });
  const attempts = await Promise.all([demote(admin, peer), demote(peer, admin)]);
  assert.deepEqual(attempts.toSorted(), [200, 403]);

  console.log("Opaque blog HTTP checks passed");
} finally {
  await new Promise((resolve) => server.close(resolve));
}

async function demote(actor, target) {
  const response = await fetch(`${origin}/api/users/${target.data.userId}/role`, {
    method: "PUT",
    headers: { origin, "cookie": actor.cookie, "content-type": "application/json" },
    body: JSON.stringify({ role: "reader" }),
  });
  await response.text();
  return response.status;
}
