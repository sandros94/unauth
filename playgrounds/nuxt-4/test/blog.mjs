import assert from "node:assert/strict";
import { test } from "node:test";

import { startListener } from "./listener.mjs";

await test("sealed blog controls, current writes and private reads", async (t) => {
  const { origin, request } = await startListener(t);
  const credentials = () => ({ user: crypto.randomUUID(), password: crypto.randomUUID() });

  async function signIn(body, path = "/register") {
    const response = await request(path, "", "POST", body);
    assert.equal(response.status, 200);
    const { userId } = await response.json();
    return { userId, cookie: cookieOf(response) };
  }

  async function refresh(cookie) {
    const response = await request("/api/blog/refresh", cookie, "POST");
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-store");
    return cookieOf(response);
  }

  async function checkView(cookie, allowed) {
    const response = await request("/api/session", cookie);
    const { access } = await response.json();
    assert.deepEqual(access, {
      decisions: ["post:read", "post:draft", "post:publish", "user:list", "user:manage"].map(
        (permission) => ({ permission, allowed: allowed.includes(permission) }),
      ),
    });
  }

  const setRole = (cookie, id, role) => request(`/api/users/${id}/role`, cookie, "PUT", { role });
  const create = (cookie, title) =>
    request("/api/posts", cookie, "POST", { title, status: "published" });
  const publish = (cookie, id) => request(`/api/posts/${id}/publish`, cookie, "POST");

  async function posts(cookie) {
    const response = await request("/api/posts", cookie);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-store");
    return (await response.json()).posts;
  }

  assert.equal((await request("/api/posts", "")).status, 401);
  assert.equal((await create("", "Guest")).status, 401);
  assert.equal((await request("/api/users", "")).status, 401);
  assert.equal((await request("/api/blog/refresh", "", "POST")).status, 401);

  const admin = await signIn(credentials());
  const account = credentials();
  const reader = await signIn(account);
  await checkView(reader.cookie, ["post:read"]);
  const readerPage = await (await request("/", reader.cookie)).text();
  assert.ok(readerPage.includes("Show posts"));
  assert.ok(!readerPage.includes("Manage roles"));
  assert.ok(!readerPage.includes("Save blog draft"));
  assert.equal((await request("/api/posts?page=0", reader.cookie)).status, 400);
  assert.equal((await create(reader.cookie, "Not a writer")).status, 403);
  assert.equal((await request("/api/users", reader.cookie)).status, 403);
  assert.equal((await setRole(reader.cookie, reader.userId, "admin")).status, 403);
  assert.equal((await setRole(admin.cookie, admin.userId, "reader")).status, 403);
  for (const role of ["*", "user:manage", "reviewer", "constructor", null]) {
    assert.equal((await setRole(admin.cookie, reader.userId, role)).status, 400);
  }
  const crossSite = await fetch(`${origin}/api/users/${reader.userId}/role`, {
    method: "PUT",
    headers: {
      "cookie": admin.cookie,
      "origin": "https://other.invalid",
      "content-type": "application/json",
    },
    body: JSON.stringify({ role: "admin" }),
  });
  assert.equal(crossSite.status, 403);

  const users = await request("/api/users", admin.cookie);
  assert.equal(users.headers.get("cache-control"), "no-store");
  const directory = await users.json();
  assert.deepEqual(Object.keys(directory.users[0]).toSorted(), ["id", "name", "role"]);
  assert.deepEqual(
    directory.users.map(({ id, role }) => [id, role]),
    [
      [admin.userId, "admin"],
      [reader.userId, "reader"],
    ],
  );
  assert.equal((await setRole(admin.cookie, reader.userId, "author")).status, 200);
  await checkView(reader.cookie, ["post:read"]);
  const author = await refresh(reader.cookie);
  await checkView(author, ["post:read", "post:draft"]);
  assert.equal((await create(author, " ")).status, 400);
  assert.equal((await create(author, "x".repeat(161))).status, 400);
  const { post } = await (await create(author, "First edition")).json();
  assert.equal(post.status, "draft");
  assert.deepEqual(await posts(author), [post]);
  assert.equal((await publish(author, post.id)).status, 403);

  const visitor = await signIn(credentials());
  assert.deepEqual(await posts(visitor.cookie), []);
  assert.equal((await setRole(admin.cookie, visitor.userId, "editor")).status, 200);
  const editor = await refresh(visitor.cookie);
  await checkView(editor, ["post:read", "post:draft", "post:publish"]);
  assert.deepEqual(await posts(editor), [post]);
  assert.equal((await publish(editor, post.id)).status, 200);
  assert.equal((await publish(editor, post.id)).status, 404);
  assert.deepEqual(await posts(visitor.cookie), [{ ...post, status: "published" }]);

  assert.equal((await setRole(admin.cookie, visitor.userId, "reader")).status, 200);
  const { post: privatePost } = await (await create(author, "Not announced yet")).json();
  assert.ok(!(await posts(editor)).some(({ id }) => id === privatePost.id));
  assert.equal((await publish(editor, privatePost.id)).status, 403);
  assert.equal((await create(editor, "No longer an editor")).status, 403);
  await checkView(await refresh(editor), ["post:read"]);

  assert.equal((await setRole(admin.cookie, reader.userId, "admin")).status, 200);
  const second = await signIn(account, "/login");
  assert.equal((await request("/api/users", second.cookie)).status, 200);
  const page = await (await request("/", second.cookie)).text();
  assert.ok(page.includes("Manage roles"));
  assert.ok(page.includes("Save blog draft"));
  assert.ok(!page.includes(privatePost.title));
  const privateDraft = await request("/api/drafts", admin.cookie, "POST", { text: "Review only" });
  const { id: draftId } = await privateDraft.json();
  assert.equal((await request(`/api/drafts/${draftId}`, second.cookie)).status, 404);
  assert.equal((await setRole(admin.cookie, reader.userId, "reader")).status, 200);
  assert.equal((await request("/api/users", second.cookie)).status, 403);
  assert.equal((await setRole(second.cookie, visitor.userId, "admin")).status, 403);
  for (let i = 0; i < 20; i++) {
    assert.equal((await create(admin.cookie, `Roundup ${i}`)).status, 200);
  }
  const firstPage = await (await request("/api/posts", admin.cookie)).json();
  assert.equal(firstPage.posts.length, 20);
  assert.equal(firstPage.more, true);
  const nextPage = await (await request("/api/posts?page=2", admin.cookie)).json();
  assert.equal(nextPage.more, false);
  assert.deepEqual(
    nextPage.posts.map(({ id }) => id),
    [privatePost.id, post.id],
  );
  assert.equal((await request("/delete", admin.cookie, "POST")).status, 200);
  assert.deepEqual(await posts(admin.cookie), []);
  assert.equal((await posts(await refresh(reader.cookie))).length, 2);
  assert.equal((await request("/api/users", admin.cookie)).status, 403);
  assert.equal((await create(admin.cookie, "Deleted account")).status, 401);
  assert.equal((await request("/api/blog/refresh", admin.cookie, "POST")).status, 401);
});

function cookieOf(response) {
  const cookies = response.headers.getSetCookie();
  assert.equal(cookies.length, 1);
  assert.match(cookies[0], /^__Host-unauth=.+;.*HttpOnly/i);
  return cookies[0].split(";")[0];
}
