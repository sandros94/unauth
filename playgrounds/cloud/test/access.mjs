import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";

await test("the console checks current access with unchanged sealed cookies", async (t) => {
  delete process.env.CLOUD_CATALOG;
  process.env.NUXT_APP_SECRET = crypto.randomUUID();
  const server = createServer().listen(0, "127.0.0.1");
  t.after(() => server.close());
  await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;
  process.env.NUXT_UNAUTH_ORIGIN = origin;
  const { middleware } = await import("../.output/server/index.mjs");
  server.on("request", middleware);

  async function request(path, cookie = "", body, status = 200, headers = {}) {
    const response = await fetch(origin + path, {
      method: body ? "POST" : "GET",
      headers: { origin, cookie, "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
    assert.equal(response.status, status, `${path} returned ${response.status}`);
    assert.equal(response.headers.get("cache-control"), "no-store");
    if (path !== "/api/login" && status !== 204)
      assert.equal(response.headers.get("set-cookie"), null);
    return response;
  }

  async function login(name) {
    const response = await request("/api/login", "", { name, password: "pw" });
    const [set] = response.headers.getSetCookie();
    assert.match(set, /unauth=.+;.*HttpOnly/i);
    assert.deepEqual(await response.json(), { name });
    return set.split(";")[0];
  }

  async function view(cookie, id = "") {
    return (await request(`/api/console?id=${id}`, cookie)).json();
  }

  function action(cookie, id, operation, status = 200) {
    return request("/api/actions", cookie, { operation, id, name: "hello", text: "Hi" }, status);
  }

  function secret(cookie, id, status = 200) {
    return request(`/api/content?id=${id}`, cookie, undefined, status);
  }

  await request("/api/console", "", undefined, 401);
  await request("/api/login", "", { name: "sam", password: "wrong" }, 401);
  await request("/api/login", "", { name: "sam", password: "a".repeat(65536) }, 413);
  await request("/api/login", "", { name: "sam", password: "pw" }, 403, {
    origin: "https://other.invalid",
  });
  const olivia = await login("olivia");
  const sam = await login("sam");
  const erin = await login("erin");
  const gina = await login("gina");
  const session = await request("/api/_unauth/session", erin);
  assert.deepEqual(await session.json(), { signedIn: true, user: { name: "erin" } });
  const html = await (await request("/?id=site", erin)).text();
  assert.match(html, /index\.html/);
  assert.doesNotMatch(html, /release-manager|group:acme|user:erin|<h1>Acme<\/h1>/);
  assert.deepEqual((await view(gina)).nodes, []);

  await t.test("object, build and deployment permissions are scoped to the target", async () => {
    assert.equal((await view(erin, "site")).panel.canUpload, true);
    await action(erin, "site", "upload");
    await action(erin, "warehouse", "upload");
    await action(erin, "tf-state", "upload", 403);
    await action(erin, "scratch", "upload", 403);
    await request("/api/content?id=site&name=hello", gina, undefined, 403);
    const object = await request("/api/content?id=site&name=hello", erin);
    assert.deepEqual(await object.json(), { text: "Hi" });
    await action(erin, "web-prod", "build");
    await action(erin, "frontend", "deploy");
    await action(erin, "gateway", "deploy", 403);
    await action(erin, "web-prod", "deploy", 422);
    assert.equal((await view(erin, "frontend")).panel.history[0].actor, "erin");
    await request("/api/actions", erin, { id: "frontend", operation: "deploy" }, 403, {
      "sec-fetch-site": "cross-site",
    });
    assert.equal((await view(erin, "frontend")).panel.history.length, 1);
  });

  await t.test("denies, exclusions, wildcards and delegation limits", async () => {
    const deny = { id: "analytics", kind: "deny", subject: "user:olivia", value: "secret:access" };
    await secret(olivia, "db-pass");
    await request("/api/rules", erin, deny, 403);
    await request("/api/rules", sam, deny);
    await secret(olivia, "db-pass", 403);
    await secret(olivia, "web-token");
    await request("/api/rules", olivia, { ...deny, remove: true }, 403);
    await request("/api/rules", sam, { ...deny, remove: true });
    await secret(olivia, "db-pass");
    await request("/api/rules", sam, { ...deny, subject: "group:acme" }, 403);
    const allow = { id: "infra", subject: "user:erin", kind: "assign", value: "bucket:*" };
    await request("/api/rules", sam, { ...allow, value: "bucket:delete" }, 422);
    await request("/api/rules", sam, allow);
    await action(erin, "tf-state", "upload");
    assert.equal((await view(erin, "tf-state")).panel.deletePreview, null);
    process.env.CLOUD_CATALOG = "next";
    try {
      assert.equal((await view(erin, "tf-state")).panel.deletePreview, true);
      assert.equal((await view(erin, "site")).panel.deletePreview, false);
    } finally {
      delete process.env.CLOUD_CATALOG;
    }
    await request("/api/rules", sam, { ...allow, kind: "exclude" });
    await action(erin, "tf-state", "upload", 403);
    await request("/api/rules", sam, { ...allow, id: "tf-state" });
    await action(erin, "tf-state", "upload");
  });

  await t.test("group restrictions also block direct assignments", async () => {
    const carl = await login("carl");
    const cora = await login("cora");
    const max = await login("max");
    const remove = { group: "group:contractors", member: "carl", remove: true };
    assert.equal((await view(sam, "acme")).panel.groups.length, 3);
    assert.deepEqual((await view(erin, "acme")).panel.groups, []);
    await request("/api/members", erin, remove, 403);
    await request("/api/members", sam, { ...remove, member: "sam", group: "group:acme" }, 403);
    await secret(carl, "web-token", 403);
    await request("/api/members", sam, remove);
    await secret(carl, "web-token");
    await secret(cora, "web-token", 403);
    await request("/api/members", sam, { ...remove, remove: false });
    await secret(carl, "web-token", 403);
    assert.ok((await view(max)).nodes.length);
    await request("/api/members", sam, { ...remove, member: "max", group: "group:acme" });
    assert.deepEqual((await view(max)).nodes, []);
  });

  const rita = await login("rita");
  const pia = await login("pia");
  await t.test("role references resolve at request time, including in restrictions", async () => {
    const role = { name: "release-manager", entries: ["deployer", "bucket:write"] };
    await action(rita, "site", "upload", 403);
    await action(pia, "stage-site", "upload", 403);
    await request("/api/roles", sam, undefined, 403);
    await request("/api/roles", sam, role, 403);
    await request("/api/roles", olivia, { ...role, name: "owner" }, 422);
    await request("/api/roles", olivia, { name: "release", entries: [role.name] });
    await request("/api/roles", olivia, { ...role, entries: ["release"] }, 422);
    await request("/api/rules", sam, {
      id: "site",
      subject: "user:erin",
      kind: "deny",
      value: "release",
    });
    await action(erin, "site", "upload");
    await request("/api/roles", olivia, role);
    await action(rita, "site", "upload");
    await action(pia, "stage-site", "upload");
    await action(erin, "site", "upload", 403);
    const roles = await (await request("/api/roles", olivia)).json();
    assert.deepEqual(
      roles.find(({ name }) => name === role.name),
      role,
    );
  });

  await t.test("a guest sees only the temporary share", async (clock) => {
    const now = Date.now();
    clock.mock.method(Date, "now", () => now);
    const share = {
      id: "site",
      subject: "user:gina",
      kind: "assign",
      value: "viewer",
      expiresAt: now / 1000 + 3,
    };
    await request("/api/rules", sam, share);
    await request("/api/rules", sam, { ...share, subject: "user:no-such-account" }, 422);
    await request("/api/rules", sam, { ...share, kind: "allow" }, 422);
    const guest = await view(gina, "site");
    assert.deepEqual(guest.nodes, [{ id: "site", kind: "bucket", depth: 0 }]);
    assert.doesNotMatch(JSON.stringify(guest), /acme|web-prod|viewer|group:|user:/);
    await request("/api/content?id=site&name=hello", gina);
    Date.now.mock.mockImplementation(() => now + 3000);
    await request("/api/content?id=site&name=hello", gina, undefined, 403);
    await request("/api/rules", sam, share, 422);
    assert.deepEqual((await view(gina)).nodes, []);
  });

  await t.test("bucket writes allow listing but not opening objects", async () => {
    const rule = { id: "scratch", subject: "user:gina", kind: "assign" };
    await request("/api/rules", sam, { ...rule, value: "resource:read" });
    await request("/api/rules", sam, { ...rule, value: "bucket:write" });
    await action(gina, "scratch", "upload");
    const { panel } = await view(gina, "scratch");
    assert.deepEqual(panel.objects, [{ name: "hello", bytes: 2 }]);
    assert.equal(panel.canOpen, false);
    await request("/api/content?id=scratch&name=hello", gina, undefined, 403);
    await request("/api/rules", sam, { ...rule, value: "bucket:write", remove: true });
    await action(gina, "scratch", "upload", 403);
    assert.deepEqual((await view(gina, "scratch")).panel.objects, []);
  });

  await t.test("moves change ancestry but not identity, including below folders", async () => {
    const wes = await login("wes");
    const dora = await login("dora");
    const mia = await login("mia");
    const move = { id: "web-stage", to: "data" };
    await action(wes, "stage-site", "upload");
    await action(dora, "stage-site", "upload", 403);
    await request("/api/move", mia, { id: "infra", to: "data" }, 403);
    await request("/api/move", mia, { id: "web-stage", to: "ops" }, 403);
    await request("/api/move", olivia, { id: "eng", to: "data" }, 422);
    assert.ok((await view(olivia, "web-stage")).panel.destinations.includes("data"));
    assert.deepEqual((await view(mia, "infra")).panel.destinations, []);
    await request("/api/move", olivia, move);
    await action(wes, "stage-site", "upload", 403);
    await action(rita, "stage-site", "upload", 403);
    await action(dora, "stage-site", "upload");
    await action(pia, "stage-site", "upload");
    await request("/api/move", olivia, { id: "data", to: "ops" });
    await action(mia, "stage-site", "upload");
    await action(pia, "stage-site", "upload");
    await request(
      "/api/rules",
      mia,
      { id: "ops", kind: "assign", value: "owner", subject: "user:gina" },
      403,
    );
    await action(erin, "infra", "delete", 403);
    await action(mia, "infra", "delete");
    assert.equal(
      (await view(olivia)).nodes.some(({ id }) => id === "tf-state"),
      false,
    );
    await secret(olivia, "tf-token", 404);
  });

  await t.test("only one of two competing moves can commit", async () => {
    const moves = [
      { id: "web", to: "data" },
      { id: "data", to: "web" },
    ];
    const responses = await Promise.all(
      moves.map((body) =>
        fetch(origin + "/api/move", {
          method: "POST",
          headers: { origin, "cookie": olivia, "content-type": "application/json" },
          body: JSON.stringify(body),
        }),
      ),
    );
    assert.deepEqual(
      responses.map((response) => response.status).toSorted((a, b) => a - b),
      [200, 422],
    );
    const { nodes } = await view(olivia);
    assert.equal(nodes.length, 17);
    assert.equal(
      Math.abs(
        nodes.find((node) => node.id === "web").depth -
          nodes.find((node) => node.id === "data").depth,
      ),
      1,
    );
  });

  await request("/api/_unauth/logout", sam, {}, 403, { origin: "https://other.invalid" });
  const logout = await request("/api/_unauth/logout", sam, {}, 204);
  assert.match(logout.headers.get("set-cookie"), /Max-Age=0/i);
  assert.deepEqual(await (await request("/api/_unauth/session")).json(), { signedIn: false });
});
