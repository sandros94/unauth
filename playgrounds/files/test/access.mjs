import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";

process.env.FILES_STORAGE = "memory";
process.env.NUXT_APP_SECRET = crypto.randomUUID();
const server = createServer().listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}`;
process.env.NUXT_UNAUTH_ORIGIN = origin;
const deployment = process.argv.includes("--deployment")
  ? await (await import("./deployment.mjs")).simulateServices(origin)
  : undefined;
const now = Date.now;
let time = Math.ceil(now() / 5000) * 5000;
Date.now = () => time;

async function call(path, cookie, body, status = 200, site = origin) {
  const response = await fetch(origin + path, {
    method: body ? "POST" : "GET",
    headers: {
      origin: site,
      ...(cookie ? { cookie } : {}),
      ...(body ? { "content-type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await response.text();
  assert.equal(response.status, status, `${path}: ${text.slice(0, 400)}`);
  assert.equal(response.headers.get("cache-control"), "no-store");
  return {
    data: text ? JSON.parse(text) : null,
    cookie: response.headers.getSetCookie()[0]?.split(";")[0],
  };
}

async function login(name) {
  const result = await call("/api/login", null, { name, password: "pw" });
  assert.ok(result.cookie);
  assert.equal(result.data.user.name, name);
  return result.cookie;
}

try {
  const { middleware } = await import("../.output/server/index.mjs");
  server.on("request", middleware);
  await call("/api/content?id=budget", null, null, 401);
  await call("/api/login", null, { name: "alice", password: "wrong" }, 401);
  await call(
    "/api/login",
    null,
    { name: "alice", password: "pw" },
    403,
    "https://elsewhere.invalid",
  );
  deployment?.calls.splice(0);
  const { cookie: alice, data: view } = await call("/api/login", null, {
    name: "alice",
    password: "pw",
  });
  if (deployment) assert.deepEqual(deployment.calls, ["sql", "sql"]);
  assert.equal(view.signedIn, true);
  assert.deepEqual(view.user, { name: "alice" });
  assert.deepEqual(view, (await call("/api/_unauth/session", alice)).data);
  assert.deepEqual(view.access.grants.k, ["profile:read"]);
  assert.ok(view.access.decisions.find((d) => d.permission === "member:manage").allowed);
  assert.equal((await call("/api/profile", alice)).data.source, "session");
  if (deployment) {
    const { calls } = deployment;
    calls.length = 0;
    await call("/api/profile", alice);
    assert.deepEqual(calls, []);
    await call("/api/billing", alice);
    assert.deepEqual(calls.splice(0), ["sql"]);
    const budget = "/api/content?id=budget";
    await call(budget, alice);
    assert.deepEqual(calls.splice(0), ["GET", "sql", "PUT"]);
    await call(budget, alice);
    assert.deepEqual(calls.splice(0), ["GET"]);
    deployment.fault = "miss";
    await call(budget, alice);
    assert.deepEqual(calls.splice(0), ["GET", "sql"]);
    deployment.fault = "deny";
    await call(budget, alice, null, 404);
    assert.deepEqual(calls.splice(0), ["GET"]);
    deployment.fault = "redirect";
    await call(budget, alice, null, 503);
    await call("/api/billing", alice, null, 503);
    assert.deepEqual(calls.splice(0), ["GET", "sql"]);
    deployment.fault = "outage";
    await call(budget, alice, null, 503);
    assert.deepEqual(calls.splice(0), ["GET"]);
    deployment.conflict = true;
    await call("/api/change", alice, { id: "logo", action: "save", text: "Must not persist" }, 409);
    assert.deepEqual(calls.splice(0), ["sql", "sql"]);
    deployment.fault = "";
    assert.equal(
      (await call("/api/content?id=logo", alice)).data.content,
      "A circle, then a square.",
    );
  }
  const erin = await login("erin");
  for (const source of ["postgres", "kv"])
    assert.equal((await call("/api/profile", erin)).data.source, source);
  const read = async (cookie, id, status = 200) =>
    (await call(`/api/content?id=${id}`, cookie, null, status)).data;
  const write = async (cookie, body, status = 200) =>
    (await call("/api/change", cookie, body, status)).data;
  const admin = async (cookie, body, status = 200) =>
    (await call("/api/admin", cookie, body, status)).data;
  const home = await read(erin, "home");
  assert.deepEqual(
    home.items.map((i) => i.id),
    ["roadmap"],
  );
  await read(erin, "budget", 404);
  await read(erin, "plans", 404);
  const roadmap = await read(erin, "roadmap");
  assert.equal(roadmap.source, "postgres");
  assert.equal(roadmap.access.decisions.find((d) => d.permission === "file:write").allowed, false);
  assert.equal((await read(erin, "roadmap")).source, "kv");
  await write(erin, { action: "save", id: "roadmap", text: "change" }, 403);
  const bob = await login("bob");
  assert.ok(!(await read(bob, "company")).items.some((i) => i.id === "hr"));
  await read(bob, "salaries", 404);
  await read(bob, "policies");
  await write(await login("irene"), { action: "save", id: "salaries", text: "Pay" });
  const share = { action: "share", id: "policies", subject: "user:henry", role: "editor" };
  await write(alice, share);
  await read(await login("henry"), "policies", 404);
  await write(alice, { ...share, subject: "team:staff" }, 403);
  await write(alice, { ...share, subject: "user:alice" }, 403);
  await write(alice, { ...share, role: "org-admin" }, 400);
  const frank = await login("frank");
  const save = { action: "save", id: "logo", text: "Brand" };
  await write(frank, save, 403);
  const member = { action: "join", name: "frank", team: "design" };
  await admin(alice, member);
  await write(frank, save);
  await admin(alice, { ...member, action: "leave" });
  await write(frank, save, 403);
  const carol = await login("carol");
  const folder = await write(carol, { action: "folder", id: "plans", name: "Research" });
  const notes = await write(alice, { action: "file", id: folder.id, name: "Notes" });
  await write(carol, { ...save, id: notes.id });
  assert.equal((await read(carol, notes.id)).content, "Brand");
  await write(carol, { ...share, id: notes.id }, 403);
  await write(alice, { action: "move", id: "plans", to: folder.id }, 400);
  const dave = await login("dave");
  const temporary = { ...share, id: "budget", subject: "user:dave", endsIn: 2 };
  await write(alice, { ...temporary, endsIn: 0 }, 400);
  await write(alice, temporary);
  await write(dave, { ...save, id: "budget" });
  assert.ok(
    (await read(dave, "budget")).access.decisions.find((d) => d.permission === "file:write")
      .allowed,
  );
  time += 2000;
  await write(dave, { ...save, id: "budget" }, 403);
  const expired = await read(dave, "budget");
  assert.equal(expired.source, "kv");
  assert.equal(expired.access.decisions.find((d) => d.permission === "file:write").allowed, false);
  const judy = await login("judy");
  await write(carol, { action: "move", id: folder.id, to: "design" }, 403);
  await write(alice, { action: "move", id: folder.id, to: "design" });
  await write(carol, { ...save, id: notes.id }, 403);
  await write(judy, { ...save, id: notes.id });
  await write(judy, { ...save, id: "brief" });
  await write(carol, { action: "move", id: "brief", to: "plans" }, 403);
  const destinations = await read(alice, "brief&mode=move");
  assert.ok(destinations.items.some((i) => i.id === "plans"));
  assert.ok(!destinations.items.some((i) => i.id === "labs"));
  await write(alice, { action: "move", id: "brief", to: "plans" });
  await write(judy, { ...save, id: "brief" }, 403);
  await write(carol, { ...save, id: "brief" });
  await write(dave, { action: "comment", id: "brief", text: "Looks good" });
  assert.equal((await read(alice, "brief")).comments[0].text, "Looks good");
  await write(alice, { action: "unshare", id: "roadmap", role: "viewer", subject: "user:erin" });
  await write(alice, { ...save, id: "roadmap", text: "After revocation" });
  const stale = await read(erin, "roadmap");
  assert.equal(stale.source, "kv");
  assert.equal(stale.content, roadmap.content);
  time += 5000;
  await read(erin, "roadmap", 404);
  await call("/api/billing", bob);
  await call("/api/people", bob, null, 403);
  const grace = await login("grace");
  await call("/api/people", grace);
  await admin(alice, { action: "revoke", name: "grace", role: "org-admin" });
  await call("/api/people", grace, null, 403);
  assert.equal(
    (await call("/api/_unauth/session", grace)).data.access.decisions.find(
      (d) => d.permission === "member:manage",
    ).allowed,
    false,
  );
  await call("/api/billing", grace, null, 403);
  await admin(grace, member, 403);
  await admin(alice, { action: "grant", name: "grace", role: "billing" });
  await call("/api/billing", grace);
  await admin(alice, { ...member, name: "alice" }, 403);
  const drive = await admin(alice, { action: "drive", name: "New drive" });
  await read(alice, drive.id);
  await read(bob, drive.id, 404);
  await write(alice, { ...share, id: drive.id, subject: "team:finance" });
  await write(bob, { action: "file", id: drive.id, name: "Ledger" });
  await write(alice, { ...share, action: "unshare", id: drive.id, subject: "team:finance" });
  await write(bob, { action: "file", id: drive.id, name: "Overdue" }, 404);
  for (let i = 0; i < 20; i++)
    await write(alice, { action: "file", id: drive.id, name: `Page check ${i}` });
  time += 5000;
  const first = await read(alice, drive.id);
  const second = await read(alice, `${drive.id}&page=1`);
  assert.equal(first.items.length, 20);
  assert.equal(second.items.length, 1);
  assert.equal(new Set([...first.items, ...second.items].map((entry) => entry.id)).size, 21);
  const page = await fetch(origin + "/", { headers: { cookie: alice } });
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("cache-control"), "no-store");
  const html = await page.text();
  assert.ok(html.includes("alice") && html.includes("unauth:view"));
  assert.ok(!html.includes("team:staff"));
  await call("/api/_unauth/logout", alice, {}, 204);
  console.log(`Files HTTP checks passed (${deployment ? "simulated REST adapters" : "memory"})`);
} finally {
  Date.now = now;
  await deployment?.close();
  await new Promise((resolve) => server.close(resolve));
}
