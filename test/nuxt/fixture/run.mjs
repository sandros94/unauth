import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";

const published = process.argv[3] !== "server";
const privateValues =
  /private-account|server-tenant-only|private-secret|provider-only|private-catalog-notes/;
const checks = process.argv[3] === "all";
let evaluator = false;
let vocabulary = false;
for (const entry of await readdir(".output/public", { recursive: true, withFileTypes: true })) {
  if (!entry.isFile()) continue;
  const asset = await readFile(join(entry.parentPath, entry.name), "utf8");
  assert.doesNotMatch(asset, privateValues, entry.name);
  if (asset.includes("draft:edit")) vocabulary = true;
  if (asset.includes("ERR_AUTHZ_GRANTS_INACTIVE")) evaluator = true;
}
assert.equal(vocabulary, published);
assert.equal(evaluator, checks);

const server = createServer().listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}`;
process.env.NUXT_APP_SECRET = crypto.randomUUID();
process.env.NUXT_UNAUTH_ORIGIN = origin;
process.env.NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_ID = "github-client";
process.env.NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_SECRET = "private-secret";
const jar = new Map();
async function request(path, status, method = "GET") {
  const response = await fetch(origin + path, {
    method,
    headers: { origin, cookie: [...jar.values()].join("; ") },
    redirect: "manual",
  });
  const text = await response.text();
  assert.equal(response.status, status, `${path}: ${text.slice(0, 300)}`);
  assert.doesNotMatch(text, privateValues);
  if (!published || path !== "/") assert.doesNotMatch(text, /draft:edit/);
  for (const header of response.headers.getSetCookie()) {
    const [pair] = header.split(";");
    const [name] = pair.split("=");
    if (/Max-Age=0/i.test(header)) jar.delete(name);
    else jar.set(name, pair);
  }
  return { headers: response.headers, text };
}

const sessionPath = checks ? "/api/current" : "/api/_unauth/session";
const logoutPath = "/api/_unauth/logout";
async function absent(path, method) {
  // Without a handler, Nuxt can fall through to the page renderer instead of returning 404.
  const response = await fetch(origin + path, { method, headers: { origin } });
  assert.equal(response.headers.get("set-cookie"), null);
  if (response.status !== 404) {
    assert.equal(response.status, 200);
    assert.match(await response.text(), /My account/);
  }
}
async function sessionView(expected) {
  const { headers, text } = await request(sessionPath, 200);
  assert.equal(headers.get("cache-control"), "no-store");
  assert.deepEqual(JSON.parse(text), expected);
}

async function github(link = false) {
  const start = await request(
    link ? "/auth/github?intent=link" : "/auth/github",
    302,
    link ? "POST" : "GET",
  );
  const target = new URL(start.headers.get("location"));
  assert.equal(target.hostname, "github.com");
  assert.equal(target.searchParams.get("client_id"), "github-client");
  assert.equal(target.searchParams.get("redirect_uri"), `${origin}/auth/github`);
  const state = target.searchParams.get("state");
  assert.ok(state);
  const done = await request(`/auth/github?code=mock&state=${encodeURIComponent(state)}`, 302);
  assert.equal(done.headers.get("location"), "/");
  return [...jar.values()].join("; ");
}

try {
  const { listener, middleware } = await import("./.output/server/index.mjs");
  server.on("request", process.argv[2] === "2" ? listener : middleware);
  const initial = await request("/", 200);
  assert.equal(initial.headers.get("cache-control"), "no-store");
  const page = initial.text;
  assert.match(page, /id="session">false::success/);
  assert.match(page, /My account/);
  assert.equal(page.includes("reader draft:read draft:edit"), published);
  if (checks) {
    assert.match(page, /id="global">unknown:unknown/);
    assert.match(page, /id="local">unknown:unknown/);
    assert.match(page, /id="loads">idle:-:-:idle/);
  }
  assert.deepEqual(JSON.parse((await request("/account", 200)).text), { signedIn: false });
  await request("/account?access", 401);
  assert.deepEqual(JSON.parse((await request("/account?public", 200)).text), { signedIn: false });
  await request("/auth/github", 405, "PUT");
  if (process.argv[3] === "catalog") {
    await sessionView({ signedIn: false, owner: "app" });
    await absent(logoutPath, "POST");
  } else {
    if (checks) await absent("/api/_unauth/session", "GET");
    await sessionView({ signedIn: false });
    for (const [path, method, allow] of [
      [sessionPath, "POST", "GET"],
      [logoutPath, "GET", "POST"],
    ]) {
      const { headers } = await request(path, 405, method);
      assert.equal(headers.get("allow"), allow);
      assert.equal(headers.get("cache-control"), "no-store");
    }
  }
  assert.equal(jar.size, 0);
  const first = await github();
  assert.ok(first);
  const signedIn = (await request("/", 200)).text;
  assert.match(
    signedIn,
    process.argv[3] === "catalog"
      ? /id="session">false::success/
      : /id="session">true:Irene:success/,
  );
  assert.doesNotMatch(signedIn, /__Host-unauth/);
  if (checks) {
    assert.match(signedIn, /id="global">true:unknown/);
    assert.match(signedIn, /id="local">false:unknown/);
    assert.match(signedIn, /id="loads">success:visible:-:idle/);
    assert.match(signedIn, /id="source">0</);
    assert.match(signedIn, /id="missing">unknown</);
    const guest = await fetch(origin);
    assert.match(await guest.text(), /id="global">unknown:unknown/);
    const shared = await fetch(origin + "/?shared", { headers: { cookie: first } });
    const shell = await shared.text();
    assert.match(shell, /id="session">::idle/);
    assert.doesNotMatch(shell, /Irene/);
    assert.equal(shared.headers.get("set-cookie"), null);
    const supplied = await fetch(origin + "/?supplied", { headers: { cookie: first } });
    const provided = await supplied.text();
    assert.match(provided, /id="session">true:Irene:success/);
    assert.match(provided, /id="global">unknown:unknown/);
    assert.match(provided, /id="loads">idle:-:-:idle/);
    for (const [action, session, read, path = "/"] of [
      ["personal", "true:Irene:success", "false"],
      ["denied", "true:Irene:success", "true"],
      ["invalid", "true:Irene:success", "true"],
      ["shared", "::idle", "unknown", "/?shared"],
      ["clear", "true:Irene:success", "true", "/?supplied"],
      ["early", "true::success", "unknown"],
      ["omit", "true::success", "unknown"],
      ["guest", "false::success", "unknown"],
    ]) {
      const response = await fetch(origin + path, {
        headers: { "cookie": action === "guest" ? "" : first, "x-action": action },
      });
      assert.equal(response.status, 200, action);
      const html = await response.text();
      assert.doesNotMatch(html, privateValues);
      assert.ok(html.includes(`id="session">${session}<`), action);
      assert.ok(html.includes(`id="global">${read}:unknown<`), action);
      const cookies = response.headers.getSetCookie();
      if (action === "personal") {
        assert.match(html, /id="loads">idle:-:-:idle/);
        assert.equal(response.headers.get("cache-control"), "no-store");
        assert.ok(cookies.length);
        assert.ok(cookies.every((cookie) => cookie.startsWith("__Host-unauth")));
        const next = await fetch(origin + "/account?step", {
          headers: { cookie: cookies.map((cookie) => cookie.split(";")[0]).join("; ") },
        });
        assert.deepEqual(await next.json(), { step: "personal" });
      } else {
        assert.equal(cookies.length, 0, action);
      }
    }
    for (const rotation of ["yes", "fail", "retry"]) {
      const rendered = await fetch(origin, {
        headers: { "cookie": first, "x-rotate": rotation },
      });
      assert.equal(rendered.status, rotation === "fail" ? 503 : 200);
      assert.equal(rendered.headers.get("cache-control"), "no-store");
      const issued = new Map();
      for (const header of rendered.headers.getSetCookie()) {
        const [pair] = header.split(";");
        issued.set(pair.split("=")[0], pair);
      }
      assert.equal(issued.get("theme"), "theme=dark");
      assert.equal(issued.has("unrelated"), false);
      assert.equal(issued.get("__Host-unauth.1"), "__Host-unauth.1=");
      const next = await fetch(origin + "/account?step", {
        headers: { cookie: issued.get("__Host-unauth") },
      });
      assert.deepEqual(await next.json(), { step: "details" });
    }
  }
  const view = await request("/account", 200);
  assert.equal(view.headers.get("cache-control"), "no-store");
  assert.deepEqual(JSON.parse(view.text), { signedIn: true, user: { name: "Irene" } });
  assert.deepEqual(JSON.parse((await request("/account?access", 200)).text), {
    read: true,
    editCovered: false,
  });
  assert.deepEqual(JSON.parse((await request("/account?public", 200)).text), {
    signedIn: true,
    user: { name: "Irene" },
    access: { decisions: [{ permission: "draft:read", allowed: true }] },
  });
  if (process.argv[3] !== "catalog") {
    for (const headers of [
      {},
      { origin: "https://other.invalid" },
      { origin, "sec-fetch-site": "cross-site" },
    ]) {
      const response = await fetch(origin + logoutPath, {
        method: "POST",
        headers: { cookie: first, ...headers },
      });
      assert.equal(response.status, 403);
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert.equal(response.headers.get("set-cookie"), null);
    }
    await sessionView({
      signedIn: true,
      user: { name: "Irene" },
      ...(checks && { access: { decisions: [{ permission: "draft:read", allowed: true }] } }),
    });
    const projection = await request(`${sessionPath}?fail`, checks ? 500 : 200);
    assert.equal(projection.headers.get("cache-control"), "no-store");
    assert.equal([...jar.values()].join("; "), first);
  }
  assert.equal(await github(true), first);
  if (process.argv[3] !== "catalog") {
    const now = Date.now();
    Date.now = () => now + 70_000;
    const renewed = await request("/", 200);
    assert.match(renewed.text, /id="session">true:Irene:success/);
    assert.deepEqual(
      renewed.headers.getSetCookie().map((line) => line.split("=")[0]),
      ["__Host-unauth", "__Host-unauth.1", "__Host-unauth.2"],
    );
    assert.notEqual([...jar.values()].join("; "), first);
    Date.now = () => now + 310_000;
    const expired = await fetch(origin + "/account?access", { headers: { cookie: first } });
    assert.equal(expired.status, 401);
    await request("/account?access", 200);
    const logout = await request(logoutPath, 204, "POST");
    assert.equal(logout.headers.get("cache-control"), "no-store");
    assert.equal(logout.text, "");
    assert.equal(jar.size, 0);
    await sessionView({ signedIn: false });
    await github();
  }
  assert.deepEqual(JSON.parse((await request("/account", 200, "DELETE")).text), {
    signedIn: false,
  });
  await request("/account?access", 401);
  console.log("Nuxt HTTP checks passed");
} finally {
  server.close();
}
