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
  return jar.get("__Host-unauth");
}

try {
  const { listener, middleware } = await import("./.output/server/index.mjs");
  server.on("request", process.argv[2] === "2" ? listener : middleware);
  const page = (await request("/", 200)).text;
  assert.match(page, /My account/);
  assert.equal(page.includes("reader draft:read draft:edit"), published);
  if (checks) {
    assert.match(page, /id="global">unknown:unknown/);
    assert.match(page, /id="local">unknown:unknown/);
  }
  assert.deepEqual(JSON.parse((await request("/account", 200)).text), { signedIn: false });
  await request("/account?access", 401);
  assert.deepEqual(JSON.parse((await request("/account?public", 200)).text), { signedIn: false });
  await request("/auth/github", 405, "PUT");
  assert.equal(jar.size, 0);
  const first = await github();
  assert.ok(first);
  if (checks) {
    const signedIn = (await request("/", 200)).text;
    assert.match(signedIn, /id="global">true:unknown/);
    assert.match(signedIn, /id="local">false:unknown/);
    assert.match(signedIn, /id="source">0</);
    assert.match(signedIn, /id="missing">unknown</);
    const guest = await fetch(origin);
    assert.match(await guest.text(), /id="global">unknown:unknown/);
    assert.doesNotMatch(signedIn, /__Host-unauth/);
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
  assert.equal(await github(true), first);
  assert.deepEqual(JSON.parse((await request("/account", 200, "DELETE")).text), {
    signedIn: false,
  });
  await request("/account?access", 401);
  console.log("Nuxt HTTP checks passed");
} finally {
  server.close();
}
