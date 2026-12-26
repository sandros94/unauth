import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";

const server = createServer();
server.listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}`;
process.env.NITRO_UNAUTH_ORIGIN = origin;
const missing = process.argv.includes("--missing-github");
const external = process.argv.includes("--external");
const sessionName = external ? "owner" : "__Host-unauth";
process.env.NITRO_UNAUTH_PROVIDERS_GITHUB_CLIENT_ID = missing ? "" : "github-client";
process.env.NITRO_UNAUTH_PROVIDERS_GITHUB_CLIENT_SECRET = missing ? "" : "private-secret";
const jar = new Map();
async function request(path, method = "GET") {
  const cookie = [...jar.values()].join("; ");
  const response = await fetch(new URL(path, origin), {
    method,
    headers: { cookie, origin },
    redirect: "manual",
  });
  for (const entry of response.headers.getSetCookie()) {
    const pair = entry.split(";")[0];
    const name = pair.split("=")[0];
    if (/Max-Age=0/i.test(entry)) jar.delete(name);
    else jar.set(name, pair);
  }
  return response;
}
async function complete(name, intent) {
  const path = `/auth/${name}`;
  const start = await request(intent ? `${path}?intent=${intent}` : path, intent ? "POST" : "GET");
  assert.equal(start.status, 302);
  const target = new URL(start.headers.get("location"));
  assert.equal(target.hostname, name === "github" ? "github.com" : "company.test");
  assert.equal(target.searchParams.get("client_id"), `${name}-client`);
  assert.equal(target.searchParams.get("redirect_uri"), origin + path);
  const state = target.searchParams.get("state");
  assert.ok(state);
  const done = await request(`${path}?code=mock&state=${encodeURIComponent(state)}`);
  assert.equal(done.status, 302);
  assert.equal(done.headers.get("location"), "/");
  const issued = done.headers.getSetCookie().filter((value) => value.startsWith(`${sessionName}=`));
  assert.equal(issued.length, intent === "link" ? 0 : 1);
  return jar.get(sessionName);
}
try {
  const { middleware } = await import("./.output/server/index.mjs");
  server.on("request", middleware);
  if (external) {
    const first = await complete("github");
    assert.ok(first);
    assert.deepEqual(await (await request("/account")).json(), {
      name: "Irene",
      tenant: true,
      read: true,
    });
    assert.notEqual(await complete("github", "reauthenticate"), first);
    assert.deepEqual(await (await request("/account")).json(), {
      name: "Irene",
      tenant: false,
      read: null,
    });
    assert.deepEqual([...jar.keys()], ["owner"]);
    jar.set("owner", first);
    assert.equal((await request("/account")).status, 401);
  } else if (missing) {
    assert.deepEqual(await (await request("/account")).json(), { signedIn: false });
    const unavailable = await request("/auth/github");
    assert.equal(unavailable.status, 500);
    assert.doesNotMatch(await unavailable.text(), /client\.id|ERR_UNAUTH_CONFIG_INVALID/);
    assert.equal(jar.size, 0);
    assert.ok(await complete("company"));
  } else {
    assert.equal((await request("/auth/github", "PUT")).status, 405);
    const first = await complete("github");
    assert.ok(first);
    assert.deepEqual(await (await request("/account")).json(), {
      signedIn: true,
      user: { name: "Irene" },
    });
    const access = async () => (await request("/account?access")).json();
    const allowed = { snapshot: true, read: true, adminCovered: false };
    assert.deepEqual(await access(), allowed);
    assert.equal(await complete("company", "link"), first);
    assert.deepEqual(await access(), allowed);
    assert.notEqual(await complete("github", "reauthenticate"), first);
    assert.deepEqual(await access(), { snapshot: false });
    await complete("company");
    assert.deepEqual(await access(), { snapshot: true, read: false, adminCovered: false });
    assert.deepEqual(await (await request("/account")).json(), {
      signedIn: true,
      user: { name: "Nina" },
    });
  }
  console.log("provider consumer passed");
} finally {
  server.close();
}
