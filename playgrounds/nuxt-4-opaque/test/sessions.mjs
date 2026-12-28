import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

// Only use in-memory Postgres, even if the shell sets a persistent database path.
process.env.NUXT_DB_DATA_DIR = "memory://";
process.env.NUXT_DB_MIGRATIONS = fileURLToPath(new URL("../server/db/migrations", import.meta.url));
process.env.NUXT_APP_SECRET = crypto.randomUUID();
const server = createServer().listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}`;
process.env.NUXT_UNAUTH_ORIGIN = origin;
process.env.NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_ID = "test-client";
process.env.NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_SECRET = "test-secret";
const send = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = input instanceof Request ? input.url : String(input);
  if (url.startsWith(`${origin}/`)) return send(input, init);
  if (url === "https://github.com/login/oauth/access_token")
    return Response.json({ access_token: "test-token", token_type: "Bearer" });
  if (url === "https://api.github.com/user") return Response.json({ id: 42, login: "Irene" });
  throw new Error(`Unexpected request: ${url}`);
};

async function call(path, status, cookie, body) {
  const response = await fetch(origin + path, {
    method: body ? "POST" : "GET",
    headers: {
      origin,
      ...(cookie ? { cookie } : {}),
      ...(body ? { "content-type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await response.text();
  assert.equal(response.status, status, `${path}: ${text}`);
  const set = response.headers.getSetCookie();
  assert.ok(set.length <= 1);
  return { data: JSON.parse(text), cookie: set[0]?.split(";")[0] };
}

try {
  const { middleware } = await import("../.output/server/index.mjs");
  server.on("request", middleware);
  const account = { user: crypto.randomUUID(), password: crypto.randomUUID() };
  await call("/me", 401);
  const guest = await call("/api/session", 200);
  assert.equal(guest.cookie, undefined);
  assert.deepEqual(guest.data, { signedIn: false });
  const first = await call("/register", 200, undefined, account);
  assert.match(first.cookie, /^__Host-unauth=[\w-]{43}$/);
  const profile = await call("/me", 200, first.cookie);
  assert.equal(profile.data.id, first.data.id);
  const view = await fetch(`${origin}/api/session`, { headers: { cookie: first.cookie } });
  assert.equal(view.headers.get("cache-control"), "no-store");
  assert.deepEqual(view.headers.getSetCookie(), []);
  assert.deepEqual(await view.json(), {
    signedIn: true,
    user: {
      userId: first.data.userId,
      identities: [{ provider: "password", subject: account.user, name: null }],
    },
  });
  const page = await fetch(`${origin}/`, { headers: { cookie: first.cookie } });
  assert.equal(page.headers.get("cache-control"), "no-store");
  const html = await page.text();
  assert.ok(html.includes(first.data.userId));
  assert.ok(html.includes("unauth:view"));
  assert.ok(!html.includes(first.data.id));
  assert.ok(!html.includes("linkedAt"));
  assert.ok(!html.includes(first.cookie.split("=")[1]));
  assert.equal(page.headers.getSetCookie().length, 0);
  const start = await fetch(origin + "/auth/github?intent=link", {
    method: "POST",
    redirect: "manual",
    headers: { cookie: first.cookie, origin },
  });
  assert.equal(start.status, 302);
  const target = new URL(start.headers.get("location"));
  assert.equal(target.hostname, "github.com");
  assert.equal(target.searchParams.get("client_id"), "test-client");
  assert.equal(target.searchParams.get("redirect_uri"), `${origin}/auth/github`);
  const [flow] = start.headers.getSetCookie();
  assert.match(flow, /^__Host-unauth-flow=/);
  assert.equal(profile.cookie, undefined);
  const refused = await call("/unlink", 409, first.cookie, {
    provider: "password",
    subject: account.user,
  });
  assert.equal(refused.cookie, undefined);
  await call("/me", 200, first.cookie);
  const second = await call("/login", 200, undefined, account);
  assert.notEqual(first.data.id, second.data.id);
  assert.equal(second.data.userId, first.data.userId);
  const list = await call("/sessions", 200, first.cookie);
  assert.equal(list.data.sessions.length, 2);
  assert.ok(list.data.sessions.every((row) => !("tokenHash" in row)));
  const callback = new URL("/auth/github", origin);
  callback.searchParams.set("code", "mock");
  callback.searchParams.set("state", target.searchParams.get("state"));
  const linked = await fetch(callback, {
    redirect: "manual",
    headers: { cookie: `${first.cookie}; ${flow.split(";")[0]}` },
  });
  assert.equal(linked.status, 302);
  const rotated = linked.headers
    .getSetCookie()
    .find((value) => value.startsWith("__Host-unauth="))
    ?.split(";")[0];
  assert.ok(rotated && rotated !== first.cookie);
  await call("/me", 401, first.cookie);
  assert.deepEqual((await call("/api/session", 200, first.cookie)).data, { signedIn: false });
  const current = await call("/me", 200, rotated);
  assert.equal(current.data.id, first.data.id);
  assert.deepEqual(
    current.data.identities.map((entry) => entry.provider),
    ["password", "github"],
  );
  const unlinked = await call("/unlink", 200, rotated, { provider: "github", subject: "42" });
  assert.ok(unlinked.cookie && unlinked.cookie !== rotated);
  await call("/me", 401, rotated);
  for (const headers of [
    {},
    { origin: "https://other.invalid" },
    { origin, "sec-fetch-site": "cross-site" },
  ]) {
    const response = await fetch(origin + "/logout", {
      method: "POST",
      headers: { cookie: unlinked.cookie, ...headers },
    });
    assert.equal(response.status, 403);
    assert.equal(response.headers.get("set-cookie"), null);
    assert.equal(response.headers.get("cache-control"), "no-store");
  }
  await call("/me", 200, unlinked.cookie);
  assert.equal((await call("/logout", 200, unlinked.cookie, {})).cookie, "__Host-unauth=");
  await call("/me", 401, unlinked.cookie);
  const third = await call("/login", 200, second.cookie, account);
  await call("/me", 401, second.cookie);
  assert.equal((await call("/delete", 200, third.cookie, {})).cookie, "__Host-unauth=");
  await call("/me", 401, third.cookie);
  await call("/login", 401, undefined, account);
  console.log("Opaque session HTTP checks passed");
} finally {
  globalThis.fetch = send;
  await new Promise((resolve) => server.close(resolve));
}
