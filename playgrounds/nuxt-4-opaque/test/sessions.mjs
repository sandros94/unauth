import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

// Only use in-memory Postgres, even if the shell sets a persistent database path.
process.env.NUXT_DB_DATA_DIR = "memory://";
process.env.NUXT_DB_MIGRATIONS = fileURLToPath(new URL("../server/db/migrations", import.meta.url));
process.env.NUXT_APP_SECRET = crypto.randomUUID();
const { middleware } = await import("../.output/server/index.mjs");
const server = createServer(middleware).listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}`;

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
  const account = { user: crypto.randomUUID(), password: crypto.randomUUID() };
  await call("/me", 401);
  const first = await call("/register", 200, undefined, account);
  assert.match(first.cookie, /^__Host-unauth=[\w-]{43}$/);
  const profile = await call("/me", 200, first.cookie);
  assert.equal(profile.data.id, first.data.id);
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
  assert.equal((await call("/logout", 200, first.cookie, {})).cookie, "__Host-unauth=");
  await call("/me", 401, first.cookie);
  const third = await call("/login", 200, second.cookie, account);
  await call("/me", 401, second.cookie);
  assert.equal((await call("/delete", 200, third.cookie, {})).cookie, "__Host-unauth=");
  await call("/me", 401, third.cookie);
  await call("/login", 401, undefined, account);
  console.log("Opaque session HTTP checks passed");
} finally {
  await new Promise((resolve) => server.close(resolve));
}
