import assert from "node:assert/strict";
import { once } from "node:events";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { middleware } from "./.output/server/index.mjs";

const server = createServer(middleware);
server.listen(0, "127.0.0.1");
await once(server, "listening");
const url = `http://127.0.0.1:${server.address().port}/account`;
try {
  const login = await fetch(url, { method: "POST" });
  const opaque = process.env.TEST_CARRIER === "opaque";
  if (process.env.TEST_CARRIER === "requests") {
    assert.equal(login.status, 200);
    assert.deepEqual(await login.json(), {
      initial: [true, false],
      disabled: [false, false],
      missing: true,
      denied: false,
      withoutGrants: [false, false],
      switched: true,
      restored: [true, false],
      explicit: [true, false],
    });
    assert.equal((await fetch(url)).status, 401);
    assert.equal((await fetch(url, { method: "DELETE" })).status, 401);
  } else if (process.env.TEST_CARRIER === "authz") {
    assert.equal(login.status, 200);
    assert.deepEqual(await login.json(), [true, false]);
    assert.equal(login.headers.get("set-cookie"), null);
  } else if (process.env.TEST_CARRIER === "external") {
    assert.equal(login.status, 200);
    assert.deepEqual(await login.json(), { id: "irene", methods: ["create", "read", "require"] });
    assert.equal(login.headers.get("set-cookie"), null);
    const guest = await fetch(url);
    assert.equal(guest.status, 401);
    assert.equal(guest.headers.get("set-cookie"), null);
  } else if (!opaque && !process.env.NITRO_UNAUTH_SECRET) {
    assert.equal(login.status, 500);
    assert.equal(login.headers.get("set-cookie"), null);
  } else {
    const denied = await fetch(`${url}?protected`);
    assert.equal(denied.status, 401);
    assert.equal(denied.headers.get("set-cookie"), null);
    const signedIn = { signedIn: true, user: { name: "Irene" } };
    assert.equal(login.status, 200);
    assert.deepEqual(await login.json(), signedIn);
    const cookie = login.headers.get("set-cookie").split(";")[0];
    const headers = { cookie };
    assert.deepEqual(await (await fetch(`${url}?protected`, { headers })).json(), signedIn);
    if (!opaque && existsSync("previous")) {
      const previous = await fetch(url, { headers: { cookie: readFileSync("previous", "utf8") } });
      assert.deepEqual(
        await previous.json(),
        process.env.TEST_RESTART === "same" ? signedIn : { signedIn: false },
      );
    }
    writeFileSync("previous", cookie);
    const logout = await fetch(url, { headers, method: "DELETE" });
    assert.deepEqual(await logout.json(), { signedIn: false });
    assert.match(logout.headers.get("set-cookie"), /^__Host-unauth=;/);
    assert.deepEqual(
      await (await fetch(url, { headers })).json(),
      opaque ? { signedIn: false } : signedIn,
    );
  }
  console.log("consumer passed");
} finally {
  server.close();
}
