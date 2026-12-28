import assert from "node:assert/strict";
import { createLocalDatabase } from "../server/db/local.ts";

// Exercise the real network adapter with in-memory stores and no external network access.
export async function simulateServices(origin) {
  const db = await createLocalDatabase();
  const kv = new Map();
  const send = globalThis.fetch;
  const calls = [];
  const state = {
    calls,
    conflict: false,
    fault: "",
    close: async () => {
      globalThis.fetch = send;
      await db.close();
    },
  };
  process.env.FILES_STORAGE = "neon";
  process.env.FILES_DATABASE_URL = "postgresql://test.neon.tech/files";
  process.env.FILES_KV_ACCOUNT = "example";
  process.env.FILES_KV_NAMESPACE = "files";
  process.env.FILES_KV_TOKEN = "fake-token";
  globalThis.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin === origin) return send(input, init);
    assert.equal(init.redirect, "manual");
    assert.equal(init.cache, "no-store");
    if (url.href === "https://test.neon.tech/sql") {
      assert.equal(init.method, "POST");
      assert.equal(init.headers["Neon-Connection-String"], process.env.FILES_DATABASE_URL);
      assert.equal(init.headers["Neon-Array-Mode"], "true");
      const { query, params } = JSON.parse(init.body);
      calls.push("sql");
      if (state.fault === "redirect") return Response.redirect("https://other.invalid");
      if (state.conflict && query.includes("UPDATE revision")) {
        state.conflict = false;
        await db.exec("UPDATE revision SET version=version+1");
      }
      const { rows } = await db.query(query, params);
      return Response.json({ rows: rows.map((row) => Object.values(row)) });
    }
    assert.equal(url.origin, "https://api.cloudflare.com");
    assert.equal(init.headers.Authorization, "Bearer fake-token");
    assert.match(
      url.pathname,
      /^\/client\/v4\/accounts\/example\/storage\/kv\/namespaces\/files\/values\//,
    );
    calls.push(init.method);
    if (state.fault === "redirect") return Response.redirect("https://other.invalid");
    if (init.method === "PUT") {
      assert.equal(url.searchParams.get("expiration_ttl"), "60");
      kv.set(url.pathname, init.body);
      return Response.json({ success: true });
    }
    assert.equal(init.method, "GET");
    if (state.fault === "outage") return new Response(null, { status: 503 });
    const value = kv.get(url.pathname);
    if (!value) return Response.json({ errors: [{ code: 10009 }] }, { status: 404 });
    const entry = JSON.parse(value);
    if (state.fault === "miss") entry.value.current.grants.c = [];
    if (state.fault === "deny") entry.value.current.grants.b = [{ r: {} }];
    return Response.json(entry);
  };
  return state;
}
