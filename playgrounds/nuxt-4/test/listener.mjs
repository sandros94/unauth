import { once } from "node:events";
import { createServer } from "node:http";

export async function startListener(t) {
  process.env.NUXT_APP_SECRET = crypto.randomUUID();
  const server = createServer().listen(0, "127.0.0.1");
  t.after(() => server.close());
  await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;

  process.env.NUXT_UNAUTH_ORIGIN = origin;
  process.env.NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_ID = "test-client";
  process.env.NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_SECRET = "test-secret";
  const { listener } = await import("./.output/server/index.mjs");
  server.on("request", listener);

  function request(path, cookie, method = "GET", body) {
    const headers = { cookie, origin, "content-type": "application/json" };
    const options = { method, headers, body: JSON.stringify(body) };
    return fetch(origin + path, options);
  }

  return { origin, request };
}
