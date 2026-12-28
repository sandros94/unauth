import { defineWebSocketHandler } from "h3";
import { useRuntimeConfig } from "nuxt/server";
import { sessionRead } from "#unauth/server";

export default defineWebSocketHandler({
  async upgrade(request) {
    const { origin } = useRuntimeConfig().unauth;
    if (request.headers.get("origin") !== origin) throw new Response(null, { status: 403 });
    const url = new URL(request.url, origin);
    const headers = new Headers();
    const current = await sessionRead({
      req: new Request(url, { headers: request.headers }),
      url,
      res: { headers },
      context: request.context,
    });
    if (!current) throw new Response("Sign in first", { status: 401 });

    // Only the handshake can deliver a new cookie. Keep the connection's own deadline.
    request.context.name = current.user.name;
    request.context.expiresAt = current.credential.expiresAt;
    return { headers };
  },
  open(peer) {
    const { name } = peer.context;
    if (typeof name === "string") peer.send(`hello ${name}`);
  },
  message(peer, message) {
    const { expiresAt } = peer.context;
    if (typeof expiresAt !== "number" || Date.now() >= expiresAt) {
      peer.close(4401, "Session expired");
      return;
    }
    peer.send(`echo: ${message.text()}`);
  },
});
