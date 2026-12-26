import { defineWebSocketHandler, HTTPError } from "nitro";
import { sessionRequire } from "#unauth/server";

export default defineWebSocketHandler(async (event) => {
  if (event.req.headers.get("origin") !== event.url.origin) throw new HTTPError({ status: 403 });
  const { user, credential } = await sessionRequire(event);

  // The handshake can roll the cookie. Later messages use only this connection's snapshot.
  return {
    upgrade() {
      return { headers: event.res.headers };
    },
    open(peer) {
      peer.send(`hello ${user.name}`);
    },
    message(peer, message) {
      if (Date.now() >= credential.expiresAt) {
        peer.close(4401, "Session expired");
        return;
      }
      peer.send(`echo: ${message.text()}`);
    },
  };
});
