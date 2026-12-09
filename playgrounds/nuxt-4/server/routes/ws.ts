import { defineWebSocketHandler } from "nitro";
import type { User } from "#unauth/types";

export default defineWebSocketHandler({
  async upgrade(request) {
    const headers = new Headers();
    const session = await useUnauthSession({
      headers: request.headers,
      context: request.context,
      res: { headers },
    });
    if (!session.id) throw new Response("Sign in first", { status: 401 });

    return { headers, context: { user: session.data.user, expiresAt: session.expiresAt } };
  },

  open(peer) {
    const { user } = signedIn(peer);
    peer.send(`hello ${user.name ?? user.id}`);
  },

  message(peer, message) {
    const { expiresAt } = signedIn(peer);
    if (expiresAt < Date.now()) {
      peer.close(4401, "Session expired");
      return;
    }

    peer.send(`echo: ${message.text()}`);
  },

  close(peer, details) {
    const { user } = signedIn(peer);
    console.log(`[ws] ${user.name ?? user.id} left (${details.code ?? "no code"})`);
  },
});

function signedIn(peer: { context: Record<string, unknown> }): { user: User; expiresAt: number } {
  const { user, expiresAt } = peer.context;
  if (!isUser(user) || typeof expiresAt !== "number") {
    throw new Error("The socket was opened without a signed-in session.");
  }

  return { user, expiresAt };
}

function isUser(value: unknown): value is User {
  if (typeof value !== "object" || value === null || !("id" in value)) return false;

  return (
    typeof value.id === "string" &&
    (!("name" in value) || value.name === undefined || typeof value.name === "string")
  );
}
