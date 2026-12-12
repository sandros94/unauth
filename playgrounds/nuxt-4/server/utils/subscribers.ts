import { ask } from "unauth/z";
import { catalog } from "#unauth/catalog";

interface Subscriber {
  send: (message: string) => unknown;
  close: (code?: number, reason?: string) => unknown;
}

const subscribers = new Map<Subscriber, { userId: string; expiresAt: number }>();

export function addSubscriber(peer: Subscriber, session: { userId: string; expiresAt: number }) {
  subscribers.set(peer, session);
}

export function removeSubscriber(peer: Subscriber) {
  subscribers.delete(peer);
}

export async function announcePublished(post: Post, options: { except: string }): Promise<void> {
  const now = Date.now();
  const listening: [Subscriber, string][] = [];
  for (const [peer, { userId, expiresAt }] of subscribers) {
    if (expiresAt < now) {
      peer.close(4401, "Session expired");
      subscribers.delete(peer);
    } else if (userId !== options.except) {
      listening.push([peer, userId]);
    }
  }

  if (listening.length === 0) return;
  const statements = await statementsOfEach([...new Set(listening.map(([, userId]) => userId))], {
    at: now / 1000,
  });

  const readers = new Set(
    [...statements]
      .filter(([subject, held]) => {
        const read = { subject, statements: held };
        return ask(catalog, read, { permission: "post:read" }, { now: () => now }).allowed;
      })
      .map(([subject]) => subject),
  );
  const notice: PostNotice = { published: { id: post.id, title: post.title } };
  const message = JSON.stringify(notice);
  for (const [peer, userId] of listening) {
    if (readers.has(userId)) peer.send(message);
  }
}
