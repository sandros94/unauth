import { type RequestEvent, readBody } from "nuxt/server";
import type { Permission, User } from "#unauth/server";
import type { Message } from "#shared/types/chat";

export interface OpenChannel {
  user: User;
  doc: ChannelDoc;
  messages: Message[];
}

export async function openChannel(
  event: RequestEvent,
  permission: Permission,
  options?: { thread?: boolean; fresh?: boolean },
): Promise<OpenChannel> {
  const user = await requireUser(event);
  const server = idParam(event, "server");
  const doc = await readChannel(event, server, idParam(event, "channel"));
  const thread = options?.thread ? doc.threads[idParam(event, "thread")] : undefined;
  if (options?.thread && thread === undefined) throw notFound();
  await authorize(
    event,
    { permission, place: thread?.place ?? doc.place },
    { fresh: options?.fresh === true },
  );
  return { user, doc, messages: thread?.messages ?? doc.messages };
}

export async function appendMessage(event: RequestEvent, channel: OpenChannel): Promise<Message> {
  const body: { text?: unknown } | undefined = await readBody(event);
  const text = typeof body?.text === "string" ? body.text.trim() : "";
  if (text === "" || text.length > 2000) throw badRequest("A message holds 1 to 2000 characters.");
  const message: Message = {
    id: crypto.randomUUID(),
    author: channel.user.id,
    name: channel.user.name,
    text,
    at: Date.now(),
    reactions: {},
  };
  channel.messages.push(message);
  channel.messages.splice(0, Math.max(0, channel.messages.length - KEPT));
  await writeChannel(event, channel.doc);
  return message;
}

const KEPT = 200;
