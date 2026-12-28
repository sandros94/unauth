import { defineHandler } from "nuxt/server";

import { sessionRequire } from "#unauth/server";

export default defineHandler(async (event) => {
  privateResponse(event);
  const body = await readCommand(event);
  const { user } = await sessionRequire(event);
  const actor = requireGuild(event, user.id);
  const room = requireRoom(event, actor.guild);
  const { target } = room;
  if (body.action !== "send" && body.action !== "react") throw invalidCommand();

  const action = body.action === "react" ? "reaction:add" : sendPermission(room.parent);
  if (room.parent) assertCurrent(actor, actor.guild.rooms.get(room.parent)!.target, READ_ROOM);
  assertCurrent(actor, target, [...READ_ROOM, action]);
  const messages = conversations.get(target.key)!;

  if (body.action === "react") {
    const reaction = REACTIONS.find((value) => value === body.reaction);
    if (!reaction) throw invalidCommand();
    const message = messages.find(({ id }) => id === body.id);
    if (!message) throw unavailable();
    const members = message.reactions.get(reaction) ?? new Set<string>();
    message.reactions.set(reaction, members.add(user.id));

    return { id: message.id };
  }

  if (typeof body.text !== "string" || !body.text.trim() || body.text.length > 1000)
    throw invalidCommand();
  const id = crypto.randomUUID();
  messages.push({ id, author: user.id, text: body.text.trim(), reactions: new Map() });
  if (messages.length > 50) messages.shift();

  return { id };
});
