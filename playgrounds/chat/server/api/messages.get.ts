import { defineHandler } from "nuxt/server";

import { sessionRequire } from "#unauth/server";

export default defineHandler(async (event) => {
  privateResponse(event);
  const { user } = await sessionRequire(event);
  const actor = requireGuild(event, user.id);
  const room = requireRoom(event, actor.guild);
  if (!canReadRoom(actor, room)) throw unavailable();

  return conversations.get(room.target.key)!.map(({ id, author, text, reactions }) => ({
    id,
    author,
    text,
    reactions: Object.fromEntries(
      [...reactions].map(([reaction, members]) => [reaction, members.size]),
    ),
  }));
});
