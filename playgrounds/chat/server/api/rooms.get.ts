import { defineHandler, getQuery } from "nuxt/server";

import { sessionRequire } from "#unauth/server";

export default defineHandler(async (event) => {
  privateResponse(event);
  const { user } = await sessionRequire(event);
  const servers = [...(memberships.get(user.id) ?? [])];
  const { server, room } = getQuery(event);
  if (server === undefined)
    return { servers, server: null, place: null, access: null, rooms: [], selected: null };

  const actor = requireGuild(event, user.id);
  const { guild } = actor;
  const rooms = [...guild.rooms.values()]
    .filter((entry) => canReadRoom(actor, entry))
    .map(({ id, category, parent }) => ({ id, category, parent }));
  const selected = typeof room === "string" && guild.rooms.get(room);
  if (room !== undefined && !rooms.some(({ id }) => id === room)) throw unavailable();

  return {
    servers,
    server: guild.id,
    place: guild.target.key,
    access: getAccess(actor),
    rooms,
    selected: selected
      ? {
          id: selected.id,
          parent: selected.parent,
          place: selected.target.key,
          access: getAccess(actor, selected),
        }
      : undefined,
  };
});
