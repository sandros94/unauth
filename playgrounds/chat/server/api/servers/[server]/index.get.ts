import { defineEventHandler } from "nuxt/server";
import type { ServerView } from "#shared/types/chat";

export default defineEventHandler(async (event): Promise<ServerView> => {
  await requireUser(event);
  const doc = await requireServer(event, idParam(event, "server"));

  const decisions = await answers(
    event,
    doc.channels.map(({ place }) => ({ permission: "channel:view", place })),
  );
  const channels = doc.channels.filter((_, index) => decisions[index]?.allowed);
  if (channels.length === 0) throw notFound();
  const shown = new Set(channels.map(({ category }) => category));

  return {
    id: doc.id,
    name: doc.name,
    place: doc.place,
    categories: doc.categories
      .filter(({ id }) => shown.has(id))
      .map(({ id, name }) => ({ id, name })),
    channels: channels.map(({ id, name, category, place, threads }) => ({
      id,
      name,
      ...(category === undefined ? {} : { category }),
      place,
      threads: threads.map((thread) => ({ id: thread.id, name: thread.name, place: thread.place })),
    })),
  };
});
