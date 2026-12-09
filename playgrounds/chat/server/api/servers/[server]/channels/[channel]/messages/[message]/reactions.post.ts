import { defineEventHandler, getRouterParam, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const channel = await openChannel(event, "reaction:add", { fresh: true });
  const body: { emoji?: unknown } | undefined = await readBody(event);

  const emoji = REACTIONS.find((known) => known === body?.emoji);
  if (emoji === undefined) throw badRequest(`A reaction is one of ${REACTIONS.join(" ")}.`);
  const id = getRouterParam(event, "message");
  const message = channel.messages.find((held) => held.id === id);
  if (message === undefined) throw notFound();

  const by = (message.reactions[emoji] ??= []);
  if (!by.includes(channel.user.id)) by.push(channel.user.id);
  await writeChannel(event, channel.doc);

  return message;
});
