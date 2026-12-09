import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const channel = await openChannel(event, "message:send", { fresh: true });

  return appendMessage(event, channel);
});
