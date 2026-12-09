import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const channel = await openChannel(event, "thread:send", { thread: true, fresh: true });

  return appendMessage(event, channel);
});
