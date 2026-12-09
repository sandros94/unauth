import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { messages } = await openChannel(event, "message:read");

  return messages;
});
