import { defineEventHandler, createError } from "nuxt/server";

import { session } from "#unauth/server";

export default defineEventHandler(async (event) => {
  await session.require(event);
  await session.clear(event);

  throw createError({
    statusCode: 401,
    message: "Session cleared; this response should drop the cookie",
  });
});
