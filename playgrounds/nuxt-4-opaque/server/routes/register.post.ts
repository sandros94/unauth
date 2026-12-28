import { createError, defineEventHandler, readBody } from "nuxt/server";

import { sessionCreate } from "#unauth/server";

export default defineEventHandler(async (event) => {
  const body: { user?: unknown; password?: unknown } | undefined = await readBody(event);

  if (
    typeof body?.user !== "string" ||
    body.user === "" ||
    typeof body.password !== "string" ||
    body.password === ""
  )
    throw createError({ statusCode: 400, message: "user and password required" });

  const user = await registerPassword(event, body.user, body.password);

  return sessionCreate(event, { user });
});
