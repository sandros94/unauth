import { createError, defineEventHandler, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const body: { user?: unknown; password?: unknown } | undefined = await readBody(event);

  if (
    typeof body?.user !== "string" ||
    body.user === "" ||
    typeof body.password !== "string" ||
    body.password === ""
  )
    throw createError({ status: 400, message: "Enter a username and a password." });

  const account = await verifyPassword(event, body.user, body.password);
  if (account === undefined)
    throw createError({ status: 401, message: "Wrong username or password." });

  const user = { id: account.id, name: body.user };
  await setUserSession(event, user);

  return { user };
});
