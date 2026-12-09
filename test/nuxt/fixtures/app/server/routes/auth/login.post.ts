import { createError, defineEventHandler, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const body: { name?: unknown } | undefined = await readBody(event);
  const name = typeof body?.name === "string" ? body.name : "";

  const person = findPerson(name);
  if (person === undefined || person.disabled) {
    throw createError({ status: 401, message: "Unknown or disabled account" });
  }

  const user = { id: name };
  await setUserSession(event, user);

  return { user };
});
