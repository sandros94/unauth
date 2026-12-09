import { createError, defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { name, password } = await readFields(event, ["name", "password"]);

  const user = await checkPassword(name, password);
  if (user === undefined) {
    throw createError({
      status: 401,
      statusText: "Unauthorized",
      message: "Wrong name or password.",
    });
  }
  await setUserSession(event, { user });

  return { user };
});
