import { createError, defineHandler, readBody } from "nuxt/server";

import { useBlog } from "../../utils/blog";

export default defineHandler(async (event) => {
  const { name, password } = (await readBody<{ name?: unknown; password?: unknown }>(event)) ?? {};
  if (typeof name !== "string" || !name || typeof password !== "string" || !password) {
    throw createError({ status: 400, message: "Enter your name and password." });
  }

  const { db, dummyHash } = await useBlog();
  const person = db.prepare("SELECT id, password_hash FROM people WHERE name = ?").get(name) as
    | { id: string; password_hash: string }
    | undefined;
  if (!(await verifyPassword(person?.password_hash ?? dummyHash, password)) || !person) {
    throw createError({ status: 401, message: "Check your name and password." });
  }

  await replaceUserSession(event, { user: { id: person.id, name } });

  return { ok: true };
});
