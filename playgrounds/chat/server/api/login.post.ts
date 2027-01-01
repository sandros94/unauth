import { createError, defineHandler } from "nuxt/server";
import { hash, verify } from "argon2";

import { sessionCreate, sessionRead } from "#unauth/server";

// All public demo accounts share the same practice password.
let passwordHash: Promise<string> | undefined;

export default defineHandler(async (event) => {
  privateResponse(event);
  const { name, password } = await readCommand(event);
  if (typeof password !== "string" || password.length > 128) throw invalidCommand();
  if (await sessionRead(event)) throw createError({ status: 409, message: "Sign out first." });

  const valid = await verify(await (passwordHash ??= hash("pw")), password);
  const id = PEOPLE.find((person) => person === name);
  if (!valid || !id) throw createError({ status: 401, message: "Check the account and password." });
  await sessionCreate(event, { user: { id } });

  return { id };
});
