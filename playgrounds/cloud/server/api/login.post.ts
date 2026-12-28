import { createError, defineHandler } from "nuxt/server";
import { sessionCreate } from "#unauth/server";
import { PEOPLE } from "#shared/people";
import { readForm, requireText } from "../utils/http";

export default defineHandler(async (event) => {
  const fields = await readForm(event);
  const name = requireText(fields.name);
  // Public demo accounts share a deliberately public password.
  if (fields.password !== "pw" || !PEOPLE.includes(name))
    throw createError({ status: 401, message: "Check the demo name and password." });

  await sessionCreate(event, { user: { name } });
  return { name };
});
