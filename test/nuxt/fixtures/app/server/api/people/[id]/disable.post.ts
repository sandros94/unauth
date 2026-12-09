import { createError, defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "user:manage" }, { fresh: true });

  const person = findPerson(getRouterParam(event, "id") ?? "");
  if (person === undefined) throw createError({ status: 404, message: "No such person" });
  person.disabled = true;

  return { disabled: true };
});
