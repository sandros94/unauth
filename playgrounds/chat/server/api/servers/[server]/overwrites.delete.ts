import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { user, doc, statement } = await moderateOverwrite(event);

  removeStatement(doc, statement);
  await writeServer(event, doc);

  const refreshed = holds(doc, user, statement.subject);
  if (refreshed) await refreshGrants(event);

  return { refreshed };
});
