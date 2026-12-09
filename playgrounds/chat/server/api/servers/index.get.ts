import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const user = await requireUser(event);

  const member = await readMember(event, user.id);
  const docs = await readServers(event, member?.servers ?? []);

  return docs.map(({ id, name }) => ({ id, name }));
});
