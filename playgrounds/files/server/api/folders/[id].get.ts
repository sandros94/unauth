import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const user = await requireUser(event);

  return readFolder(user, getRouterParam(event, "id") ?? "", async (questions) =>
    (await answers(event, questions)).map(({ allowed }) => allowed),
  );
});
