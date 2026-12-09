import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const user = await requireUser(event);

  return readHome(user, async (questions) =>
    (await answers(event, questions)).map(({ allowed }) => allowed),
  );
});
