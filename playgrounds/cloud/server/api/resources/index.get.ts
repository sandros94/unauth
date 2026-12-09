import { defineEventHandler } from "nuxt/server";

export default defineEventHandler((event) => {
  event.res.headers.set("cache-control", "no-store");

  return listVisibleResources(event, async (questions) =>
    (await answers(event, questions)).map(({ allowed }) => allowed),
  );
});
