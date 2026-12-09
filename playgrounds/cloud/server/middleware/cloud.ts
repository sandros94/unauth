import { defineEventHandler } from "nuxt/server";

export default defineEventHandler((event) => {
  event.context.cloud = {
    resources: () =>
      listVisibleResources(
        event,
        async (questions) => (await event.context.unauth?.answers(questions)) ?? [],
      ),
  };
});
