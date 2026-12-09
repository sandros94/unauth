import { defineEventHandler } from "nuxt/server";

export default defineEventHandler((event) => {
  const readable: Readable = async (questions) =>
    (await event.context.unauth?.answers(questions)) ?? [];

  event.context.files = {
    home: async () => readHome(await requireUser(event), readable),
    folder: async (id) => readFolder(await requireUser(event), id, readable),
  };
});
