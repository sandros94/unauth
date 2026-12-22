import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { draft, canShare } = await requireDraft(event);
  return { text: draft.text, canShare };
});
