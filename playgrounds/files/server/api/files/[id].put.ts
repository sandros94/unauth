import { defineEventHandler, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { file } = await openFile(event, "file:write");
  const body: { content?: unknown } | undefined = await readBody(event);
  const content = typeof body?.content === "string" ? body.content : "";
  if (content.length > 20_000) throw unprocessable("A file holds at most 20000 characters.");

  await sql("UPDATE items SET content = $1 WHERE id = $2", [content, file.id]);

  return { id: file.id, content };
});
