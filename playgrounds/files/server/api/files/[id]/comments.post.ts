import { defineEventHandler, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { user, file } = await openFile(event, "file:comment");
  const body: { text?: unknown } | undefined = await readBody(event);
  const text = typeof body?.text === "string" ? body.text.trim() : "";
  if (text === "" || text.length > 2000)
    throw unprocessable("A comment holds 1 to 2000 characters.");

  const at = Date.now();
  const [comment] = await sql<{ id: number }>(
    "INSERT INTO comments (item_id, author, text, at) VALUES ($1, $2, $3, $4) RETURNING id",
    [file.id, user.id, text, at],
  );
  if (comment === undefined) throw new Error("INSERT ... RETURNING returned no row.");

  return { id: comment.id, author: user.name, text, at };
});
