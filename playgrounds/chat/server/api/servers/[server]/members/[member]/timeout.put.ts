import { defineEventHandler, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { user, doc } = await moderate(event, "member:timeout");
  const id = memberParam(event, doc, user);
  const body: { seconds?: unknown } | undefined = await readBody(event);

  const seconds = body?.seconds;
  if (typeof seconds !== "number" || !Number.isInteger(seconds) || seconds < 1 || seconds > MAX)
    throw badRequest(`A timeout lasts 1 to ${MAX} whole seconds.`);
  const expiresAt = Math.floor(Date.now() / 1000) + seconds;
  for (const value of SILENCED)
    placeStatement(doc, { kind: "deny", subject: id, value, place: doc.place, expiresAt });
  await writeServer(event, doc);

  return { expiresAt };
});

const MAX = 28 * 24 * 3600;

const SILENCED = ["message:send", "thread:send", "reaction:add"];
