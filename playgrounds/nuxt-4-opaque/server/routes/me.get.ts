import { createError, defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("Cache-Control", "no-store");
  const key = await sessionKey(event);
  const now = Date.now();
  const current = key
    ? await useDB(event).query.sessions.findFirst({
        where: {
          tokenHash: key,
          version: { isNotNull: true },
          expiresAt: { gt: now },
        },
        columns: { id: true, data: true, expiresAt: true },
        with: {
          user: {
            columns: { createdAt: true },
            with: {
              identities: {
                columns: { provider: true, subject: true, name: true, email: true, linkedAt: true },
                orderBy: { linkedAt: "asc" },
              },
            },
          },
        },
      })
    : undefined;
  if (!current) throw createError({ statusCode: 401, message: "Sign in first" });

  return {
    id: current.id,
    userId: current.data.userId,
    name: current.data.name,
    signedInAt: current.data.signedInAt,
    memberSince: current.user.createdAt,
    identities: current.user.identities,
    expiresAt: current.expiresAt,
  };
});
