import { createError, defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const key = await sessionKey(event);
  const now = Date.now();
  const current = key
    ? await useDB(event).query.sessions.findFirst({
        where: {
          tokenHash: key,
          OR: [{ expiresAt: { gt: now } }, { expiresAt: { isNull: true } }],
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
              statements: {
                columns: { value: true },
                where: {
                  kind: "assign",
                  place: "/",
                  OR: [
                    { expiresAt: { gt: Math.floor(now / 1000) } },
                    { expiresAt: { isNull: true } },
                  ],
                },
              },
            },
          },
        },
      })
    : undefined;
  if (!current) throw createError({ status: 401, message: "Sign in first." });

  return {
    session: current.id,
    id: current.data.user.id,
    name: current.data.user.name,
    signedInAt: current.data.signedInAt,
    memberSince: current.user.createdAt,
    identities: current.user.identities,
    roles: current.user.statements.map(({ value }) => value),
    expiresAt: current.expiresAt,
  };
});
