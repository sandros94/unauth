import type { RequestEvent } from "nuxt/server";

/** Check the presented credential and load the account in one query. */
export async function currentProfile(event: RequestEvent) {
  event.res.headers.set("Cache-Control", "no-store");
  if ("errHeaders" in event.res && event.res.errHeaders instanceof Headers)
    event.res.errHeaders.set("Cache-Control", "no-store");

  const key = await sessionKey(event);
  if (!key) return undefined;

  return useDB(event).query.sessions.findFirst({
    where: {
      tokenHash: key,
      version: { isNotNull: true },
      expiresAt: { gt: Date.now() },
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
  });
}
