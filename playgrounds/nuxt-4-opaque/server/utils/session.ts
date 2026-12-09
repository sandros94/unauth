import type { RequestEvent } from "nuxt/server";
import { and, eq, gt, isNull, or } from "drizzle-orm";
import type { OpaqueSessionRecord, OpaqueSessionStore, WebSessionEvent } from "unauth/session";
import { hashOpaqueToken } from "unauth/token";
import type { UnauthSessionData } from "#unauth/types";
import { sessions } from "../db/schema";

export async function sessionKey(event: RequestEvent): Promise<string | undefined> {
  const { token } = await useUnauthSession(event);
  return token === undefined ? undefined : hashOpaqueToken(token);
}

export async function revokeSessions(event: RequestEvent, userId: string): Promise<void> {
  await useDB(event).delete(sessions).where(eq(sessions.userId, userId));
}

export function drizzleSessionStore(
  event?: WebSessionEvent,
): OpaqueSessionStore<UnauthSessionData> {
  const handle = useDB(event && "context" in event ? event : undefined);
  const live = (tokenHash: string) =>
    and(
      eq(sessions.tokenHash, tokenHash),
      or(isNull(sessions.expiresAt), gt(sessions.expiresAt, Date.now())),
    );
  return {
    find: async (token) => {
      const row = await handle.query.sessions.findFirst({
        where: { tokenHash: await hashOpaqueToken(token) },
        columns: { id: true, createdAt: true, updatedAt: true, expiresAt: true, data: true },
      });
      return row ? { ...row, expiresAt: row.expiresAt ?? undefined } : null;
    },
    save: async (token, record) => {
      const row = rowOf(record);
      await handle
        .insert(sessions)
        .values({ tokenHash: await hashOpaqueToken(token), ...row })
        .onConflictDoUpdate({ target: sessions.tokenHash, set: row });
    },
    update: async (token, record) => {
      const written = await handle
        .update(sessions)
        .set(rowOf(record))
        .where(live(await hashOpaqueToken(token)))
        .returning({ id: sessions.id });
      return written.length > 0;
    },
    touch: async (token, times) => {
      const moved = await handle
        .update(sessions)
        .set({ updatedAt: times.updatedAt, expiresAt: times.expiresAt ?? null })
        .where(live(await hashOpaqueToken(token)))
        .returning({ id: sessions.id });
      return moved.length > 0;
    },
    rekey: async (from, to, record) => {
      const moved = await handle
        .update(sessions)
        .set({ tokenHash: await hashOpaqueToken(to), ...rowOf(record) })
        .where(live(await hashOpaqueToken(from)))
        .returning({ id: sessions.id });
      return moved.length > 0;
    },
    delete: async (token) => {
      await handle.delete(sessions).where(eq(sessions.tokenHash, await hashOpaqueToken(token)));
    },
  };
}

function rowOf(record: OpaqueSessionRecord<UnauthSessionData>) {
  return {
    id: record.id,
    userId: record.data.user.id,
    data: record.data,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    expiresAt: record.expiresAt ?? null,
  };
}
