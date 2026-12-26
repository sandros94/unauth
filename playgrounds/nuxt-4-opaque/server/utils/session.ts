import { type RequestEvent, createError } from "nuxt/server";
import { and, eq, gt, sql } from "drizzle-orm";
import {
  type OpaqueSession,
  type OpaqueSessionExpected,
  type OpaqueSessionRecord,
  type OpaqueSessionStore,
  defineOpaqueSession,
} from "unauth/session";
import { hashOpaqueToken } from "unauth/token";
import type { SessionData } from "#shared/types/session";
import { sessions } from "../db/schema";

interface SessionEvent {
  req: Request;
  res: { headers: Headers };
  context: Record<string, unknown>;
  request: RequestEvent;
}

const definition = defineOpaqueSession<SessionData, SessionEvent>({
  store: (event) => drizzleSessionStore(event?.request),
  maxAge: "30D",
  inactivity: "7D",
});

export function useAuthSession(event: RequestEvent): OpaqueSession<SessionData> {
  const { sessionResponse } = event.context;
  const { req, res, context } = event;
  return definition.use({
    req,
    res: sessionResponse ?? res,
    context: sessionResponse?.context ?? context,
    request: event,
  });
}

export async function requireAuthSession(event: RequestEvent): Promise<SessionData> {
  const { data } = await useAuthSession(event).record;
  if (!data) throw createError({ statusCode: 401, message: "Sign in first" });
  return data;
}

export async function sessionKey(event: RequestEvent): Promise<string | undefined> {
  const { token } = useAuthSession(event);
  return token === undefined ? undefined : hashOpaqueToken(token);
}

export async function revokeSessions(event: RequestEvent, userId: string): Promise<void> {
  await useDB(event).delete(sessions).where(eq(sessions.userId, userId));
}

/** This application accepts exactly one credential per session. All changes target one row. */
export function drizzleSessionStore(event?: RequestEvent): OpaqueSessionStore<SessionData> {
  const handle = useDB(event);
  const live = (tokenHash: string, expected: OpaqueSessionExpected) =>
    and(
      eq(sessions.tokenHash, tokenHash),
      eq(sessions.id, expected.id),
      eq(sessions.version, expected.version),
      gt(sessions.expiresAt, sql`extract(epoch from clock_timestamp()) * 1000`),
    );
  const values = (record: OpaqueSessionRecord<SessionData>) => ({
    id: record.id,
    userId: record.data.userId,
    data: record.data,
    version: record.version,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    absoluteExpiresAt: record.absoluteExpiresAt ?? null,
    idleExpiresAt: record.idleExpiresAt ?? null,
    issuedAt: record.credential.issuedAt,
    tokenExpiresAt: record.credential.expiresAt ?? null,
    expiresAt: record.expiresAt ?? null,
  });
  const write = async (
    token: string,
    record: OpaqueSessionRecord<SessionData>,
    expected: OpaqueSessionExpected,
    next?: string,
  ) => {
    const rows = await handle
      .update(sessions)
      .set({
        ...values(record),
        tokenHash: next === undefined ? undefined : await hashOpaqueToken(next),
      })
      .where(live(await hashOpaqueToken(token), expected))
      .returning({ id: sessions.id });
    return rows.length > 0;
  };
  return {
    find: async (token) => {
      const row = await handle.query.sessions.findFirst({
        where: { tokenHash: await hashOpaqueToken(token) },
        columns: { tokenHash: false, userId: false },
      });
      if (
        !row ||
        row.version === null ||
        row.issuedAt === null ||
        row.expiresAt === null ||
        row.absoluteExpiresAt === null ||
        row.idleExpiresAt === null ||
        row.tokenExpiresAt === null
      )
        return null;
      return {
        id: row.id,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
        version: row.version,
        credential: { issuedAt: row.issuedAt, expiresAt: row.tokenExpiresAt },
        expiresAt: row.expiresAt,
        absoluteExpiresAt: row.absoluteExpiresAt,
        idleExpiresAt: row.idleExpiresAt,
        data: row.data,
      };
    },
    save: async (token, record) => {
      await handle
        .insert(sessions)
        .values({ tokenHash: await hashOpaqueToken(token), ...values(record) });
    },
    touch: async (token, times, expected) => {
      const moved = await handle
        .update(sessions)
        .set({
          ...times,
          idleExpiresAt: times.idleExpiresAt ?? null,
          expiresAt: times.expiresAt ?? null,
        })
        .where(live(await hashOpaqueToken(token), expected))
        .returning({ id: sessions.id });
      return moved.length > 0;
    },
    update: write,
    rekey: (from, to, record, expected) => write(from, record, expected, to),
    replace: (from, to, record, expected) => write(from, record, expected, to),
    end: async (token, expected) => {
      const ended = await handle
        .delete(sessions)
        .where(live(await hashOpaqueToken(token), expected))
        .returning({ id: sessions.id });
      return ended.length > 0;
    },
    delete: async (token) => {
      await handle.delete(sessions).where(eq(sessions.tokenHash, await hashOpaqueToken(token)));
    },
  };
}
