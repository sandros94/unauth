import { and, eq, gt, isNotNull, sql } from "drizzle-orm";
import { createError, type RequestEvent } from "nuxt/server";
import { defineCatalog, read } from "unauth/z";

import { authz } from "#unauth/server";

import { BLOG, MAX_CUSTOM_ROLES } from "../blog";
import { blogRoles, sessions, users } from "../db/schema";
import { sessionKey } from "./session";

type Permission = (typeof BLOG.permissions)[number];

export function assertBlogRequest(event: RequestEvent) {
  event.res.headers.set("Cache-Control", "no-store");
  if ("errHeaders" in event.res && event.res.errHeaders instanceof Headers)
    event.res.errHeaders.set("Cache-Control", "no-store");

  if (event.req.method === "GET" || event.req.method === "HEAD") return;
  const site = event.req.headers.get("sec-fetch-site");
  if (
    event.req.headers.get("origin") !== event.url.origin ||
    (site !== null && site !== "same-origin")
  )
    throw createError({ status: 403, message: "Make changes from this site." });
  assertBodySize(event, 2048);
}

/** PGlite serializes transactions on this connection. Roll back if the session expired during the write. */
export function withBlogWrite<T>(
  event: RequestEvent,
  permission: Permission,
  change: (tx: Transaction, subject: string) => Promise<T>,
) {
  return withTransaction(event, async (tx) => {
    const { subject, expiresAt } = await requireBlogAccess(event, permission);
    const result = await change(tx, subject);
    if (expiresAt <= Date.now()) throw createError({ status: 401, message: "Sign in again." });

    return result;
  });
}

export async function requireBlogAccess(event: RequestEvent, permission?: Permission) {
  const key = await sessionKey(event);
  if (!key) throw createError({ status: 401, message: "Sign in first." });

  const [actor] = await useDB(event)
    .select({
      subject: users.id,
      expiresAt: sessions.expiresAt,
      role: users.role,
      // UNION visits a role once even when several paths reference it. Include subtracted roles too.
      definitions: sql<Record<string, string[]> | null>`(
        WITH RECURSIVE reached(name, entries) AS (
          SELECT name, entries FROM ${blogRoles} WHERE name = ${users.role}
          UNION
          SELECT role.name, role.entries FROM reached
          CROSS JOIN LATERAL unnest(reached.entries) AS entry
          JOIN ${blogRoles} AS role ON role.name = ltrim(entry, '-')
        )
        SELECT jsonb_object_agg(name, entries)
        FROM (SELECT name, entries FROM reached LIMIT ${MAX_CUSTOM_ROLES + 1}) AS bounded
      )`,
    })
    .from(sessions)
    .innerJoin(users, eq(users.id, sessions.userId))
    .where(
      and(
        eq(sessions.tokenHash, key),
        isNotNull(sessions.version),
        gt(sessions.expiresAt, sql`extract(epoch from clock_timestamp()) * 1000`),
      ),
    );
  if (!actor?.expiresAt) throw createError({ status: 401, message: "Sign in first." });

  const { subject, role, definitions } = actor;
  if (!Object.hasOwn(BLOG.roles, role) && (!definitions || !Object.hasOwn(definitions, role)))
    throw new Error("Missing blog role definition.");

  const reader = definitions ? read(defineBlogCatalog(definitions)) : authz;
  const { can } = reader.with({ subject, rules: [{ kind: "assign", subject, value: role }] });
  if (permission && !can(permission))
    throw createError({ status: 403, message: "Your role doesn't allow this action." });

  return { subject, can, expiresAt: actor.expiresAt };
}

export function defineBlogCatalog(definitions: Record<string, string[]>) {
  const names = Object.keys(definitions);
  if (names.length > MAX_CUSTOM_ROLES || names.some((name) => Object.hasOwn(BLOG.roles, name)))
    throw new Error("Invalid stored blog roles.");

  return defineCatalog({ ...BLOG, roles: { ...BLOG.roles, ...definitions } });
}

export async function readBlogRoles(handle: Db) {
  const roles = await handle.query.blogRoles.findMany({
    columns: { name: true, entries: true },
    orderBy: { name: "asc" },
    limit: MAX_CUSTOM_ROLES + 1,
  });
  if (roles.length > MAX_CUSTOM_ROLES) throw new Error("Too many stored blog roles.");

  return roles;
}

export function isBlogRoleName(value: string) {
  return /^[a-z][a-z0-9-]{0,31}$/.test(value);
}
