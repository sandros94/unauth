import type { DatabaseSync } from "node:sqlite";

import { createError, getCookie, useRuntimeConfig } from "nuxt/server";
import type { RequestEvent } from "nuxt/server";
import type { PublicDecision } from "unauth/nuxt/config";

import type { User } from "#auth-utils";
import type { catalog } from "#unauth/catalog";
import { authz } from "#unauth/server";

import { inTransaction, useBlog } from "./blog";

type Permission = (typeof catalog.permissions)[number];

interface BlogAccess {
  db: DatabaseSync;
  user: User;
  role: string;
  answer: (permission: Permission) => PublicDecision<Permission>;
}

export async function withBlogAccess<T extends Record<string, unknown>>(
  event: RequestEvent,
  required: Permission,
  work: (access: BlogAccess) => T,
) {
  // Reading a missing cookie through nuxt-auth-utils would issue an empty session.
  if (!getCookie(event, useRuntimeConfig().session.name ?? USER_SESSION_COOKIE_NAME)) {
    throw createError({ status: 401, message: "Sign in to open the blog." });
  }

  const { user } = await requireUserSession(event);
  const { db } = await useBlog();
  const mode = event.req.method === "GET" ? "read" : "write";

  return inTransaction(db, mode, () => {
    const subject = user.id;
    const role = db.prepare("SELECT role FROM statements WHERE subject = ?").get(subject)?.role;
    if (typeof role !== "string")
      throw createError({ status: 403, message: "No blog role assigned." });

    const access = authz.with({ subject, rules: [{ kind: "assign", subject, value: role }] });
    if (!access.can(required))
      throw createError({ status: 403, message: "Your role doesn't allow this action." });

    return work({
      db,
      user,
      role,
      answer: (permission) => ({ permission, allowed: access.can(permission) }),
    });
  });
}
