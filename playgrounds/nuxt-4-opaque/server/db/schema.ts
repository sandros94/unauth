import { bigint, index, jsonb, pgTable, primaryKey, serial, text } from "drizzle-orm/pg-core";
import type { SessionData } from "#shared/types/session";

export const users = pgTable("users", {
  id: text().primaryKey(),
  role: text().notNull().default("reader"),
  createdAt: bigint("created_at", { mode: "number" }).notNull(),
});

export const identities = pgTable(
  "identities",
  {
    provider: text().notNull(),
    subject: text().notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => users.id),
    name: text(),
    email: text(),
    linkedAt: bigint("linked_at", { mode: "number" }).notNull(),
  },
  (table) => [primaryKey({ columns: [table.provider, table.subject] })],
);

export const credentials = pgTable("credentials", {
  userId: text("user_id")
    .primaryKey()
    .references(() => users.id),
  passwordHash: text("password_hash").notNull(),
  updatedAt: bigint("updated_at", { mode: "number" }).notNull(),
});

export const sessions = pgTable(
  "sessions",
  {
    tokenHash: text("token_hash").primaryKey(),
    id: text().notNull().unique(),
    userId: text("user_id")
      .notNull()
      .references(() => users.id),
    data: jsonb().$type<SessionData>().notNull(),
    createdAt: bigint("created_at", { mode: "number" }).notNull(),
    updatedAt: bigint("updated_at", { mode: "number" }).notNull(),
    expiresAt: bigint("expires_at", { mode: "number" }),
    // Rows from the old format have no version and cannot authenticate.
    version: bigint("version", { mode: "number" }),
    absoluteExpiresAt: bigint("absolute_expires_at", { mode: "number" }),
    idleExpiresAt: bigint("idle_expires_at", { mode: "number" }),
    issuedAt: bigint("issued_at", { mode: "number" }),
    tokenExpiresAt: bigint("token_expires_at", { mode: "number" }),
  },
  (table) => [index("sessions_user_id").on(table.userId)],
);

export const blogRoles = pgTable("blog_roles", {
  name: text().primaryKey(),
  entries: text().array().notNull(),
});

export const posts = pgTable("blog_posts", {
  id: serial().primaryKey(),
  author: text().references(() => users.id, { onDelete: "set null" }),
  title: text().notNull(),
  status: text().$type<"draft" | "published">().notNull().default("draft"),
});
