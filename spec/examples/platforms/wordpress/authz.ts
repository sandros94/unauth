import type { Catalog } from "unauth/z";
import { canNow } from "../../application/access.ts";
import type { Database } from "../../application/db.ts";
import { forbidden } from "../../application/http.ts";

export const CAPABILITIES = {
  read: "site:read",
  edit_posts: "post:edit",
  edit_others_posts: "others-post:edit",
  edit_published_posts: "published-post:edit",
  edit_private_posts: "private-post:edit",
  delete_posts: "post:delete",
  delete_others_posts: "others-post:delete",
  delete_published_posts: "published-post:delete",
  delete_private_posts: "private-post:delete",
  read_private_posts: "private-post:read",
  publish_posts: "post:publish",
  create_users: "user:create",
  promote_users: "user:promote",
} as const;

export type Capability = (typeof CAPABILITIES)[keyof typeof CAPABILITIES];

export function checkCapabilities(
  db: Database,
  catalog: Catalog,
  subject: string,
  required: [Capability, ...Capability[]],
) {
  const at = Date.now() / 1000;
  if (!required.every((permission) => canNow(db, catalog, { subject, permission, at }))) {
    throw forbidden("Sorry, you are not allowed to do that.");
  }
}
