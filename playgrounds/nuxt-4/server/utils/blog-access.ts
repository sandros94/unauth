import { createError, getQuery } from "nuxt/server";
import type { RequestEvent } from "nuxt/server";

import { authz, sessionRequire } from "#unauth/server";

const PAGE_SIZE = 20;

export async function requireBlogRead(event: RequestEvent, permission: "post:read" | "user:list") {
  event.res.headers.set("Cache-Control", "no-store");
  const { user, grants } = await sessionRequire(event);
  const subject = user.id;
  const access = grants && authz.with({ subject, grants });
  const decision = access?.could(permission);
  if (!access || !decision?.allowed || !decision.by) {
    throw createError({ status: 403, message: "Refresh your blog access." });
  }

  const page = getQuery(event).page ?? "1";
  if (typeof page !== "string" || !/^[1-9]\d{0,6}$/.test(page)) {
    throw createError({ status: 400, message: "Choose a valid page." });
  }

  // Each account holds exactly one root assignment. Match it in the private data query.
  return {
    subject,
    role: decision.by.value,
    access,
    size: PAGE_SIZE,
    offset: (Number(page) - 1) * PAGE_SIZE,
  };
}

export async function requireBlogUser(event: RequestEvent) {
  event.res.headers.set("Cache-Control", "no-store");
  const origin = event.req.headers.get("origin");
  const site = event.req.headers.get("sec-fetch-site");
  if (origin !== event.url.origin || (site !== null && site !== "same-origin")) {
    throw createError({ status: 403, message: "Use the blog on this site." });
  }

  return (await sessionRequire(event)).user.id;
}

export async function requireBlogWrite(
  event: RequestEvent,
  permission: "post:draft" | "post:publish" | "user:manage",
) {
  const subject = await requireBlogUser(event);
  const evidence = await readBlogEvidence(subject);
  if (!authz.with(evidence).can(permission)) {
    throw createError({ status: 403, message: "Your current role doesn't allow this change." });
  }

  // The write must compare this same assignment in case it changes after the check.
  return { subject, role: evidence.rules[0].value };
}
