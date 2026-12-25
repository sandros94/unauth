import { type RequestEvent, createError, getRouterParam } from "nuxt/server";
import { defineCatalog, read, type Rule } from "unauth/z";

const auth = read(
  defineCatalog({
    permissions: ["draft:read", "draft:share"],
    roles: { author: ["draft:read", "draft:share"], reviewer: ["draft:read"] },
    places: { "/": ["draft"] },
  }),
);
const preview = auth.related(["draft:read", "draft:share"]);

interface Draft {
  id: string;
  author: string;
  reviewer: string | null;
  text: string | null;
}

export async function requireDraft(event: RequestEvent) {
  event.res.headers.set("Cache-Control", "no-store");
  const { data } = await requireAuthSession(event);
  const subject = data.userId;
  const id = getRouterParam(event, "id")!;

  // Read the content and the relationships governing it from the same snapshot.
  const db = await useAccountDatabase();
  const { rows } = await db.sql<{ rows: Draft[] }>`
    SELECT id, author, reviewer, CASE WHEN ${event.req.method} = 'GET' THEN text END AS text
    FROM drafts WHERE id = ${id} AND (author = ${subject} OR reviewer = ${subject})`;
  const draft = rows[0];
  if (!draft) throw createError({ statusCode: 404, message: "Draft not available" });

  const target = auth.place({ draft: draft.id });
  const rules: Rule[] = [];
  if (draft.author === subject) {
    rules.push({ subject, kind: "assign", value: "author", place: target.key });
  }
  if (draft.reviewer === subject) {
    rules.push({ subject, kind: "assign", value: "reviewer", place: target.key });
  }

  const [canRead, canShare] = auth.with({ subject, rules }).can(preview, target);
  if (!canRead) throw createError({ statusCode: 404, message: "Draft not available" });
  return { draft, canShare, subject, db };
}
