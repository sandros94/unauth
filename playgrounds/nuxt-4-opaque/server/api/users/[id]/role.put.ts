import { eq } from "drizzle-orm";
import { createError, defineEventHandler, getRouterParam, readBody } from "nuxt/server";
import { BLOG } from "../../../blog";
import { users } from "../../../db/schema";

export default defineEventHandler(async (event) => {
  assertBlogRequest(event);
  const id = getRouterParam(event, "id")!;
  const body: { role?: unknown } | undefined = await readBody(event);
  const role = body?.role;
  if (typeof role !== "string" || !isBlogRoleName(role))
    throw createError({ status: 422, message: "Choose a role from the list." });

  return withBlogWrite(event, "user:manage", async (tx) => {
    if (
      !Object.hasOwn(BLOG.roles, role) &&
      !(await tx.query.blogRoles.findFirst({
        where: { name: role },
        columns: { name: true },
      }))
    )
      throw createError({ status: 422, message: "Choose a role from the list." });

    const [user] = await tx
      .update(users)
      .set({ role })
      .where(eq(users.id, id))
      .returning({ id: users.id, role: users.role });
    if (!user) throw createError({ status: 404, message: "This account no longer exists." });

    return user;
  });
});
