import { type RequestEvent, getRouterParam } from "nuxt/server";
import type { Permission, User } from "#unauth/server";
import type { Item } from "#shared/types/files";

export interface OpenedFile extends Item {
  parent: string | null;
  content: string;
  comments: { id: number; author: string; text: string; at: number }[];
}

export async function openFile(
  event: RequestEvent,
  permission: Permission,
): Promise<{ user: User; file: OpenedFile }> {
  const user = await requireUser(event);
  const id = getRouterParam(event, "id") ?? "";

  const [row] = await sql<FileRow>(
    `SELECT i.id, i.kind, i.name, i.place, i.parent_id AS parent, i.content,
       COALESCE((SELECT json_agg(json_build_object('id', c.id, 'author', p.name, 'text', c.text, 'at', c.at) ORDER BY c.id)
         FROM comments c JOIN people p ON p.id = c.author WHERE c.item_id = i.id), '[]') AS comments
     FROM items i WHERE i.id = $1 AND i.kind = 'file'`,
    [id],
  );
  if (row === undefined) throw notFound("No such file.");

  await authorize(event, { permission, place: row.place });

  return {
    user,
    file: {
      ...toItem(row),
      parent: row.parent,
      content: row.content,
      comments: row.comments.map((comment) => ({ ...comment, at: Number(comment.at) })),
    },
  };
}

interface FileRow extends Item {
  parent: string | null;
  content: string;
  comments: { id: number; author: string; text: string; at: number | string }[];
}
