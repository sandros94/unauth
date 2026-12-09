import type { Question } from "unauth/z";
import type { Permission } from "#unauth/types";
import type { Item, ItemKind } from "#shared/types/files";

export const actions: Record<ItemKind, readonly Permission[]> = {
  drive: ["file:write", "file:share", "folder:create", "drive:manage"],
  folder: ["file:write", "file:share", "folder:create"],
  file: ["file:comment", "file:write", "file:share"],
};

export const platformActions: readonly Permission[] = [
  "billing:read",
  "member:manage",
  "drive:create",
];

export function toActionQuestions(items: readonly Item[]): Question<Permission>[] {
  return items.flatMap(({ kind, place }) =>
    actions[kind].map((permission) => ({ permission, place })),
  );
}

export function toItemPath(item: Item): string {
  return item.kind === "file" ? `/files/${item.id}` : `/folders/${item.id}`;
}
