import type { Authorization } from "unauth/nitro/runtime";

export interface NotebookUser {
  id: string;
  name: string;
}

export interface Notebook {
  workspace: "personal" | "example";
  view: string;
}

export const notebookCatalog = {
  permissions: ["note:read", "note:edit"],
  roles: { writer: ["note:read", "note:edit"], reader: ["note:read"] },
  places: { "/": ["notebook"] },
} as const;

export function openNotebook(
  authz: Authorization<typeof notebookCatalog>,
  user: NotebookUser,
  workspace: Notebook["workspace"],
) {
  const target = authz.place({ notebook: workspace });
  const value = workspace === "personal" ? "writer" : "reader";
  const grants = authz.issue(
    { subject: user.id, rules: [{ subject: user.id, kind: "assign", value, place: target.key }] },
    [{ permissions: notebookCatalog.permissions, target: target.key }],
  );
  return { user, data: { workspace, view: crypto.randomUUID() }, grants };
}
