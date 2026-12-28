export const catalog = {
  permissions: [
    "profile:read",
    "file:read",
    "file:comment",
    "file:write",
    "file:share",
    "folder:create",
    "drive:create",
    "drive:manage",
    "member:manage",
    "billing:read",
  ],
  implies: {
    "file:share": ["file:write"],
    "file:write": ["file:comment"],
    "file:comment": ["file:read"],
  },
  roles: {
    "viewer": ["file:read"],
    "commenter": ["file:comment"],
    "editor": ["file:write", "folder:create"],
    "manager": ["editor", "file:share", "drive:manage"],
    "org-admin": ["member:manage", "drive:create", "billing:read"],
    "billing": ["billing:read"],
  },
  places: {
    "/": ["org"],
    "org": ["area", "drive"],
    "drive": ["folder", "file"],
    "folder": ["folder", "file"],
  },
} as const;
export const ADMIN = "/org=acme/area=admin";
export const ADMIN_ACTIONS = ["member:manage", "billing:read", "drive:create"] as const;
export const ROLES = ["billing", "org-admin"] as const;
export const SHARES = ["viewer", "commenter", "editor", "manager"] as const;
