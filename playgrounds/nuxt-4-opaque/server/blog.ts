import type { CatalogData } from "unauth/z";

export const BLOG = {
  permissions: ["post:read", "post:draft", "post:publish", "user:list", "user:manage"],
  roles: {
    reader: ["post:read"],
    author: ["reader", "post:draft"],
    editor: ["author", "post:publish"],
    admin: ["*"],
  },
  places: false,
} as const satisfies CatalogData;

export const MAX_CUSTOM_ROLES = 32;
export const MAX_ROLE_ENTRIES = 16;
