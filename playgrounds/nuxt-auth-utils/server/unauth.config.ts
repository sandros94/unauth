import { defineUnauthConfig } from "unauth/nuxt/config";

export default defineUnauthConfig({
  authz: {
    catalog: {
      permissions: ["post:read", "post:draft", "post:publish", "user:list", "user:manage"],
      roles: {
        reader: ["post:read"],
        author: ["reader", "post:draft"],
        editor: ["author", "post:publish"],
        admin: ["*"],
      },
    },
  },
});
