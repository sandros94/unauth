import { defineCatalog } from "unauth/z";

export const catalog = defineCatalog({
  permissions: ["post:read", "post:draft", "post:publish", "access:manage"],
  places: false,
});
