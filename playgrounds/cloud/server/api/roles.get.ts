import { defineHandler } from "nuxt/server";
import { withPolicy } from "../utils/access";

export default defineHandler((event) =>
  withPolicy(event, ({ assertAccess, roles }) => {
    assertAccess("role:manage", "/");
    return Object.entries(roles).map(([name, entries]) => ({ name, entries }));
  }),
);
