import { defineUnauthConfig } from "unauth/nuxt/config";

export default defineUnauthConfig<{ name: string }>()({
  session: {
    maxAge: "8h",
    public({ user }) {
      return { name: user.name };
    },
  },
});
