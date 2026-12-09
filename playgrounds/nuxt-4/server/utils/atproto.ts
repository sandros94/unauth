import { useRuntimeConfig } from "nuxt/server";
import { defineAtprotoProvider } from "unauth/n/providers/atproto";

export const atproto = defineAtprotoProvider({
  redirectUri: `${useRuntimeConfig().unauth.origin}/auth/atproto`,
  devOrigins: import.meta.dev ? [useRuntimeConfig().unauth.origin] : undefined,
  clientId: `${useRuntimeConfig().unauth.origin}/oauth-client-metadata.json`,
  clientName: "unauth playground",
  clientUri: useRuntimeConfig().unauth.origin,
});
