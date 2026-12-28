import { useRuntimeConfig } from "nitro/runtime-config";
import { defineAtprotoProvider } from "unauth/n/providers/atproto";

const { origin } = useRuntimeConfig().unauth;
export const atproto = defineAtprotoProvider({
  redirectUri: `${origin}/auth/atproto`,
  devOrigins: import.meta.dev ? [origin] : undefined,
  clientId: `${origin}/oauth-client-metadata.json`,
  clientName: "unauth playground",
  clientUri: origin,
});
