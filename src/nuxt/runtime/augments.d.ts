import type { OpaqueSession, SessionManager } from "unauth/session";
import type { UnauthContext, UnauthSessionData } from "#unauth/types";

declare module "#unauth/types" {
  interface UnauthSessionTypes {
    session: SessionManager<UnauthSessionData, undefined> | OpaqueSession<UnauthSessionData>;
  }
  interface UnauthConfigTypes {
    kind: "jwe" | "opaque" | "external";
    presets: boolean;
    authz: boolean;
    bases: boolean;
  }
  interface UnauthAuthzTypes {
    permission: "post:read" | "post:write";
    preset: "reader" | "writer";
  }
}

declare module "nuxt/schema" {
  interface RuntimeConfig {
    unauth: { origin: string };
  }
  interface RequestEventContext {
    unauth?: UnauthContext;
  }
}
