declare module "#build/unauth/routes.mjs" {
  export const routes: { readonly api: string; readonly signIn: string };
}

declare module "#build/unauth/catalog.mjs" {
  import type { Catalog } from "unauth/z";
  import type { Permission, Preset } from "#unauth/types";
  export const catalog: Catalog<Permission, Preset>;
  export const clockTolerance: number;
  export const maxAge: number | undefined;
}

declare module "#unauth/catalog" {
  import type { Catalog } from "unauth/z";
  import type { Permission, Preset } from "#unauth/types";
  export const catalog: Catalog<Permission, Preset> | null;
  export const clockTolerance: number;
  export const maxAge: number | undefined;
}

declare module "#unauth/config" {
  import type { ExpiresIn } from "unauth/session";
  import type { GrantsPart } from "unauth/z";
  /** The default export of `server/unauth.config.ts`, an empty object without one. */
  export const config: unknown;
  /** Whether `signIn.providers` mount a sign-in route. */
  export const presets: boolean;
  export const session:
    | { kind: "jwe"; name: string; maxAge?: ExpiresIn; rolling?: ExpiresIn }
    | { kind: "opaque"; name: string; maxAge?: ExpiresIn; idle?: ExpiresIn }
    | false;
  export const authz:
    | {
        grants: false | { bases?: string[]; omit: GrantsPart[]; client: boolean };
      }
    | false;
}

declare module "#unauth/session" {
  import type { WebSessionEvent } from "unauth/session";
  import type { UnauthSession } from "#unauth/types";
  export function useUnauthSession(event: WebSessionEvent): Promise<UnauthSession>;
}
