import type { ResolvedAuthz } from "./authz.ts";
import type { ResolvedConfig } from "./config.ts";
import type { ResolvedRoutes } from "./options.ts";
import type { ResolvedSession } from "./session.ts";
import type { ResolvedPreset } from "./sign-in.ts";

/** `#build/unauth/routes.mjs`, for the app: where the module's routes are mounted. */
export function routesModule(routes: ResolvedRoutes): string {
  return `export const routes = Object.freeze(${JSON.stringify(routes)});\n`;
}

/** The declaration written beside `#build/unauth/routes.mjs`. */
export function routesDeclaration(): string {
  return "export declare const routes: { readonly api: string; readonly signIn: string };\n";
}

/**
 * `#unauth/catalog`, server only: the catalog the build checked and packed, unpacked with
 * `unauth/z`, `null` without one, and the clock tolerance and the effective maximum age every read
 * of the session's grants is given.
 */
export function catalogModule(authz: ResolvedAuthz | false): string {
  if (authz === false) {
    return [
      "export const catalog = null;",
      "export const clockTolerance = 0;",
      "export const maxAge = undefined;",
      "",
    ].join("\n");
  }
  return unpacked(authz);
}

/**
 * `#build/unauth/catalog.mjs`, for the browser reader of `client.grants` only: the same catalog, the
 * clock tolerance and the effective maximum age its reads are given. Exports nothing without
 * `client.grants`, where nothing imports it.
 */
export function browserCatalogModule(authz: ResolvedAuthz | false): string {
  if (authz === false || authz.grants === false || !authz.grants.client) return "export {};\n";
  return unpacked(authz);
}

/** The declaration written beside `#build/unauth/catalog.mjs`. */
export function browserCatalogDeclaration(): string {
  return `import type { Catalog } from "unauth/z";
import type { Permission, Preset } from "#unauth/types";

export declare const catalog: Catalog<Permission, Preset>;
export declare const clockTolerance: number;
export declare const maxAge: number | undefined;
`;
}

/**
 * `#unauth/config`, server only: the session's settings, the authorization's, whether a preset
 * sign-in is mounted, and the default export of `context.file`, the application's
 * `server/unauth.config.ts`, an empty object without one.
 */
export function configModule(config: ResolvedConfig, context: { file?: string }): string {
  const { session, authz, providers } = config;
  const settings = authz === false ? false : { grants: authz.grants };
  return [
    context.file === undefined
      ? "export const config = {};"
      : `export { default as config } from ${JSON.stringify(context.file)};`,
    `export const session = ${JSON.stringify(session)};`,
    `export const authz = ${JSON.stringify(settings)};`,
    `export const presets = ${Object.keys(providers).length > 0};`,
    "",
  ].join("\n");
}

/** `#unauth/session`, server only: `useUnauthSession`, which the declaration types for the configured kind. */
export function sessionModule(context: { user: string }): string {
  return `export { useUnauthSession } from ${JSON.stringify(context.user)};\n`;
}

/** The sign-in route of `preset`, server only: the one place its `unauth/n/providers` file is imported. */
export function presetModule(preset: ResolvedPreset, context: { runtime: string }): string {
  return [
    `import { ${preset.handler} } from ${JSON.stringify(`unauth/n/providers/${preset.name}`)};`,
    `import { presetRoute } from ${JSON.stringify(context.runtime)};`,
    `export default presetRoute(${preset.handler}, ${JSON.stringify({ key: preset.key, keys: preset.keys, options: preset.options })});`,
    "",
  ].join("\n");
}

/** The declarations of the server-only modules, the session typed for the configured kind. */
export function serverDeclarations(authz: ResolvedAuthz | false): string {
  const catalog =
    authz === false
      ? "export const catalog: null;"
      : 'import type { Catalog } from "unauth/z";\n  export const catalog: Catalog<Permission, Preset>;';
  return `declare module "#unauth/config" {
  import type { ExpiresIn } from "unauth/session";
  import type { GrantsPart } from "unauth/z";
  /** The default export of \`server/unauth.config.ts\`, an empty object without one. */
  export const config: unknown;
  /** Whether \`signIn.providers\` mount a sign-in route. */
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

declare module "#unauth/catalog" {
  import type { Permission, Preset } from "#unauth/types";
  ${catalog}
  export const clockTolerance: number;
  export const maxAge: number | undefined;
}

declare module "#unauth/session" {
  import type { WebSessionEvent } from "unauth/session";
  import type { UnauthSession } from "#unauth/types";
  /**
   * The library's session object for this request, for what \`setUserSession\`, \`clearUserSession\`
   * and \`rotateUserSession\` don't cover: the \`SessionManager\` of a \`jwe\` session, the
   * \`OpaqueSession\` of an opaque one. It takes any event a session reads, a WebSocket upgrade's
   * included. Its own \`update()\` and \`rotate()\` write what you give them and leave the grants as
   * they are.
   */
  export function useUnauthSession(event: WebSessionEvent): Promise<UnauthSession>;
}
`;
}

/**
 * The types that follow the settings: the session object's kind, the functions
 * `server/unauth.config.ts` must give and may give, the permissions and presets of the catalog,
 * and `event.context.unauth`.
 */
export function augmentations(config: ResolvedConfig): string {
  const { session, authz, providers } = config;
  const bases = authz !== false && authz.grants !== false && authz.grants.bases === undefined;
  return `import type { OpaqueSession, SessionManager } from "unauth/session";
import type { UnauthContext, UnauthSessionData } from "#unauth/types";

declare module "#unauth/types" {
  interface UnauthSessionTypes {
    session: ${sessionType(session)};
  }
  interface UnauthConfigTypes {
    kind: ${JSON.stringify(session === false ? "external" : session.kind)};
    presets: ${Object.keys(providers).length > 0};
    authz: ${authz !== false};
    bases: ${bases};
  }${authzTypes(authz)}
}

declare module "nuxt/schema" {
  interface RequestEventContext {
    unauth?: UnauthContext;
  }
}

export {};
`;
}

function unpacked(authz: ResolvedAuthz): string {
  return [
    'import { unpackCatalog } from "unauth/z";',
    `export const catalog = unpackCatalog(${JSON.stringify(authz.packed)});`,
    `export const clockTolerance = ${authz.clockTolerance};`,
    `export const maxAge = ${authz.maxAge ?? "undefined"};`,
    "",
  ].join("\n");
}

function sessionType(session: ResolvedSession | false): string {
  if (session === false) return "never";
  if (session.kind === "opaque") return "OpaqueSession<UnauthSessionData>";
  const maxAge = session.maxAge === undefined ? "undefined" : JSON.stringify(session.maxAge);
  return `SessionManager<UnauthSessionData, ${maxAge}>`;
}

function authzTypes(authz: ResolvedAuthz | false): string {
  if (authz === false) return "";
  const { permissions, presets = {} } = authz.data;
  return `
  interface UnauthAuthzTypes {
    permission: ${union(permissions)};
    preset: ${union(Object.keys(presets))};
  }`;
}

function union(names: readonly string[]): string {
  return names.length === 0 ? "never" : names.map((name) => JSON.stringify(name)).join(" | ");
}
