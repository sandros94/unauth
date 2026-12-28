import type { RequestEvent } from "nuxt/server";
import {
  defineConfig,
  type DefineConfig,
  type ServerFor as HostServer,
} from "../nitro/_internal/definition.ts";
export type { PublicDecision } from "../_internal/decisions.ts";
export type { PublicAccess } from "../nitro/runtime/public.ts";
export type { AccountSignIn, IndependentSignIn } from "../nitro/providers.ts";
export type {
  AuthzConfig,
  Disclosure,
  ExternalConfig,
  ManagedConfigBuilder,
  ManagedServer,
  PublicSession,
  UnauthConfig,
} from "../nitro/_internal/definition.ts";

/** Define the application's sign-in, session and authorization capabilities in `server/unauth.config.ts`. */
export const defineUnauthConfig: DefineConfig<RequestEvent> = defineConfig;
/** The named and namespaced utilities generated for the application's configuration. */
export type ServerFor<C> = HostServer<RequestEvent, C>;
