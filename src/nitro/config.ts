import type { H3Event } from "nitro";
import {
  defineConfig,
  type DefineConfig,
  type ServerFor as HostServer,
} from "./_internal/definition.ts";
export type { PublicDecision } from "../_internal/decisions.ts";
export type { PublicAccess } from "./runtime/public.ts";
export type { AccountSignIn, IndependentSignIn } from "./providers.ts";
export type {
  AuthzConfig,
  Disclosure,
  ExternalConfig,
  ManagedConfigBuilder,
  ManagedServer,
  PublicSession,
  UnauthConfig,
} from "./_internal/definition.ts";

/** Define the application's sign-in, session and authorization capabilities in `server/unauth.config.ts`. */
export const defineUnauthConfig: DefineConfig<H3Event> = defineConfig;
/** The named and namespaced utilities generated for the application's configuration. */
export type ServerFor<C> = HostServer<H3Event, C>;
