import type { WebRequestEvent } from "../n/request-event.ts";
import type { Provider, ProvenIdentity } from "../n/flow/types.ts";
import type { StartFlowOptions } from "../n/flow/start-flow.ts";
import type { CatalogData } from "../z/types.ts";
import type { Authorization } from "./runtime/authorization.ts";
import type { SessionContents } from "./runtime/session.ts";

import type { defineGitHubProvider } from "../n/providers/github.ts";
import type { defineGoogleProvider } from "../n/providers/google.ts";
import type { defineDiscordProvider } from "../n/providers/discord.ts";
import type { defineFacebookProvider } from "../n/providers/facebook.ts";
import type { defineGitLabProvider } from "../n/providers/gitlab.ts";
import type { defineLinkedInProvider } from "../n/providers/linkedin.ts";
import type { defineMicrosoftProvider } from "../n/providers/microsoft.ts";
import type { defineNetlifyProvider } from "../n/providers/netlify.ts";
import type { defineTwitchProvider } from "../n/providers/twitch.ts";

/** Presets with a client ID and a client secret supplied at deployment. */
interface Presets {
  github: typeof defineGitHubProvider;
  google: typeof defineGoogleProvider;
  discord: typeof defineDiscordProvider;
  facebook: typeof defineFacebookProvider;
  gitlab: typeof defineGitLabProvider;
  linkedin: typeof defineLinkedInProvider;
  microsoft: typeof defineMicrosoftProvider;
  netlify: typeof defineNetlifyProvider;
  twitch: typeof defineTwitchProvider;
}

export const presetFactories: { [K in keyof Presets]: string } = {
  github: "defineGitHubProvider",
  google: "defineGoogleProvider",
  discord: "defineDiscordProvider",
  facebook: "defineFacebookProvider",
  gitlab: "defineGitLabProvider",
  linkedin: "defineLinkedInProvider",
  microsoft: "defineMicrosoftProvider",
  netlify: "defineNetlifyProvider",
  twitch: "defineTwitchProvider",
};

type Preset<K extends keyof Presets> =
  | true
  | (Omit<Parameters<Presets[K]>[0], "clientId" | "clientSecret" | "id"> & {
      kind?: never;
      id?: never;
      clientId?: never;
      clientSecret?: never;
    });
type Source<P> = P extends Provider<infer Value> ? Value : never;
type Profile<K, V> = K extends keyof Presets ? Source<ReturnType<Presets[K]>> : Source<V>;
type Checked<P> = { [K in keyof P]: K extends keyof Presets ? Preset<K> : Provider<unknown> };

/** Narrow the proven profile by the provider key, not by inspecting its fields. */
export type Identity<P> = {
  [K in keyof P & string]: ProvenIdentity<Profile<K, P[K]>> & { provider: K };
}[keyof P & string];

interface SignIn<P> {
  providers: P & Checked<P>;
  /** Trusted application origin. Defaults to the deployment's private runtime configuration. */
  origin?: string;
  redirect?: string;
  fetch?: StartFlowOptions["fetch"];
}

type Awaitable<T> = T | Promise<T>;

export interface IndependentSignIn<P, E = WebRequestEvent> extends SignIn<P> {
  onSuccess(context: { identity: Identity<NoInfer<P>>; event: E }): Awaitable<Response | void>;
  account?: never;
  link?: never;
  reauthenticate?: never;
}

export interface AccountSignIn<
  P,
  U,
  D,
  C extends CatalogData = never,
  E = WebRequestEvent,
> extends SignIn<P> {
  /** With a catalog, use `authz` to issue grants before session creation. */
  account(
    context: { identity: Identity<NoInfer<P>>; event: E } & ([C] extends [never]
      ? unknown
      : { authz: Authorization<NoInfer<C>> }),
  ): Awaitable<SessionContents<U, D>>;
  link?(context: {
    user: NoInfer<U>;
    identity: Identity<NoInfer<P>>;
    event: E;
  }): Awaitable<boolean | void>;
  reauthenticate?(context: {
    user: NoInfer<U>;
    identity: Identity<NoInfer<P>>;
    event: E;
  }): Awaitable<boolean>;
  onSuccess?: never;
}
