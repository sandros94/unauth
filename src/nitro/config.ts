import type { H3Event } from "nitro";
import type {
  OpaqueOptions,
  SealedOptions,
  SessionActions,
  SessionContents,
} from "./runtime/session.ts";

/** A public view is built from an allowlist. Neither grants nor credentials are passed in. */
export interface Disclosure<User, Data, View> {
  public?: (contents: Pick<SessionContents<User, Data>, "user" | "data">) => View;
}

/** The server owns the full session. Only the result of `public` can reach a client. */
export interface UnauthConfig<User, Data, View> {
  session: (SealedOptions<H3Event, User, Data> | OpaqueOptions<H3Event, User, Data>) &
    Disclosure<User, Data, View>;
}

/** Define `server/unauth.config.ts`. Omit `public` to expose only signed-in status. */
export function defineUnauthConfig<User, Data = unknown, View = unknown>(
  config: UnauthConfig<User, Data, View>,
): UnauthConfig<User, Data, View> {
  return config;
}

/** The named and namespaced utilities generated for the application's configuration. */
export type ServerFor<C> =
  C extends UnauthConfig<infer U, infer D, infer V> ? ManagedServer<H3Event, U, D, V> : never;

export type PublicSession<View> = { signedIn: false } | { signedIn: true; user?: View };

export type ManagedServer<E, U, D, V> = WithNamespace<
  SessionActions<E, U, D> & {
    sessionPublic(event: E): Promise<PublicSession<V>>;
  }
>;

type WithNamespace<T> = T & {
  session: {
    [K in keyof T as K extends `session${infer Action}` ? Uncapitalize<Action> : never]: T[K];
  };
};
