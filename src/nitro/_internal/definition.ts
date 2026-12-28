import type { WebRequestEvent } from "../../n/request-event.ts";
import type { CatalogData } from "../../z/types.ts";
import type { Authorization, Name } from "../runtime/authorization.ts";
import type { RequestAuthorization, Resolvers } from "../runtime/request.ts";
import type { AccessProjection, PublicAccess } from "../runtime/public.ts";
import type { AccountSignIn, IndependentSignIn } from "../providers.ts";
import type { ExternalActions, ExternalOwner } from "../runtime/external.ts";
import type {
  AuthSession,
  OpaqueOptions,
  SealedOptions,
  SessionActions,
  SessionContents,
} from "../runtime/session.ts";

interface Projection<User, Data, View> {
  public: (contents: Pick<SessionContents<User, Data>, "user" | "data">) => View;
}

/** Infer the view from the callback. A typed public user requires that callback to be present. */
export type Disclosure<User, Data, View> = Partial<Projection<User, Data, View>> &
  (unknown extends NoInfer<View> ? unknown : Projection<User, Data, View>);

/** The server owns the full session. `session.public` selects the optional public user. */
export interface UnauthConfig<User, Data, View, E = WebRequestEvent> {
  session: (SealedOptions<E, User, Data> | OpaqueOptions<E, User, Data>) &
    Disclosure<User, Data, View> & { external?: never };
}

type Capabilities<E> = ExternalOwner<E> &
  (Required<Pick<ExternalOwner<E>, "read">> | Required<Pick<ExternalOwner<E>, "create">>);
type Identified<U> = { id: string; user: U };
type InstanceReader<E, U> = {
  read(event: E): Identified<U> | null | undefined | Promise<Identified<U> | null | undefined>;
};
type Replacement<E, O, Contents> = {
  replace: (event: E, previous: ExternalSession<E, O>, contents: Contents) => unknown;
};
// For application calls the owner chooses the new contents. The previous session
// always comes from read, even when no provider is configured.
type WithInstance<E, O> = O extends { replace: unknown }
  ? { session: { external: InstanceReader<E, unknown> & Replacement<E, O, never> } }
  : unknown;

export interface ExternalConfig<O extends Capabilities<E>, E = WebRequestEvent> {
  session: {
    external: O;
    maxAge?: never;
    token?: never;
    store?: never;
    public?: never;
    name?: never;
    cookie?: never;
    beforeReplace?: never;
  };
}

/** Plain declarations. Inline arrays retain their permission names and place levels. */
export interface AuthzConfig<
  C extends CatalogData = CatalogData,
  S = never,
  R = unknown,
  E = WebRequestEvent,
  F = unknown,
> {
  catalog: C;
  resolve?: Resolvers<Name<NoInfer<C>>, NoInfer<S>, E> & R;
  /** Choose which grants or exact decisions to disclose. Called only by `authz.public(event)`. */
  public?: AccessProjection<
    E,
    ConfiguredReader<NoInfer<C>, NoInfer<R>, E>,
    NoInfer<S>,
    Name<NoInfer<C>>
  > &
    F;
}

type ConfiguredReader<C extends CatalogData, R, E> = unknown extends R
  ? Authorization<C>
  : RequestAuthorization<C, R, E>;

type WithAuthz<T, C, R, F> = [C] extends [never]
  ? T
  : T & {
      authz: { catalog: C } & (unknown extends R ? unknown : { resolve: R }) &
        (unknown extends F ? unknown : { public: F });
    };
type ExternalSession<E, O> = O extends { read(event: E): infer S }
  ? NonNullable<Awaited<S>>
  : never;

// Infer the account result before checking the owner. Function properties prevent an
// owner from requiring fields that sign-in or reauthentication doesn't supply.
type SignInOwner<E, S, U, O> = S extends { account: (...args: never[]) => infer Result }
  ? { create: (event: E, contents: Awaited<Result>) => unknown } & (S extends
      | { link: unknown }
      | { reauthenticate: unknown }
      ? InstanceReader<E, U>
      : unknown) &
      (S extends { reauthenticate: unknown } ? Replacement<E, O, { user: U }> : unknown)
  : unknown;

/** Bind private session types first. Infer the projection, providers and catalog from the object. */
export interface ManagedConfigBuilder<User, Data, E = WebRequestEvent> {
  <
    const P extends Record<string, unknown>,
    V = unknown,
    const C extends CatalogData = never,
    const R = unknown,
    const F = unknown,
  >(
    config: {
      signIn: AccountSignIn<P, User, Data, C, E>;
      authz?: AuthzConfig<C, AuthSession<User, Data>, R, E, F>;
    } & UnauthConfig<User, Data, V, E>,
  ): WithAuthz<
    { signIn: AccountSignIn<P, User, Data, C, E> } & UnauthConfig<User, Data, V, E>,
    C,
    R,
    F
  >;
  <V = unknown, const C extends CatalogData = never, const R = unknown, const F = unknown>(
    config: UnauthConfig<User, Data, V, E> & {
      signIn?: never;
      authz?: AuthzConfig<C, AuthSession<User, Data>, R, E, F>;
    },
  ): WithAuthz<UnauthConfig<User, Data, V, E>, C, R, F>;
}

export interface DefineConfig<E> {
  /** For application-owned authentication: `defineUnauthConfig<User, Data>()({ session: ... })`. */
  <User, Data = unknown>(): ManagedConfigBuilder<User, Data, E>;
  /** Resolve accounts through a provider and establish managed sessions. */
  <
    const P extends Record<string, unknown>,
    U,
    D,
    V = unknown,
    const C extends CatalogData = never,
    const R = unknown,
    const F = unknown,
  >(
    config: {
      signIn: AccountSignIn<P, U, D, C, E>;
      authz?: AuthzConfig<C, AuthSession<U, D>, R, E, F>;
    } & UnauthConfig<U, D, V, E>,
  ): WithAuthz<{ signIn: AccountSignIn<P, U, D, C, E> } & UnauthConfig<U, D, V, E>, C, R, F>;
  /** Resolve accounts for an existing session owner. */
  <
    const P extends Record<string, unknown>,
    U,
    D,
    S,
    O extends Capabilities<E> & SignInOwner<E, NoInfer<S>, NoInfer<U>, NoInfer<O>>,
    const C extends CatalogData = never,
    const R = unknown,
    const F = unknown,
  >(
    config: {
      signIn: AccountSignIn<P, U, D, C, E> & S;
      authz?: AuthzConfig<C, ExternalSession<E, O>, R, E, F>;
    } & ExternalConfig<O, E> &
      WithInstance<E, O>,
  ): WithAuthz<{ signIn: AccountSignIn<P, U, D, C, E> } & ExternalConfig<O, E>, C, R, F>;
  /** Complete provider sign-in without a session owner. */
  <
    const P extends Record<string, unknown>,
    const C extends CatalogData = never,
    const R = unknown,
    const F = unknown,
  >(config: {
    signIn: IndependentSignIn<P, E>;
    session?: never;
    authz?: AuthzConfig<C, never, R, E, F>;
  }): WithAuthz<{ signIn: IndependentSignIn<P, E>; session?: never }, C, R, F>;
  /** Use authorization without authentication or sessions. */
  <const C extends CatalogData, const R = unknown, const F = unknown>(config: {
    authz: AuthzConfig<C, never, R, E, F>;
    session?: never;
    signIn?: never;
  }): WithAuthz<unknown, C, R, F>;
  /** Use only the capabilities supplied by the application's session owner. */
  <
    O extends Capabilities<E>,
    const C extends CatalogData = never,
    const R = unknown,
    const F = unknown,
  >(
    config: ExternalConfig<O, E> &
      WithInstance<E, O> & {
        signIn?: never;
        authz?: AuthzConfig<C, ExternalSession<E, O>, R, E, F>;
      },
  ): WithAuthz<ExternalConfig<O, E>, C, R, F>;
  /** Define `server/unauth.config.ts`. Omit `public` to expose only signed-in status. */
  <
    User,
    Data = unknown,
    View = unknown,
    const C extends CatalogData = never,
    const R = unknown,
    const F = unknown,
  >(
    config: UnauthConfig<User, Data, View, E> & {
      signIn?: never;
      authz?: AuthzConfig<C, AuthSession<User, Data>, R, E, F>;
    },
  ): WithAuthz<UnauthConfig<User, Data, View, E>, C, R, F>;
}

export function defineConfig(): typeof defineConfig;
export function defineConfig<T>(config: T): T;
export function defineConfig<T>(config?: T): T | typeof defineConfig {
  return config === undefined ? defineConfig : config;
}

/** The named and namespaced utilities generated for the application's configuration. */
export type ServerFor<E, C> = C extends { authz: { catalog: infer D extends CatalogData } }
  ? {
      authz: ConfiguredReader<D, C extends { authz: { resolve: infer R } } ? R : unknown, E> &
        (C extends { authz: { public: unknown } }
          ? { public(event: E): Promise<PublicAccess<Name<D>> | undefined> }
          : unknown);
    } & (C extends { session: unknown } ? SessionsFor<E, C> : unknown)
  : SessionsFor<E, C>;

type SessionsFor<E, C> =
  C extends ExternalConfig<infer O, E>
    ? WithNamespace<ExternalActions<E, O>>
    : C extends UnauthConfig<infer U, infer D, infer V, E>
      ? ManagedServer<E, U, D, V>
      : never;

/** Without a projection, the public response reveals only whether the user signed in. */
export type PublicSession<View> =
  | { signedIn: false }
  | (unknown extends View ? { signedIn: true } : { signedIn: true; user: Awaited<View> });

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
