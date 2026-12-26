import type { H3Event } from "nitro";
import type { CatalogData } from "../z/types.ts";
import type { Authorization, Name } from "./runtime/authorization.ts";
import type { RequestAuthorization, Resolvers } from "./runtime/request.ts";
import type { AccountSignIn, IndependentSignIn } from "./providers.ts";
import type { ExternalActions, ExternalOwner } from "./runtime/external.ts";
import type {
  AuthSession,
  OpaqueOptions,
  SealedOptions,
  SessionActions,
  SessionContents,
} from "./runtime/session.ts";

export type { AccountSignIn, IndependentSignIn } from "./providers.ts";

interface Projection<User, Data, View> {
  public: (contents: Pick<SessionContents<User, Data>, "user" | "data">) => View;
}

/** Infer the view from the callback. A typed public user requires that callback to be present. */
export type Disclosure<User, Data, View> = Partial<Projection<User, Data, View>> &
  (unknown extends NoInfer<View> ? unknown : Projection<User, Data, View>);

/** The server owns the full session. Only the result of `public` can reach a client. */
export interface UnauthConfig<User, Data, View> {
  session: (SealedOptions<H3Event, User, Data> | OpaqueOptions<H3Event, User, Data>) &
    Disclosure<User, Data, View> & { external?: never };
}

type Owner = ExternalOwner<H3Event>;
type Identified = SessionContents<unknown, unknown> & { id: string };
type Capabilities = Owner &
  (
    | { read: NonNullable<Owner["read"]>; replace?: never }
    | { create: NonNullable<Owner["create"]>; replace?: never }
    | {
        read(
          event: H3Event,
        ): Identified | null | undefined | Promise<Identified | null | undefined>;
        replace: NonNullable<Owner["replace"]>;
      }
  );

export interface ExternalConfig<O extends Capabilities> {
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
export interface AuthzConfig<C extends CatalogData = CatalogData, S = never, R = unknown> {
  catalog: C;
  resolve?: Resolvers<Name<NoInfer<C>>, NoInfer<S>> & R;
}

type WithAuthz<T, C, R> = [C] extends [never]
  ? T
  : T & {
      authz: { catalog: C } & (unknown extends R ? unknown : { resolve: R });
    };
type ExternalSession<O> = O extends { read(event: H3Event): infer S }
  ? NonNullable<Awaited<S>>
  : never;

/** Bind private session types first. Infer the projection, providers and catalog from the object. */
export interface ManagedConfigBuilder<User, Data> {
  <
    const P extends Record<string, unknown>,
    V = unknown,
    const C extends CatalogData = never,
    const R = unknown,
  >(
    config: {
      signIn: AccountSignIn<P, User, Data, C>;
      authz?: AuthzConfig<C, AuthSession<User, Data>, R>;
    } & UnauthConfig<User, Data, V>,
  ): WithAuthz<{ signIn: AccountSignIn<P, User, Data, C> } & UnauthConfig<User, Data, V>, C, R>;
  <V = unknown, const C extends CatalogData = never, const R = unknown>(
    config: UnauthConfig<User, Data, V> & {
      signIn?: never;
      authz?: AuthzConfig<C, AuthSession<User, Data>, R>;
    },
  ): WithAuthz<UnauthConfig<User, Data, V>, C, R>;
}

/** For application-owned authentication: `defineUnauthConfig<User, Data>()({ session: ... })`. */
export function defineUnauthConfig<User, Data = unknown>(): ManagedConfigBuilder<User, Data>;
/** Resolve accounts through a provider and establish managed sessions. */
export function defineUnauthConfig<
  const P extends Record<string, unknown>,
  U,
  D,
  V = unknown,
  const C extends CatalogData = never,
  const R = unknown,
>(
  config: {
    signIn: AccountSignIn<P, U, D, C>;
    authz?: AuthzConfig<C, AuthSession<U, D>, R>;
  } & UnauthConfig<U, D, V>,
): WithAuthz<{ signIn: AccountSignIn<P, U, D, C> } & UnauthConfig<U, D, V>, C, R>;
/** Resolve accounts for an existing session owner. */
export function defineUnauthConfig<
  const P extends Record<string, unknown>,
  U,
  D,
  O extends Capabilities & {
    create(event: H3Event, contents: SessionContents<NoInfer<U>, NoInfer<D>>): void;
  },
  const C extends CatalogData = never,
  const R = unknown,
>(
  config: {
    signIn: AccountSignIn<P, U, D, C>;
    authz?: AuthzConfig<C, ExternalSession<O>, R>;
  } & ExternalConfig<O>,
): WithAuthz<{ signIn: AccountSignIn<P, U, D, C> } & ExternalConfig<O>, C, R>;
/** Complete provider sign-in without a session owner. */
export function defineUnauthConfig<
  const P extends Record<string, unknown>,
  const C extends CatalogData = never,
  const R = unknown,
>(config: {
  signIn: IndependentSignIn<P>;
  session?: never;
  authz?: AuthzConfig<C, never, R>;
}): WithAuthz<{ signIn: IndependentSignIn<P>; session?: never }, C, R>;
/** Use authorization without authentication or sessions. */
export function defineUnauthConfig<const C extends CatalogData, const R = unknown>(config: {
  authz: AuthzConfig<C, never, R>;
  session?: never;
  signIn?: never;
}): WithAuthz<unknown, C, R>;
/** Use only the capabilities supplied by the application's session owner. */
export function defineUnauthConfig<
  O extends Capabilities,
  const C extends CatalogData = never,
  const R = unknown,
>(
  config: ExternalConfig<O> & { authz?: AuthzConfig<C, ExternalSession<O>, R> },
): WithAuthz<ExternalConfig<O>, C, R>;
/** Define `server/unauth.config.ts`. Omit `public` to expose only signed-in status. */
export function defineUnauthConfig<
  User,
  Data = unknown,
  View = unknown,
  const C extends CatalogData = never,
  const R = unknown,
>(
  config: UnauthConfig<User, Data, View> & { authz?: AuthzConfig<C, AuthSession<User, Data>, R> },
): WithAuthz<UnauthConfig<User, Data, View>, C, R>;
export function defineUnauthConfig<T>(config?: T): T | typeof defineUnauthConfig {
  return config === undefined ? defineUnauthConfig : config;
}

/** The named and namespaced utilities generated for the application's configuration. */
export type ServerFor<C> = C extends { authz: { catalog: infer D extends CatalogData } }
  ? {
      authz: C extends { authz: { resolve: infer R } }
        ? RequestAuthorization<D, R>
        : Authorization<D>;
    } & (C extends { session: unknown } ? SessionsFor<C> : unknown)
  : SessionsFor<C>;

type SessionsFor<C> =
  C extends ExternalConfig<infer O>
    ? WithNamespace<ExternalActions<H3Event, O>>
    : C extends UnauthConfig<infer U, infer D, infer V>
      ? ManagedServer<H3Event, U, D, V>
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
