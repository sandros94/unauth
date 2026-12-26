import type { H3Event } from "nitro";
import type { CatalogData } from "../z/types.ts";
import type { Authorization } from "./runtime/authorization.ts";
import type { AccountSignIn, IndependentSignIn } from "./providers.ts";
import type { ExternalActions, ExternalOwner } from "./runtime/external.ts";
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
export interface AuthzConfig {
  catalog: CatalogData;
}

type WithAuthz<T, A> = A extends AuthzConfig ? T & { authz: A } : T;

/** Resolve accounts through a provider and establish managed sessions. */
export function defineUnauthConfig<
  const P extends Record<string, unknown>,
  U,
  D,
  V,
  const A extends AuthzConfig | undefined = undefined,
>(
  config: { signIn: AccountSignIn<P, U, D>; authz?: A } & UnauthConfig<U, D, V>,
): WithAuthz<{ signIn: AccountSignIn<P, U, D> } & UnauthConfig<U, D, V>, A>;
/** Resolve accounts for an existing session owner. */
export function defineUnauthConfig<
  const P extends Record<string, unknown>,
  U,
  D,
  O extends Capabilities & {
    create(event: H3Event, contents: SessionContents<NoInfer<U>, NoInfer<D>>): void;
  },
  const A extends AuthzConfig | undefined = undefined,
>(
  config: { signIn: AccountSignIn<P, U, D>; authz?: A } & ExternalConfig<O>,
): WithAuthz<{ signIn: AccountSignIn<P, U, D> } & ExternalConfig<O>, A>;
/** Complete provider sign-in without a session owner. */
export function defineUnauthConfig<
  const P extends Record<string, unknown>,
  const A extends AuthzConfig | undefined = undefined,
>(config: {
  signIn: IndependentSignIn<P>;
  session?: never;
  authz?: A;
}): WithAuthz<{ signIn: IndependentSignIn<P>; session?: never }, A>;
/** Use authorization without authentication or sessions. */
export function defineUnauthConfig<const A extends AuthzConfig>(config: {
  authz: A;
  session?: never;
  signIn?: never;
}): { authz: A };
/** Use only the capabilities supplied by the application's session owner. */
export function defineUnauthConfig<
  O extends Capabilities,
  const A extends AuthzConfig | undefined = undefined,
>(config: ExternalConfig<O> & { authz?: A }): WithAuthz<ExternalConfig<O>, A>;
/** Define `server/unauth.config.ts`. Omit `public` to expose only signed-in status. */
export function defineUnauthConfig<
  User,
  Data = unknown,
  View = unknown,
  const A extends AuthzConfig | undefined = undefined,
>(
  config: UnauthConfig<User, Data, View> & { authz?: A },
): WithAuthz<UnauthConfig<User, Data, View>, A>;
export function defineUnauthConfig<T>(config: T): T {
  return config;
}

/** The named and namespaced utilities generated for the application's configuration. */
export type ServerFor<C> = C extends { authz: { catalog: infer D extends CatalogData } }
  ? { authz: Authorization<D> } & (C extends { session: unknown } ? SessionsFor<C> : unknown)
  : SessionsFor<C>;

type SessionsFor<C> =
  C extends ExternalConfig<infer O>
    ? WithNamespace<ExternalActions<H3Event, O>>
    : C extends UnauthConfig<infer U, infer D, infer V>
      ? ManagedServer<H3Event, U, D, V>
      : never;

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
