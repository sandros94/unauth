# unauth for Nuxt

`unauth/nuxt` signs people in, keeps their session, and answers what each person may do, on the server and in the browser. You describe your auth in two places: its settings under `unauth` in `nuxt.config.ts`, and the functions they call for in `server/unauth.config.ts`. The module checks the settings while Nuxt builds and turns them into the server utils, composables and routes your app uses.

It needs Nuxt 4.7 or later, on nitro v2 or v3.

## Set up the module

Add the module to `nuxt.config.ts`, with the origin your app is served from:

```ts
export default defineNuxtConfig({
  modules: ["unauth/nuxt"],
  unauth: {
    origin: "https://blog.example.com",
  },
});
```

The session and the sign-in flow are sealed with keys derived from Nuxt's `appSecret`. `nuxt dev` generates one for you, but a build needs it, so set it in your environment:

```sh
NUXT_APP_SECRET=$(openssl rand -base64 32)
```

With nothing more, the module keeps a session in a sealed cookie and has no authorization. The sections below add one topic at a time: settings under `unauth` in `nuxt.config.ts`, plain data only, and functions in `server/unauth.config.ts`.

## Sign people in with a password

You check the password yourself, then start a session with `setUserSession(event, user)`. This route reads the name and password from the body:

```ts
// server/routes/auth/login.post.ts
import { createError, defineEventHandler, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const body: { user?: unknown; password?: unknown } | undefined = await readBody(event);
  if (typeof body?.user !== "string" || typeof body.password !== "string") {
    throw createError({ status: 400, message: "user and password required" });
  }

  const account = await verifyPassword(body.user, body.password);
  if (account === undefined) throw createError({ status: 401, message: "Wrong user or password" });

  const user = { id: account.id, name: body.user };
  await setUserSession(event, user);

  return { user };
});
```

`verifyPassword` is your own code, reading your own storage: `unauth/argon2` hashes and verifies passwords for it. `setUserSession` replaces any session the browser already had. What you pass as `user` is what the session keeps and what the browser sees, so keep it small.

## Sign people in with a provider

Name the providers in `nuxt.config.ts`:

```ts
export default defineNuxtConfig({
  unauth: {
    signIn: { providers: { github: true } },
  },
});
```

Then say in `server/unauth.config.ts` how a proven identity maps to one of your accounts:

```ts
// server/unauth.config.ts
export default defineUnauthConfig({
  signIn: {
    account: async (identity) => {
      const { id } = await findOrCreateUser(identity);
      return { id, ...(identity.name ? { name: identity.name } : {}) };
    },
    link: (user, identity) => linkIdentity(user.id, identity),
  },
});
```

Each provider gets a route, `/auth/github` here: a link or a form pointing to it starts the sign-in. `account` returns the user the session keeps. `link` is optional: with it, a signed-in person who signs in with another provider adds that identity to their account instead of signing in again.

The credentials come from the environment, never from `nuxt.config.ts`:

```sh
NUXT_OAUTH_GITHUB_CLIENT_ID=your_client_id
NUXT_OAUTH_GITHUB_CLIENT_SECRET=your_client_secret
```

Each provider of `unauth/n/providers` can be named, and only the ones you name are bundled. A name that isn't a provider fails the build.

- Every option of a provider has its variable, `NUXT_OAUTH_<NAME>_<OPTION>`, such as `NUXT_OAUTH_STEAM_API_KEY`. A name with a dash becomes camelCase first, so `cloudflare-access` reads `NUXT_OAUTH_CLOUDFLARE_ACCESS_TEAM`. A value from the environment wins over the one in `nuxt.config.ts`.
- Write a list or a flag as JSON: `NUXT_OAUTH_GITHUB_SCOPES='["read:user"]'`. An empty value counts as unset.
- These are the names `nuxt-auth-utils` reads for a client id and secret, so a project moving from it keeps its variables. TikTok expects `clientKey`, as TikTok names it. `clientId` is still read when `clientKey` is empty, and is deprecated.

Linking starts from a form that posts to the provider's route. A signed-in person who opens the sign-in link instead lands on `/?unauth_error=ERR_AUTHN_CROSS_SITE_START`, so your page can explain what to do. Any other sign-in failure answers with its status and its code in `data`.

To build a sign-in route of your own on `unauth/n`, spread `signInHooks()` into its handler: it holds the flow key, the origin and the steps that start the session, the same ones the provider routes use.

```ts
// server/routes/auth/atproto.ts
const hooks = signInHooks();

export default defineEventHandler(
  defineAtprotoHandler({
    provider: atproto,
    ...hooks,
    onStart: async (event) => ({ ...(await hooks.onStart(event)), loginHint }),
  }),
);
```

## Read who is signed in

On the server, `getUser(event)` returns the signed-in user or `undefined`, and `requireUser(event)` answers `401` with `data.code` set to `ERR_AUTHN_UNAUTHENTICATED` for nobody. Both are auto-imported.

In the app, `useUserSession()` returns `{ user, loggedIn, ready, refresh, clear }`:

```vue
<script setup lang="ts">
const { user, loggedIn, clear } = useUserSession();
</script>

<template>
  <p v-if="loggedIn && user">
    Signed in as {{ user.name ?? user.id }}
    <button @click="clear()">sign out</button>
  </p>
</template>
```

The server render fills the state from the request, so a page load sends no request for it. The browser fetches it only when the page wasn't rendered on the server. `refresh()` fetches it again, and `clear()` signs out. `user` stays the same object while the person and their fields stay the same, so a `watch` on it runs only when they change.

A user has an `id`. Add your own fields in a declaration file both sides read, such as `shared/types/unauth.d.ts`. The file has to be a module, so it exports something:

```ts
declare module "#unauth/types" {
  interface User {
    name?: string;
  }
}

export type { User } from "#unauth/types";
```

The session itself holds `{ user, signedInAt, grants? }`. To keep more in it, add members to `UnauthSessionData` the same way, and write them through `useUnauthSession(event)`. A new sign-in starts without them.

## Choose where the session lives

`unauth.session.kind` in `nuxt.config.ts` picks one of three ways. The two that keep a session take `maxAge`, which has no default: without it the session never ends, so set it.

- `"jwe"`, the default: the session is sealed in a cookie, with no storage. `rolling` reissues the cookie once it is that old.
- `"opaque"`: the cookie holds a 43-character token, and the session lives in a store you provide. `idle` ends a session left unused that long.
- `"external"`: another module or your own code keeps the session, and the module only answers who is asking.

A sealed cookie needs nothing more:

```ts
// nuxt.config.ts
unauth: {
  session: { maxAge: "1h", rolling: "15m" },
},
```

An opaque session takes `store` in `server/unauth.config.ts`, a function returning the store of `unauth/session` (`find`, `save`, `update`, `touch`, `rekey`, `delete`). `kvSessionStore` builds one on a key-value storage. The store gets the event, so it can join the request's transaction:

```ts
// nuxt.config.ts
unauth: {
  session: { kind: "opaque", maxAge: "30D", idle: "7D" },
},
```

```ts
// server/unauth.config.ts
export default defineUnauthConfig({
  session: {
    store: (event) => drizzleSessionStore(event),
  },
});
```

With an opaque session, `rotateUserSession(event)` moves the session to a new token, so the old one names nothing. Call it after a change to how the person signs in, such as linking an account.

An external session, `session: { kind: "external" }`, takes `user` in `server/unauth.config.ts`, a function of the event returning the signed-in user. With `nuxt-auth-utils`:

```ts
// server/unauth.config.ts
import { getCookie, useRuntimeConfig } from "nuxt/server";

export default defineUnauthConfig({
  session: {
    user: async (event) => {
      if (getCookie(event, useRuntimeConfig().session.name ?? "") === undefined) return undefined;
      const { user } = await getUserSession(event);
      return user;
    },
  },
});
```

The module then registers nothing of a session it doesn't keep: no `setUserSession`, `clearUserSession`, `useUnauthSession`, `signInHooks` or `refreshGrants` on the server, no `useUserSession` in the app, no `DELETE /api/_unauth/session`. `signIn` and `authz.grants` are refused. `getUser`, `requireUser` and all of authorization stay, answered through `user`.

With `nuxt-auth-utils` installed, the build asks you to write `unauth.session.kind`, since both modules register `setUserSession`, `clearUserSession` and `useUserSession`. With `"jwe"` or `"opaque"`, both modules register them and you choose which one your code calls.

## Decide what someone may do

Authorization rests on two things. The catalog, in `nuxt.config.ts`, lists every permission and preset role. `statements`, in `server/unauth.config.ts`, reads from your storage what applies to a person.

```ts
// nuxt.config.ts
unauth: {
  authz: {
    catalog: {
      permissions: ["post:read", "post:draft", "post:publish", "user:list", "user:manage"],
      presets: {
        reader: ["post:read"],
        author: ["reader", "post:draft"],
        editor: ["author", "post:publish"],
        admin: ["*"],
      },
      places: false,
    },
  },
},
```

```ts
// server/unauth.config.ts
export default defineUnauthConfig({
  authz: {
    statements: async (subject, { at }) => ({ statements: await statementsOf(subject, { at }) }),
  },
});
```

The catalog is the one of `unauth/z`, checked at build: a broken one fails the build with `ERR_AUTHZ_CATALOG_INVALID`. `statements` returns `{ statements, roles? }`: the person's statements and those of every group they belong to, with the stored roles those statements assign. See [The scope of a read](#the-scope-of-a-read) for narrowing the query.

The way to use it: the route asks a question before it answers, and the page asks the same question before it fetches.

```ts
// server/api/posts.get.ts
import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:read" });

  return { posts: await listPosts() };
});
```

```vue
<script setup lang="ts">
const { can } = await usePermissions([{ permission: "post:read" }, { permission: "post:publish" }]);

const { data: posts } = await useAuthFetch("/api/posts", {
  enabled: () => can({ permission: "post:read" }),
  transform: (listed): Post[] => listed.posts,
  default: (): Post[] => [],
});
</script>

<template>
  <ul v-if="can({ permission: 'post:read' })">
    <li v-for="post in posts" :key="post.id">
      {{ post.title }}
      <button v-if="post.status === 'draft' && can({ permission: 'post:publish' })">publish</button>
    </li>
  </ul>
  <p v-else>You may not read posts.</p>
</template>
```

The route decides, with `authorize`. The page's `can` asks the same question, so it never sends a request the route would refuse. The data follows the answer: it is fetched when the answer turns true, at sign-in or when the person gets the permission, and emptied when it turns false, at sign-out or when the permission is taken away. Declare in `usePermissions` every question the template asks, so the server render and the browser agree.

With places, the question carries one, on both sides:

```ts
await authorize(event, { permission: "billing:read", place: org.admin });
```

```ts
const { data: billing } = useAuthFetch("/api/billing", {
  enabled: () => can({ permission: "billing:read", place: org.value.admin }),
});
```

A route that writes asks `authorize(event, question, { fresh: true })`, which reads the statements instead of the grants, since grants answer as the statements stood when they were issued.

To keep a whole page from someone who may not see it, ask in a route middleware. This one reads the permission from the page's meta, and sends the person home when the answer is no:

```ts
// app/middleware/permission.ts
export default defineNuxtRouteMiddleware(async (to) => {
  const { permission } = to.meta;
  if (permission === undefined) return;

  const { can } = await usePermissions([{ permission }]);
  if (!can({ permission })) return navigateTo("/");
});
```

```ts
// app/types/page-meta.d.ts
import type { Permission } from "#unauth/types";

declare module "#app" {
  interface PageMeta {
    permission?: Permission;
  }
}
```

```vue
<script setup lang="ts">
definePageMeta({ middleware: "permission", permission: "user:list" });
</script>
```

The middleware only spares the person a page they can't use. The routes the page calls still decide with `authorize`.

## Carry grants in the session

Without grants, every question reads the statements. With `authz.grants`, the session carries the person's grants, issued at sign-in, and a question about a place they cover is answered with no read at all. The session also decides when they are issued again. A `"jwe"` session carries them in its cookie, so its `rolling` issues them again at each roll:

```ts
// nuxt.config.ts
unauth: {
  session: { maxAge: "7D", rolling: "5m" },
  authz: {
    catalog,
    grants: { clockTolerance: 60 },
  },
},
```

An `"opaque"` session's token carries no grants, so they need their own `maxAge`:

```ts
// nuxt.config.ts
unauth: {
  session: { kind: "opaque", maxAge: "30D" },
  authz: {
    catalog,
    grants: { maxAge: "5m" },
  },
},
```

- `bases`: the places grants are issued for, the root by default. A place outside every base is answered from the statements. When the bases depend on who signs in, leave the list out and give `authz.grants.bases` as a function of the user in `server/unauth.config.ts`. Setting both is refused as the server starts.
- `omit: ["presets"]`: leaves the copies of the presets out of the grants, to make them smaller.
- `maxAge`: with `"opaque"` only, and required there. The age at which grants are issued again, as whole seconds or a duration such as `"5m"`, never longer than the session's `maxAge`.
- `clockTolerance`: the seconds of room a clock gets when it isn't the one that issued the grants, 30 by default. It applies to reading grants, never to deciding to issue them again.

`authz.client.grants` sends the grants to the browser, which then answers from them. On by default with grants. With `false`, the browser asks the server for every answer.

With grants in the browser, the client bundle includes `unauth/z` and the packed catalog. Without them, it includes neither.

### Where grants travel

The session's kind decides where grants travel and what each request pays. The module checks no size, so choose by how much a person can hold under the bases:

- `"jwe"`: the grants are in the cookie, so a request reads them with no storage round trip. The browser sends that cookie with every request to the origin, static files included, and it grows with what the person holds: measured 0.4 KB with nothing held, 3.8 KB at 100 assignments, 7.4 KB at 200, 14.6 KB at 400, split into cookies of 4 KB. Past the header limit of your server or proxy, often 8 KB or 16 KB, every request of that browser is refused, including the sign-out. Fits grants that stay small, such as a flat set of roles.
- `"opaque"`: the cookie stays a 43-character token. A request that reads the session pays one store read, and issuing grants again is one `update`. Fits grants that can grow.

With `client.grants`, each page render also sends the grants in its payload, about 2.6 KB at 100 assignments before compression.

### When grants change

Grants answer as the statements stood when they were issued. A change reaches them when they are issued again:

- At a roll of a `"jwe"` session, in the cookie the roll writes anyway: one `statements` call, one `bases` call when it is a function. When the grants can't be issued, the roll waits for the next request and the server logs a warning. Without `rolling`, they live as long as the session.
- At `grants.maxAge` of an `"opaque"` session, by the server's clock: the first request that reads them after that pays one `statements` call, one `bases` call when it is a function, and one session write. Requests sent together with the same old session each pay it.
- When the catalog's presets changed since they were issued, at the first request that reads them, for the same cost.
- With `refreshGrants(event)`, after a write that changes what the signed-in person holds: one read of the statements. A route that already built the grants hands them in, `refreshGrants(event, grants)`, and nothing is read.
- At the person's next sign-in.

A change made for someone else reaches their grants at their next issue. In the browser, a copy past that age keeps answering and starts one refresh of the state in the background, so the interface may lag by up to `rolling` or `grants.maxAge`, plus `clockTolerance`. The server decides from the grants it holds.

## Sign people out

`useUserSession().clear()` signs out from the app, and `clearUserSession(event)` from a route. Before it sends the sign-out, `clear()` cancels the requests the module has out, so none of them brings a cookie back.

- With `"opaque"`, the session leaves the store and its token names nothing from then on.
- With `"jwe"`, the cookie leaves the browser. A copy of it still answers until `maxAge`, since no store knows the session.

Your own requests are yours to cancel. `useFetch` and `useAsyncData` cancel what they have out when their data is cleared, and `useAuthFetch` and `useAuthAsyncData` do it at sign-out with nothing more to write. Await a form's `$fetch` before signing out.

## Tabs left open

Each tab holds its own session state and learns of a change when it fetches the state again: at a page load, with `useUserSession().refresh()`, or when its grants age. Every tab sends the same cookie, so the server always decides for the session that cookie holds. A tab left open shows what it last fetched:

- Signed out in another tab: the old tab still shows the person, and its next request to a gated route answers `401`.
- Grants changed: the old tab may show a button the person lost, and the route answers `403`.
- Someone else signed in from another tab: the old tab still shows the first person, and its requests act as the second.

Whether a tab checks again when it comes back is your app's choice. A plugin can refresh the state when the tab becomes visible, for one `GET /api/_unauth/session` each time:

```ts
export default defineNuxtPlugin(() => {
  const { refresh } = useUserSession();
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") void refresh();
  });
});
```

Data a page fetched for the previous person stays until that page loads it again: watch `useUserSession().user` for that.

## Make your own fetch composable

`useAuthFetch` and `useAuthAsyncData` take the same arguments and return the same as `useFetch` and `useAsyncData`. They are built from two add-ons, `unauthFetch` and `unauthAsyncData`, which you can add to your own composables:

```ts
// app/composables/api.ts
export const useApiFetch = createUseFetch({ baseURL: "/api", addons: [unauthFetch] });
export const useAccountData = createUseAsyncData({ addons: [unauthAsyncData] });
```

A fetch made with them is open while someone is signed in and `enabled`, when you give it, is true:

- While it is closed, nothing is sent, also when the page calls `refresh()`.
- When it opens, the data is fetched. When another person signs in, it is fetched again, and the previous person's data shows until then, so give the call a key naming the person when that matters.
- When it closes, the request out is cancelled and the data emptied.
- A call with `immediate: false` or `watch: false` is never fetched by the add-on: it still sends nothing while closed.

`can` knows only what the browser holds: grants, or answers the page declared. An unknown question is `false` until its answer arrives. The add-ons cost about 2.3 KB of client JavaScript, 0.8 KB compressed, only in an app that uses them.

## Handle library errors in your routes

A refusal of the library, an `UnauthError`, carries a stable `code`, a `status` and a `cause`. The module's own routes answer it with its status and its code in `data`. Wrap your own calls to the library in `withUnauthErrors` to answer the same way instead of a bare `500`:

```ts
const role = await withUnauthErrors(() => {
  assertRole(catalog, body, { roles });
  return body;
});
```

`#unauth/catalog`, in server code, gives the checked catalog for such checks. `authorize` answers `403` without a code when the decision doesn't allow. Every question is checked against the catalog first: an unknown permission is `ERR_AUTHZ_PERMISSION_UNKNOWN`.

## Test an app that uses the module

`@nuxt/test-utils` reaches each side its own way:

- Server routes: build the app and send it requests, with `setup` and `$fetch` of `@nuxt/test-utils/e2e`. The built server holds everything the module generates, your `server/unauth.config.ts` included, and checks it as it starts. A build needs `NUXT_APP_SECRET`, so set it in the test's environment.
- App code: Vitest's `nuxt` environment runs your components and composables, `usePermissions` and `useAuthFetch` included.

The `nuxt` environment runs the app side only. There, server auto-imports such as `defineUnauthConfig` and `authorize` aren't defined, and `#unauth/server`, `#unauth/config` and `#unauth/catalog` fail to resolve, since they exist only in the server bundle. Test the functions of `server/unauth.config.ts` through the routes that call them, in a built app.

## Reference

### `nuxt.config.ts`

```ts
export default defineNuxtConfig({
  unauth: {
    origin: "https://blog.example.com",
    routes: { api: "/api/_unauth", signIn: "/auth" },
    signIn: { providers },
    session: { kind, name, maxAge, rolling, idle },
    authz: {
      catalog,
      grants: { bases, omit, maxAge, clockTolerance },
      client: { grants },
    },
  },
});
```

- `origin`: where the app is served, for the sign-in redirects. `NUXT_UNAUTH_ORIGIN` overrides it at runtime.
- `routes`: where the module mounts its routes. The values shown are the defaults.
- `signIn`, `session` and `authz`: the settings each section above describes.

Every setting is plain data, checked while Nuxt builds: durations of 1 second or more, a cookie name for `session.name`, places that exist in the catalog, `rolling` with `"jwe"` only and `idle` with `"opaque"` only, and the rules each section above states. A function, or a value JSON doesn't carry, fails the build with the path of the setting. Unknown keys are refused at every level. `origin` and the provider credentials are all the server reads at runtime: changing any other setting takes a new build.

To set something for one environment, put the `unauth` key inside Nuxt's `$production` or `$development`, at the top of the file. Inside `unauth`, those keys are refused as unknown.

### `server/unauth.config.ts`

```ts
export default defineUnauthConfig({
  signIn: { account, link },
  session: { store, user },
  authz: {
    statements,
    grants: { bases },
  },
});
```

The file holds the functions the settings call for, at the keys shown, and nothing else. It is ordinary server code: the server bundle imports it, so auto-imports, `useRuntimeConfig` and your server utils all work in it.

The settings decide which functions the file must give and which it may give, and `defineUnauthConfig` is typed from them. `session.kind: "opaque"` makes `session.store` required, and `"external"` makes `session.user` required. A provider in `signIn.providers` makes `signIn.account` required. `authz` makes `authz.statements` required. `authz.grants.bases` is taken with grants on and no `bases` list. A missing function is a type error, and a build error with Nuxt's `typescript.typeCheck: "build"`. As the server starts, the module checks the file again and refuses a missing function, or one the settings never read.

### Layers

A layer can bring its own `unauth` settings and its own `server/unauth.config.ts`. Nuxt merges the settings of every layer the way it merges any option:

- A single value of your app wins over a layer's.
- Objects merge, key by key, so the providers of a layer and those of your app add up.
- Lists join: the permissions of a layer's catalog are added to yours, and a preset both define gets the permissions of both. Your app can't remove what a layer adds. A permission both list fails the build with `ERR_AUTHZ_CATALOG_INVALID`.

A layer meant to be extended keeps its catalog out of its `nuxt.config.ts` and exports it from a file of its own, such as `shared/catalog.ts`, so that each app composes the catalog it wants:

```ts
// nuxt.config.ts
import { catalog as blog } from "./layers/blog/shared/catalog";

export default defineNuxtConfig({
  unauth: {
    authz: {
      catalog: { ...blog, permissions: [...blog.permissions, "billing:view"] },
    },
  },
});
```

`server/unauth.config.ts` is never merged: the module reads the first one it finds, your app's before any layer's. To keep a layer's functions, spread its file, topic by topic:

```ts
// server/unauth.config.ts
import base from "#layers/base/server/unauth.config";

export default defineUnauthConfig({
  ...base,
  authz: { ...base.authz, statements: (subject, scope) => readStatements(subject, scope) },
});
```

Spread every topic you change: `authz: { statements }` alone drops the layer's `authz.grants.bases`, and grants then fall back to the root without an error. `#layers/<name>` exists for a layer with `$meta.name` and for each folder in your app's `layers/`. Import any other layer by its package path.

### Server utils

Auto-imported in server code, and exported by `#unauth/server`:

- `getUser(event)`: the signed-in user, or `undefined`.
- `requireUser(event)`: the signed-in user, or `401` with `ERR_AUTHN_UNAUTHENTICATED`.
- `setUserSession(event, user)`: starts a new session, replacing the previous one, and issues the grants first when grants are on.
- `clearUserSession(event)`: signs out.
- `rotateUserSession(event, grants?)`: moves an opaque session to a new token, with its grants written in the same store call. Registered with `kind: "opaque"` only.
- `useUnauthSession(event)`: the session object of `unauth/session`, typed for your session kind. It also takes a WebSocket upgrade's request. Its `update()` and `rotate()` write what you give them and leave the grants as they are.
- `signInHooks()`: the steps every sign-in route shares.
- `withUnauthErrors(run)`: answers a library refusal thrown inside `run` with its status and code.

With a catalog, also:

- `authorize(event, question, { fresh? })`: answers from the grants when they cover the place, else from the statements. `fresh: true` reads the statements. Throws `401` for nobody and `403` when not allowed, and returns the decision otherwise.
- `answers(event, questions, { fresh? })`: answers each question as `authorize` does, in order, with one read of the statements for all of them. Never throws for a refusal.
- `could(event, question)`: answers from the grants alone.
- `refreshGrants(event, grants?)`: issues the signed-in person's grants again.

A request reads the clock once, the first time it needs it, and decides everything at that time, `event.context.unauth.timeNow`.

### App composables

- `useUserSession()`: `{ user, loggedIn, ready, refresh, clear }`. Not registered with `kind: "external"`.
- `usePermissions(questions?)`: `{ can(question), refresh() }`. With `questions`, a list or a getter of one, the result is also a promise, settled once they are answered: by the server render, or in the browser with one `POST /api/_unauth/answers` for everything asked in the same tick. `refresh()` asks every mounted question again after a write. With `kind: "external"` it fetches the user first, the one way to show a sign-in without a page load.
- `useAuthFetch`, `useAuthAsyncData`, `unauthFetch`, `unauthAsyncData`: see [Make your own fetch composable](#make-your-own-fetch-composable).

The module registers no component: show a part of the page with a `v-if` on `can`.

### Routes

Shown with the default `routes`:

- `GET /api/_unauth/session`: the state, `{ user, signedInAt?, grants? }`, or `{ user: null }`.
- `DELETE /api/_unauth/session`: signs out. Not mounted with `kind: "external"`.
- `POST /api/_unauth/answers`, with a catalog: takes `{ questions }`, at most 64, and returns `{ answers, grants? }`, the answers in the order asked. `grants` comes only when that request issued them again.
- `/auth/<provider>`: one sign-in route per provider, answering `GET` and `POST`, and `405` to other methods.

### The scope of a read

`statements(subject, scope, event)` gets a `scope` to narrow its query:

- `for`: `"question"` or `"grants"`.
- `at`: the time of the request in seconds, with a fraction. Compare a statement's end with `at`, never with your database's clock. For ends stored in whole seconds, `Math.floor(at)` gives the same comparison.
- `chain`: the place keys a statement must sit at to matter.
- `under`: for grants, a `{ after, before }` range per base (`placeRange` of `unauth/z`).
- `values`: for a question, the values that can bear on it (`relatedValues`). Absent when every value is needed.

Returning every statement of the subject is always correct, only larger.

### What each request costs

- A page render: no request from the browser. The server reads the session, and with a catalog calls `statements` once for what the grants don't cover, shared within the render.
- `can` in the browser: no request when the grants or the state answer it, otherwise one `POST /api/_unauth/answers` for everything asked in the same tick.
- Grants aged in the browser: one `GET /api/_unauth/session` per tab, then a `POST /api/_unauth/answers` only for what the new grants don't cover.
- Grants aged on the server: one `statements` call, one `bases` call when it is a function, and one session write.
- The server's start: two catalogs unpacked, about half a millisecond each. Nothing else is computed from configuration.

### Queries you write

The module never queries your storage. What a page needs beyond the signed-in person's own answers is your query. For example, the role names people hold at one place, to show them in the interface, take one query:

```ts
import { placeChain } from "unauth/z";

const chain = placeChain(place);
const at = event.context.unauth.timeNow / 1000;
```

```sql
SELECT subject, value AS role
FROM statements
WHERE kind = 'assign'
  AND subject IN (:subjects)
  AND place IN (:chain)
  AND (expires_at IS NULL OR expires_at > :at)
```

It leaves out roles held through a group, and returns an assignment whose name is neither a preset nor a stored role. Join your groups or your stored roles when that matters. Show role names only: whether someone may do something is asked with `can` or `authorize`.

### Module ids

Every id the module adds starts with `#unauth/`:

- `#unauth/types`: the module's types. Augment it with `declare module "#unauth/types"`.
- `#unauth/server`: the server utils, for an explicit import.
- `#unauth/catalog`: the checked catalog, `clockTolerance`, and `maxAge`, the age in seconds at which the session's grants are issued again, for your server code.
- `#unauth/config`, `#unauth/session`, `#unauth/sign-in/<provider>`, `#unauth/local`, `#unauth/fresh`: the module's own.

`#unauth/catalog`, `#unauth/config`, `#unauth/session` and the sign-in routes exist only in the server bundle, so importing one from the app fails the build.
