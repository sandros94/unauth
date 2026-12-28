# Sign in and read a session in Nuxt

Use `unauth/nuxt` with Nuxt 4.7 or Nuxt 5. The module uses the server builder Nuxt selected. Nuxt 4.7 supports Nitro 2 and 3. Nuxt 5 uses Nitro 3. Don't register `unauth/nitro` as a second module.

## Configure the server

Install `unauth` and add `rolldown` as a development dependency. The module uses Rolldown to inspect the configuration without running your server code during setup.

```ts
// nuxt.config.ts
export default defineNuxtConfig({
  modules: ["unauth/nuxt"],
});
```

```ts
// server/unauth.config.ts
import { defineUnauthConfig } from "unauth/nuxt/config";

export default defineUnauthConfig({
  signIn: {
    providers: { github: true },
    account(_event, identity) {
      return { user: { githubId: identity.subject, name: identity.profile.login } };
    },
  },
  session: {
    maxAge: "8h",
    public({ user }) {
      return { name: user.name };
    },
  },
});
```

This example accepts any GitHub account. Apply your own admission policy in `account`. Use the verified provider and subject to find a local account, not the display name.

Put `unauth.config.ts` in Nuxt's configured `serverDir`. Use named fields for the sections, providers, external session methods and authorization resolvers. You can import the implementations. Don't import `#unauth/server` back into this file or its dependencies. The generated module imports your configuration.

Run `nuxt prepare` to generate the types. In development, saving the configuration requests a Nuxt restart so the routes and declarations change together. In a workspace, declare `nitropack` for Nitro 2 or `nitro` for Nitro 3 in the application if you don't want Nuxt to inherit the root's builder.

## List roles and permissions in Vue

To populate a role selector without computing access in the browser, set `unauth.authz` to `"catalog"`. This makes the **entire vocabulary public**, including roles and permissions the page doesn't use. It doesn't disclose who holds them. Keep the default `"server"` if the names or definitions are private.

```ts
// nuxt.config.ts
export default defineNuxtConfig({
  modules: ["unauth/nuxt"],
  unauth: { authz: "catalog" },
});
```

Declare the vocabulary once. This example needs neither a session nor a sign-in provider.

```ts
// server/unauth.config.ts
import { defineUnauthConfig } from "unauth/nuxt/config";

export default defineUnauthConfig({
  authz: {
    catalog: {
      permissions: ["draft:read", "draft:share"],
      roles: { author: ["draft:read", "draft:share"], reviewer: ["draft:read"] },
      places: { "/": ["draft"] },
    },
  },
});
```

```vue
<script setup lang="ts">
import { catalog } from "#unauth/catalog";

const roles = Object.keys(catalog.roles);
</script>

<template>
  <label>
    Role
    <select name="role">
      <option v-for="role in roles" :key="role">{{ role }}</option>
    </select>
  </label>
</template>
```

Nuxt also auto-imports the same read-only object as `authzCatalog`. Use `catalog.permissions` for the declared names. A role's entries can include other roles, wildcards or subtractions. They aren't a list of the current user's permissions. Check on the server whether the caller can assign the submitted role.

Both `"catalog"` and `"all"` publish the same static declarations: permissions, implications, roles and place structure. For vocabulary alone, use `"catalog"`. The generated module contains data, not the authorization engine. It adds no API request or storage lookup. Its size grows with the catalog, not the user's assignments.

Use literals, top-level `const` bindings or direct imports of static declarations. You can combine arrays and objects with spreads inside `catalog`. The build reads the referenced files without running them and ignores extra application fields. For a runtime factory or environment-dependent catalog, keep `"server"`. If the server reader finds different declarations from the build, it refuses to initialize with `ERR_UNAUTH_CONFIG_INVALID`. Remove runtime changes and rebuild. An already open tab can still have an earlier build.

## Check a public view in Vue

Set `unauth: { authz: "all" }` to add `useAuthz()`, `$can` and `$could`. This ships the full catalog and the evaluator. It **doesn't fetch access or sign anyone in**. Your server chooses [which grants or exact answers to return](../z/nitro.md#choose-what-the-browser-may-know). You don't need a session to check a view.

Suppose `/api/drafts/notes` returns the draft and an `access` field in the same response. The server already checked that the caller may read this draft. To decide whether to show Share, pass a getter for **this draft's view**:

```vue
<script setup lang="ts">
const { data } = await useFetch("/api/drafts/notes");
const { can, place } = useAuthz(() => data.value?.access);
const notes = place({ draft: "notes" });
const showShare = computed(() => can("draft:share", { place: notes }));
</script>

<template>
  <button v-if="showShare" type="button">Share</button>
</template>
```

A decision for this button looks like `{ permission: "draft:share", place: "/draft=notes", allowed: true }`. It answers only that permission at that place. Omitting `place` means the root, not every place. `place` accepts a canonical key or a prepared target in a check. Use `isPermission(value)` from `useAuthz()` to narrow a dynamic name before asking.

The getter follows replacements of `data.value`. It never falls back to another view, even when it returns `undefined`. Without a getter, `useAuthz()` reads the app's shared public view. `$can` and `$could` in templates read that same view. Loading a draft doesn't populate it. Without a shared view those checks return `undefined`.

- `can(permission, options?)` returns `true`, `false` or `undefined`. Missing information isn't a denial. Show the control only for `true`.
- `could(permission, options?)` returns a decision or `undefined`. Check `decision?.allowed`, not the object itself. Grants can explain an answer through `decision.by`. An exact public decision has no witness.
- To evaluate grants, include the correct `subject` in the view you pass to `useAuthz`. Without it the reader can't answer from grants. The reader never guesses from a user ID.
- If a decision and grants cover the same question, the check throws `ERR_UNAUTH_CONFIG_INVALID`. Choose the source in your getter or send disjoint selections. Malformed grants and inactive grants used for evaluation [throw rather than deny](../z/grants.md#distinguish-a-miss-from-a-denial).

The checks run locally. They add no storage lookup or browser request. Work to validate a new view grows with the disclosed facts and decisions. Grant checks use one server timestamp during rendering and hydration. After hydration, scheduled rule changes trigger reactive checks on the browser clock. Exact decisions stay as supplied until you replace them.

Keep personalized pages and responses out of shared caches. Replace the view when the account or acting context changes. The browser can have stale data, a different clock or an older catalog. **Check the operation on the server** even if the UI hid the button.

### Load data only while access is confirmed

In `"all"` mode, add `fetchAccess` or `asyncDataAccess` to a Nuxt factory. Export the factory from a composable file so Nuxt can compile it. You choose the names.

```ts
// app/composables/protected.ts
import { createUseFetch } from "#app/composables/fetch";
import { createUseAsyncData } from "#app/composables/asyncData";
import { fetchAccess, asyncDataAccess } from "#unauth/addons";

export const useCheckedFetch = createUseFetch({ addons: [fetchAccess] });
export const useCheckedData = createUseAsyncData({ addons: [asyncDataAccess] });
```

Suppose the draft response above already tells you whether you may share it. Use that draft's `can` and `notes` to load the list of reviewers only when you can share:

```ts
const access = () => can("draft:share", { place: notes });
const { data: reviewers } = await useCheckedFetch("/api/drafts/notes/reviewers", { access });
```

For an existing loader, use `useCheckedData("notes:reviewers", loadReviewers, { access })` with the same getter. Neither addon reads a session or makes a separate permission request. If the check needs information from the response itself, load that response first and enforce access on the server. Don't make the request depend on its own result.

Only `true` lets Nuxt run the loader. Use a synchronous getter with reactive inputs so the addon can clear the result and cancel pending work as soon as the answer becomes `false` or `undefined`. A manual refresh checks again before running the loader or reading your cache. A check that throws still reports the error. Use a safe placeholder for `default` because Nuxt restores it on clear. When access returns, Nuxt normally loads again. `immediate: false` or Fetch's `watch: false` prevents the addon from starting that reload. `enabled` can still pause the loader independently.

**Access and data ownership are separate.** Two workspaces may both allow the same action. Your app chooses the URL, key, watches and when to discard the old workspace's data. Nuxt can keep the previous result visible during a key change. Clear it before switching if that would be inappropriate. Only share a key across callers with the same data and access rules. Scope any custom cache to the requesting account and resource. Clearing a Nuxt result doesn't erase that cache or undo a server operation.

If a trusted internal fetch can renew a managed session, [add `sessionCookies`](#carry-a-renewed-cookie-to-the-next-request) to the same Fetch factory. An arbitrary AsyncData loader owns its transport.

## Set deployment secrets

Set these variables in the server environment, not under `runtimeConfig.public`:

| Variable | Value |
| --- | --- |
| `NUXT_APP_SECRET` | A random secret of at least 32 characters. Generate one with `openssl rand -base64 32`. |
| `NUXT_UNAUTH_ORIGIN` | Your trusted origin, for example `https://app.example.com`. |
| `NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_ID` | GitHub OAuth application's client ID. |
| `NUXT_UNAUTH_PROVIDERS_GITHUB_CLIENT_SECRET` | GitHub OAuth application's client secret. |

Use the same secret across instances. Nuxt can generate a development secret. Production builds don't generate one. Sealed sessions and sign-in flows derive separate keys from `NUXT_APP_SECRET`. Changing it invalidates existing sealed cookies and pending sign-ins. An opaque session alone doesn't need a sealing key.

Register `https://app.example.com/auth/github` as the callback URL for that origin. Visit `/auth/github` to sign in. The generated route handles both the start and the callback. A provider with missing credentials fails when used, not when another route starts. For [linking and reauthentication](providers.md), use the same explicit intents and hooks as in Nitro. Use the `NUXT_` environment names above instead of `NITRO_`.

## Read the session and sign out

With a managed session, Nuxt registers two routes by default. Registering them doesn't read a session. If your app already controls these operations, [choose which handlers to keep](#choose-who-handles-each-route).

- `GET /api/_unauth/session` returns `{ signedIn: false }` for a guest. For a signed-in request, it returns `{ signedIn: true }` plus `user` only if you configured `session.public`. The GitHub example above returns `user: { name }`. A read never creates a session. It can renew an existing credential under your rolling policy.
- `POST /api/_unauth/logout` calls `sessionClear(event)` and returns `204` with no body. Make the request from the same origin. The handler requires `Origin` to match the request URL's origin and, when present, `Sec-Fetch-Site: same-origin`. Make sure the server sees the public scheme and host behind a proxy. A failed check returns `403` without clearing the credential.

Both routes set `Cache-Control: no-store` and refuse other methods with `405`. Keep them out of shared caches and prerender rules. A failed request doesn't confirm sign-out. Clearing a sealed cookie doesn't revoke retained copies. Clearing one opaque credential doesn't end other credentials for the same session.

Only in `"all"` mode, and only if you configure `authz.public`, the generated GET also calls `authz.public(event)` and includes the result as `access` when defined. The callback decides what to disclose, including for guests. A thrown error fails the request rather than returning a partial view. This route never copies the private session grants automatically.

Each operation takes one browser request. Sealed sessions need no store call. With an opaque credential, an ordinary read needs one lookup, and sign-out needs one deletion. Rolling can add storage operations and a replacement cookie. Your callbacks can do additional work. Response size grows with the public user fields and any selected grants and decisions.

### Show the last confirmed session

Call `useAuthSession()` where you need it. The call starts retrieval. Add `await` if the page should wait. Both forms return the same refs and methods.

```vue
<script setup lang="ts">
const { user, signedIn, status, error, refresh } = await useAuthSession();
</script>

<template>
  <p v-if="signedIn === true">Signed in as {{ user?.name ?? "a member" }}</p>
  <a v-else-if="signedIn === false" href="/auth/github">Sign in with GitHub</a>
  <p v-else-if="status === 'pending'">Checking your session…</p>
  <button v-if="error" @click="refresh()">Retry session check</button>
</template>
```

This example uses the `name` projection above. **Only `signedIn === false` confirms a guest.** A signed-in session can have no public `user`. Until a read succeeds, `session` and `signedIn` are `undefined`. `status` is `idle`, `pending`, `success` or `error`.

`refresh()` requests the configured endpoint again. A failure, including a missing route that returns HTML, leaves the previous display in place. Check `error` before relying on freshness. A successful response replaces the whole view. In `"all"` mode this updates shared authorization checks too. A missing `access` field removes earlier answers.

After switching accounts or contexts, call `clear()` before `await refresh()` so a delayed result or failed refresh can't show the previous account. Clear any separately loaded private data too. `clear()` cancels the pending read and forgets the local view. It doesn't call the logout route, revoke a credential or change another tab. After a successful logout, refresh to obtain the guest view. A failed logout doesn't establish one.

## Choose who handles each route

Set `unauth.endpoints: false` to disable both generated session routes. This doesn't disable `#unauth/server` or the `/auth/<provider>` routes. To keep just one default, set the other to `false`.

```ts
// nuxt.config.ts
export default defineNuxtConfig({
  modules: ["unauth/nuxt"],
  unauth: {
    endpoints: {
      session: { owner: "app", path: "/api/me" },
      logout: { path: "/api/sign-out" },
    },
  },
});
```

Here you supply `GET /api/me`. The module generates `POST /api/sign-out` instead of `POST /api/_unauth/logout`. Changing only `path` moves a generated handler. To supply your own handler at the default path, set just `owner: "app"`. The module doesn't register a competing handler or check that your handler exists. Use distinct, static local paths without route parameters, queries or fragments. Nuxt preparation rejects duplicate literal handlers at a generated path.

An external owner or an app without managed sessions gets **no generated session routes**. Use your own handlers for disclosure and sign-out. The example below uses a managed session and replaces only the read handler.

```ts
// server/api/me.get.ts
import { defineHandler } from "nuxt/server";
import { sessionPublic } from "#unauth/server";

export default defineHandler((event) => {
  const { res } = event;
  res.headers.set("Cache-Control", "no-store");
  if ("errHeaders" in res && res.errHeaders instanceof Headers) {
    res.errHeaders.set("Cache-Control", "no-store");
  }
  return sessionPublic(event);
});
```

Construct a new object for the public user. A TypeScript annotation won't remove extra properties. Keep private sessions, credentials and private evidence out of page payloads and responses. Keep personalized responses out of shared caches, including error responses and any pages that embed them.

To include [selected grants or exact decisions](../z/nitro.md#choose-what-the-browser-may-know), configure `authz.public` separately. In the async handler, return `{ ...await sessionPublic(event), access: await authz.public(event) }`. This adds no browser request. Only your callback decides whether to look up evidence. Every fact in a disclosed grant reaches the browser, even outside its coverage. Publishing the catalog doesn't run this callback. Your own route can return the view in any catalog mode.

Import handlers from `nuxt/server` so both builders supply a Nuxt request event. Nuxt needs the server declarations to type `$fetch` in Vue. This doesn't make the utilities callable in the browser. Keep `serverDir` separate from your Vue app. The module rejects Vite imports of files in that directory and the generated server utilities from Vue code. Put code both sides need in `shared/`. The check doesn't protect private files outside `serverDir` or filter the data you serialize.

## Render a signed-in page

`useAuthSession()` makes one internal request on an ordinary server render. Nuxt reuses the result at hydration. Other consumers share that read. A client-only load or an explicit refresh makes one browser request. Neither `useAuthz()` nor adding the module requests a session.

To reuse a public response that server middleware already produced, set `event.context.unauth = { path: "/api/_unauth/session", view }`. The path must match the configured GET endpoint. Supply **the same browser-safe view** that handler would return, not the private session or a function. This skips the initial request, not an explicit refresh. With the GET disabled, omit `path`. In that case `user.value` is `unknown` because there is no endpoint type to infer from. Narrow it before reading its fields. Without a supplied view or an endpoint, the session stays unknown. External owners provide their own endpoint or view and manage their own credentials.

The composable sets `Cache-Control: no-store` for personalized rendering. It defers retrieval until after hydration on prerendered pages and pages identified as shared caches or streaming responses. Don't let a proxy cache personalized HTML or payloads. Nuxt can't see every downstream cache rule. Keep other personalized fetches and middleware out of shared pages too.

### Carry a renewed cookie to the next request

An internal response isn't the page response. The `sessionCookies` addon, already used by `useAuthSession()`, forwards managed replacements and deletions to the page. Use it on **trusted local requests** that follow the session read or can change its credential.

```ts
// app/composables/details.ts
import { createUseFetch } from "#app/composables/fetch";
import { sessionCookies } from "#unauth/cookies";

export const useDetailsFetch = createUseFetch({ addons: [sessionCookies] });
```

```ts
const { signedIn } = await useAuthSession();
if (signedIn.value === true) {
  const { data } = await useDetailsFetch("/api/details");
}
```

The second request sees the latest managed cookie, including chunks. Each handler still runs and incurs its own storage costs. The addon adds no requests. Cookie header bytes grow with the credential and the number of replacements. Keep the cookie name and numbered chunks reserved for this session.

Use a local path with Nuxt's configured local `app.baseURL`. If Nuxt retries a request, the retry uses the latest managed cookie. Don't use this addon for a proxy or allow a later hook to change the destination. It disables automatic redirects during managed SSR. Supplying your own `Cookie` header or custom transport opts out of continuity. Plain `useFetch` can still send the original credential. Await each operation that can rotate it. Concurrent rotations and delivery to the browser aren't atomic.

The [sealed playground page](../../playgrounds/nuxt-4/app.vue) uses `useAuthSession()` with an [app-owned session endpoint](../../playgrounds/nuxt-4/server/api/session.get.ts) on Nitro 2. Its [HTTP test](../../playgrounds/nuxt-4/test/drafts.mjs) advances the clock past the original credential deadline and checks that the renewed cookie still works. The [opaque playground](../../playgrounds/nuxt-4-opaque/README.md) instead reads the profile and session in one database call without renewing the cookie.

## Use the capabilities independently

- Already authenticate in your own route? Omit `signIn`. After verifying the account, call `sessionCreate(event, { user })`. See [session operations and lifetimes](nitro.md#work-with-the-private-session).
- Already manage the cookie? Use [an external session owner](nitro.md#keep-an-existing-session-owner). It controls disclosure and sign-out. For sign-in alone, use `signIn.onSuccess` without a session section.
- Only need authorization? Configure [the catalog and request resolvers](../z/nitro.md) with `defineUnauthConfig` from `unauth/nuxt/config`. No session or provider is required. The server must check access even if the UI hides an action.
