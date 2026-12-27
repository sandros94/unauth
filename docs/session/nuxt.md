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

## Return only the public view

```ts
// server/api/me.get.ts
import { defineHandler } from "nuxt/server";
import { sessionPublic } from "#unauth/server";

export default defineHandler((event) => {
  event.res.headers.set("Cache-Control", "no-store");
  return sessionPublic(event);
});
```

The application decides whether to expose this route. One browser call to `/api/me` returns `{ signedIn: false }` for a guest or `{ signedIn: true, user: { name } }` for this account. The sealed session needs no database lookup. An opaque session normally needs one store lookup. The JSON grows with the projected fields. Without `public`, only `signedIn` is returned.

Construct a new object for the public user. A TypeScript annotation won't remove extra properties. Keep private sessions, credentials and private evidence out of page payloads and responses. Keep personalized responses out of shared caches, including error responses and any pages that embed them.

To include [selected grants or exact decisions](../z/nitro.md#choose-what-the-browser-may-know), configure `authz.public` separately. In the async handler, return `{ ...await sessionPublic(event), access: await authz.public(event) }`. This adds no browser request. Only your callback decides whether to look up evidence. Every fact in a disclosed grant reaches the browser, even outside its coverage. Publishing the catalog doesn't run this callback. Your own route can return the view in any catalog mode.

Import handlers from `nuxt/server` so both builders supply a Nuxt request event. Nuxt needs the server declarations to type `$fetch` in Vue. This doesn't make the utilities callable in the browser. Keep `serverDir` separate from your Vue app. The module rejects Vite imports of files in that directory and the generated server utilities from Vue code. Put code both sides need in `shared/`. The check doesn't protect private files outside `serverDir` or filter the data you serialize.

## Render a signed-in page

Nuxt's `useFetch` can send the incoming cookie to a local route during server rendering and reuse the result at hydration. The internal route's response isn't the page response. If the route renews a credential, forward its `Set-Cookie` to the page, or the browser keeps the old cookie. Preserve unrelated cookies already on the response. Only forward cookies from a trusted local route.

The [sealed playground page](../../playgrounds/nuxt-4/app.vue) does this for `/me` on Nitro 2. Its [HTTP test](../../playgrounds/nuxt-4/test/drafts.mjs) advances the clock past the original credential deadline and checks that the renewed cookie still works. The [opaque playground](../../playgrounds/nuxt-4-opaque/README.md) instead reads the profile and session in one database call without renewing the cookie.

## Use the capabilities independently

- Already authenticate in your own route? Omit `signIn`. After verifying the account, call `sessionCreate(event, { user })`. See [session operations and lifetimes](nitro.md#work-with-the-private-session).
- Already manage the cookie? Use [an external session owner](nitro.md#keep-an-existing-session-owner). It controls disclosure and sign-out. For sign-in alone, use `signIn.onSuccess` without a session section.
- Only need authorization? Configure [the catalog and request resolvers](../z/nitro.md) with `defineUnauthConfig` from `unauth/nuxt/config`. No session or provider is required. The server must check access even if the UI hides an action.
