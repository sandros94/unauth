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

Construct a new object for the public view. A TypeScript annotation won't remove extra properties. Never put the private session, evidence or grants in a page payload. Keep personalized responses out of shared caches, including error responses and any pages that embed them.

Import handlers from `nuxt/server` so both builders supply a Nuxt request event. Nuxt needs the server declarations to type `$fetch` in Vue. This doesn't make the utilities callable in the browser. Keep `serverDir` separate from your Vue app. The module rejects Vite imports of files in that directory and the generated server utilities from Vue code. Put code both sides need in `shared/`. The check doesn't protect private files outside `serverDir` or filter the data you serialize.

## Render a signed-in page

Nuxt's `useFetch` can send the incoming cookie to a local route during server rendering and reuse the result at hydration. The internal route's response isn't the page response. If the route renews a credential, forward its `Set-Cookie` to the page, or the browser keeps the old cookie. Preserve unrelated cookies already on the response. Only forward cookies from a trusted local route.

The [sealed playground page](../../playgrounds/nuxt-4/app.vue) does this for `/me` on Nitro 2. Its [HTTP test](../../playgrounds/nuxt-4/test/drafts.mjs) advances the clock past the original credential deadline and checks that the renewed cookie still works. The [opaque playground](../../playgrounds/nuxt-4-opaque/README.md) instead reads the profile and session in one database call without renewing the cookie.

## Use the capabilities independently

- Already authenticate in your own route? Omit `signIn`. After verifying the account, call `sessionCreate(event, { user })`. See [session operations and lifetimes](nitro.md#work-with-the-private-session).
- Already manage the cookie? Use [an external session owner](nitro.md#keep-an-existing-session-owner). It controls disclosure and sign-out. For sign-in alone, use `signIn.onSuccess` without a session section.
- Only need authorization? Configure [the catalog and request resolvers](../z/nitro.md) with `defineUnauthConfig` from `unauth/nuxt/config`. No session or provider is required. The server must check access even if the UI hides an action.
