# Sessions in Nitro 3

Use `unauth/nitro` when the application authenticates a user and wants Nitro to manage a cookie. A sealed cookie holds the encrypted session. An opaque cookie holds a random credential for your store. Neither choice makes the application’s access decisions.

## Configure the server

Install `unauth`, `nitro` and `rolldown`. The module needs Rolldown at build time to inspect the configuration. The standalone `unauth/session` entry needs neither peer.

```ts
// nitro.config.ts
import { defineConfig } from "nitro";

export default defineConfig({
  serverDir: "./server",
  modules: ["unauth/nitro"],
});
```

```ts
// server/unauth.config.ts
import { defineUnauthConfig } from "unauth/nitro/config";

interface User {
  id: string;
  name: string;
}
interface Data {
  tenant: string;
}

export type { User, Data };

export default defineUnauthConfig<User, Data>()({
  session: {
    maxAge: "30D",
    token: { maxAge: "1h", rolling: "30m" },
    public({ user }) {
      return { name: user.name };
    },
  },
});
```

Use a default `defineUnauthConfig` call with named fields at the top level and inside `session`. The module selects its imports without running server code at build time. You can import the store or reuse a token policy. Don't spread fields across these two boundaries. Restart the dev server after changing the carrier, external session methods, provider registrations or resolver hooks. Nitro generates the routes, exports and declarations at startup. Editing a callback body doesn't require a restart.

Run Nitro once to generate the types for `#unauth/server`. Include `node_modules/.nitro/types/unauth.d.ts` in `tsconfig.json` alongside your server files. If you changed `buildDir`, use its `types/unauth.d.ts` instead.

For sealed sessions, set `NITRO_UNAUTH_SECRET` **at runtime** to a random deployment secret, for example the output of `openssl rand -base64 32`. Share it across instances. Changing it invalidates existing cookies. Don't put its value in your build configuration. Missing or short secrets fail closed.

For opaque sessions, add `store` to `session`. Use an `OpaqueSessionStore<SessionContents<User, Data>>` or a store factory. Import `OpaqueSessionStore` from `unauth/session` and `SessionContents` from `unauth/nitro/runtime`. See [conditional storage and transaction boundaries](opaque.md) before implementing the store. Opaque sessions don't use the sealing secret.

## Type the session once

With [provider sign-in](providers.md), use `defineUnauthConfig({ ... })`. TypeScript infers the private `user` and `data` from `signIn.account`. You can also supply these types through a typed store or a parameter annotation on `public`.

If you authenticate in your own route, use `defineUnauthConfig<User, Data>()({ ... })` as above. The first call sets the private types. The second infers the public view and any provider or catalog names. You can omit `public` entirely. A lifetime alone tells TypeScript nothing about the user.

In server code, import the types Nitro generates for your application:

```ts
import type { User, SessionData, UserSession, PublicSession } from "#unauth/server";
```

`UserSession` is the signed-in result of `sessionRequire(event)`. It contains a `User` and optional `data` of type `SessionData`. `PublicSession` is the result of `sessionPublic(event)`. Check `signedIn` before accessing a projected `user`. Without a projection, the public type has no `user` field.

These types don't validate stored data or send anything to the browser. If you emit declarations for server functions that return private sessions, export the named interfaces they use so TypeScript can refer to them.

## Keep an existing session owner

If another library manages your sessions, use `session.external` **instead of** the managed settings. A read-only integration can be as small as:

```ts
import { defineUnauthConfig } from "unauth/nitro/config";

export default defineUnauthConfig({
  session: {
    external: {
      async read(event) {
        const current = await readExistingSession(event);
        if (!current?.user) return;
        return { user: current.user, id: current.authenticatedInstanceId };
      },
    },
  },
});
```

`readExistingSession` is your adapter. If the owner creates anonymous sessions on lookup, check for its cookie first. Concurrent `sessionRead(event)` and `sessionRequire(event)` calls share a pending lookup. A subsequent call asks the owner again because it can change the session outside unauth. Return `null` or `undefined` for a guest. Throw on storage failure.

Add `create(event, contents)` to expose `sessionCreate`. For a sign-in-only integration you can supply `create` alone. Add `replace(event, previous, contents)` alongside `read` for `sessionReplace`. Type the contents to match your application, for example `{ user: User; data?: Data }`.

With [provider sign-in](providers.md), `create` receives what `signIn.account` returns. Linking and reauthentication also need `read` to return the authenticated instance and a compatible user. Reauthentication calls `replace(event, previous, { user })`, **not** `account`. Don't require `data` or `grants` in the new contents. Throw if the owner can't complete either write. The provider route doesn't interpret return values such as `false` as failures.

For replacement, `read` must return an `id` that distinguishes authenticated instances. An account ID or a guest ID that survives a new sign-in isn't enough. unauth checks the initiating ID before calling `replace` with the current session. The owner must check again atomically when it writes. It controls expiry, cookies, revocation, sign-out and disclosure. No managed `sessionPublic` or `sessionClear` is generated.

With `read`, Nitro derives `UserSession`, `User` and `SessionData` from the owner’s signed-in result. `SessionData` is `never` if the result has no `data` field. A create-only owner gets no read types. External owners control disclosure, so Nitro doesn't generate `PublicSession` for them.

## Sign in and disclose only the public view

For [provider sign-in, linking and reauthentication](providers.md), use `signIn` in the same file. For your own authentication method, call `sessionCreate` directly:

```ts
import { sessionCreate, sessionPublic } from "#unauth/server";
import { defineHandler } from "nitro";

export default defineHandler(async (event) => {
  const { user, tenant } = await authenticate(event);
  await sessionCreate(event, { user, data: { tenant } });
  return sessionPublic(event);
});
```

`authenticate` is your application’s sign-in check. Protect state-changing routes against cross-site requests. Never accept the user, tenant or grants directly from an unverified request. If the sign-in query also supplies authorization evidence, [include grants in the first session write](providers.md#include-grants-in-the-first-session-write).

`sessionPublic(event)` returns `{ signedIn: false }` for a guest. Here it returns `{ signedIn: true, user: { name } }` after authentication. Without `public`, it returns only `{ signedIn: true }`. The callback receives `user` and `data`, never the credential or grants. Construct a new object with the fields you want to disclose. Returning `user` as is can disclose private fields even if its TypeScript type omits them.

To include [selected grants or exact decisions](../z/nitro.md#choose-what-the-browser-may-know) in the same response, configure `authz.public` separately. Calling `sessionPublic(event)` alone never runs it.

## Work with the private session

Import individual functions or `session` from `#unauth/server`. For example, `session.require(event)` is `sessionRequire(event)`. Never return the private session to a browser.

| Operation | Effect |
| --- | --- |
| `sessionRead(event)` | Read the current session or return `undefined`. Reuse the request's lookup. |
| `sessionRequire(event)` | Read it or throw an HTTP `401` if no one is signed in. |
| `sessionCreate(event, { user, data?, grants? })` | Establish a fresh session. Doesn't revoke an earlier one. |
| `sessionUpdate(event, { data?, grants? }, { renew? })` | Replace the supplied fields, not the user. Omit `grants` to keep the snapshot. Pass `grants: undefined` to remove it. |
| `sessionRotateToken(event, { renew? })` | Issue a new credential for the same session. |
| `sessionReplace(event, { id }, { user, data?, grants? })` | After reauthentication, check the initiating session ID and establish a fresh session. No implicit data or grant carryover. |
| `sessionClear(event)` | Clear the cookie. With an opaque store, revoke the presented credential too. |

Change a managed session through its operations, such as `session.update(event, edit)` or `sessionUpdate(event, edit)`. Assigning to a property of a returned session doesn't update the managed session.

`session.maxAge` limits the whole authenticated interaction. `token.maxAge` limits each credential. Omit `token` for one deadline and no automatic renewal. Updates and rotation preserve expiry unless you pass `{ renew: true }`. Rolling renews on the first eligible cookie read per request. `true` checks every request. A duration checks the age of the **current credential**. Sealed edits issue a new credential and restart this clock. Ordinary opaque edits don't. Renewal never moves the absolute deadline.

A sealed read needs no store. Its cookie grows with the data, including grants. An opaque read normally needs one store lookup. An edit adds a conditional write. Rolling can add a credential change and a response cookie on either carrier.

Clearing or rotating a sealed cookie **does not invalidate retained copies**. The application owns revocation checks. For sealed replacement, `beforeReplace(event, { previous, next })` can record succession or throw before delivery. Don't call the same session utilities inside this hook. For opaque replacement, the store must implement atomic `replace`. A plain key-value store cannot provide this guarantee. No server write proves the browser received the new cookie.

## Change tenants without carrying over access

If grants depend on the active tenant, changing `data` alone leaves the old tenant's grants in place. After verifying that the user can switch, replace or remove the snapshot in the **same update**:

```ts
// The next authorization check must get evidence for the new tenant.
await sessionUpdate(event, { data: { tenant }, grants: undefined });
```

This keeps the user, session ID and expiry. It costs the same session write as changing `data` alone. Construct the edit on the server. JSON drops `undefined`, which would turn removal into omission.

If you already have the new tenant's evidence, pass fresh `grants` instead. You can share an application function that calls `authz.issue` between [provider sign-in](providers.md#include-grants-in-the-first-session-write), your own sign-in routes and tenant changes. Pass the catalog reader into the function so it doesn't import `#unauth/server` back into the config.

Removing the snapshot doesn't revoke permissions or invalidate earlier sealed cookies. A [request resolver](../z/nitro.md#resolve-access-for-a-request) must obtain sufficient evidence or stop. If each tab needs a different tenant, verify the selection on each request instead of changing a shared session.
