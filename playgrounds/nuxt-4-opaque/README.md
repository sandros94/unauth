# Nuxt 4 playground: opaque sessions

The browser holds a random token. Postgres holds the session and a hash of the token. This example runs on Nuxt 4.7 with Nitro 3 and uses Drizzle with embedded PGlite. Run from the repository root:

```sh
pnpm install
pnpm dev:prepare
pnpm dev:nuxt-opaque
```

Register with a username and password. Sign in from another browser and list the two sessions. Sign out of one and check that the other still works. Deleting the account revokes both.

[The Nuxt module configuration](./server/unauth.config.ts) registers GitHub and connects the app's existing opaque session through `session.external`. Password and provider sign-ins both use `sessionCreate`. The app keeps its inactivity policy, transaction handling and profile query. It also controls what appears in the page.

[The page](./app.vue) calls `await useAuthSession()` without an event. Its [session endpoint](./server/api/session.get.ts) returns `{ signedIn: false }` for a guest. Otherwise it sends only the account ID and the linked identities' provider, subject and name. The page reuses the server result at hydration. A failed check offers a retry instead of showing the sign-in form.

For GitHub, set `NUXT_UNAUTH_ORIGIN` to the exact origin you open. Replace the old `NUXT_PUBLIC_ORIGIN` and `NUXT_GITHUB_*` settings with the names in [`.env.example`](./.env.example). Signing in starts a new session. To connect an identity to the current account, use the button that posts `intent=link`.

`pnpm --dir playgrounds/nuxt-4-opaque test:sessions` builds Nitro's Node middleware and exercises the HTTP routes against in-memory Postgres. It simulates GitHub's token and profile responses and checks rotation on link and unlink. It does not need GitHub credentials or the development database.

## What the store guarantees

[The session definition and store](./server/utils/session.ts) use one row and one accepted token per session. A session lasts at most 30 days. Seven days without recorded activity ends it earlier. Linking and unlinking count as activity. Background reads do not. This example does not enable automatic token renewal.

`create(data)` inserts a new session. Signing in clears the presented token first. `rotate` changes the token hash and keeps the session ID. `replace` changes both in a single conditional update. `end` removes the expected session. Each conditional change checks the hash, session ID, version and deadline in the database statement. A concurrent change can make the operation fail. See [opaque session semantics](../../docs/session/opaque.md) for stores that accept multiple credentials.

On the server, the app's own `useAuthSession(event)` binds a handle without a lookup. Reading `record` retrieves the session. Routes that already query account data can instead include the credential checks in their own query. `/api/session` and `/me` share [one profile query](./server/utils/profile.ts). Each request with a usable token takes one database call. `/me` still requires sign-in. The [session list](./server/routes/sessions.get.ts) also takes one call. They do not send the token hash to the browser.

[The transaction wrapper](./server/utils/transaction.ts) gives the account and session operations the same database transaction. It isolates the provisional session handle and buffers its cookie until commit. Keep session work inside the callback and don't reuse a handle from outside it. A rollback discards the buffered cookie. After commit, delivery can still fail. GitHub linking keeps the provider round trip outside the transaction. The generated callback reads the session to compare it with the initiating session ID. The app reads it again inside the transaction before linking and rotating. This costs one more lookup than the old hand-written callback. It keeps the write conditional on a live session even if another request changed it after the first check.

## Existing installations

[The startup plugin](./server/plugins/migrate.ts) applies [migrations](./server/db/migrations) before serving requests. The session migration adds nullable columns. Earlier sessions lack the new version and deadlines, so users must sign in again. Account data and old rows remain in `.data/pglite`. Stop older servers before migrating so they cannot keep accepting old credentials.

After changing [the schema](./server/db/schema.ts), run `pnpm db:generate` in this folder and review the SQL before restarting. Do not remove the database.
