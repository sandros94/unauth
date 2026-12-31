# Nuxt 4 playground: opaque sessions and a blog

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

## Try a role change without signing in again

Use two browser profiles so each keeps its own cookie. For a temporary demo, start the app from the repository root with `NUXT_DB_DATA_DIR=memory:// pnpm dev:nuxt-opaque`. Restarting discards that in-memory database.

1. Before starting the server, set `NUXT_BLOG_ADMIN_PASSWORD` in the playground's `.env` to a new random password. On startup the app creates a local `blog-admin` account only if no password account uses that username. It never promotes an existing account or resets its password. For a persistent database, remove the setting after setup so deleting or unlinking the account won't recreate it at restart.
2. In one profile, sign in as `blog-admin`. Click **Open blog**, then **List users and roles**.
3. In the other profile, register a new user and click **Open blog**. Every new account starts as a `reader`. Readers see drafts as well as published posts.
4. As the administrator, click **Reload users and roles** and change the new user's role to `author`. In the other profile, click **Refresh blog** and save a draft. An author can't publish it.
5. Assign `editor`. Refresh the author's blog and click **Publish**. The account and cookie haven't changed.
6. As the administrator, create a custom role named `desk` with entries `post:*`. Click **Save role**. Open the directory again and create `contributor` with entries `desk`. Assign `contributor` to the other user. Save another draft in that profile.
7. Edit `desk` to use `post:*, -post:publish`. Try **Publish** in the other profile without refreshing. The button can be stale, but the server refuses the request. Reopen the blog to see the updated controls.
8. Try changing `desk` to `contributor`. The app refuses the cycle. `contributor` still gets the previous `desk` permissions.

**Keep at least one administrator.** Anyone with `user:manage` can assign any role, including `admin`, and can change their own access. This example has no last-administrator protection. Give `user:list` as well for access to the directory UI.

Run `pnpm --dir playgrounds/nuxt-4-opaque test:blog` to check the HTTP workflow with in-memory PGlite and a temporary password. It checks denials, two active sessions, edits to a shared role, concurrent demotions and account deletion. Deletion leaves posts in place but removes the author's ID.

### Where access comes from

```text
opaque cookie → live session + account + role dependencies → reader.with({ subject, rules }) → can(permission)
```

[The server catalog](./server/blog.ts) defines four presets. `reader` gives `post:read`. `author` adds `post:draft`. `editor` adds `post:publish`. `admin` gives all five permissions, including `user:list` and `user:manage`. The app stores one role name on each user. A custom role can include permissions, presets, other custom roles and matching wildcards (`*`, `post:*`, `*:publish`). A leading `-` subtracts an entry. For example, `*, -user:*` gives all post permissions without directory access. An empty role gives no access.

[The access check](./server/utils/blog.ts) uses one recursive query. It starts at the user identified by the live session and follows only that user's assigned role and its dependencies, including subtracted roles. SQL selects definitions without interpreting them. `UNION` visits each definition once even if two roles share a dependency.

For a preset the app reuses `authz` from `#unauth/server`. For a custom role it combines the same static declarations with the selected definitions using `read(defineCatalog(...))` from `unauth/z`. Both readers evaluate one assignment to the account. Keeping the roles intact lets the engine apply each subtraction at the role that declares it. There are no grants, cached assignments or changes to the library. Each new request sees committed changes. Missing or invalid definitions stop the operation.

[Saving a role](./server/api/roles/[name].put.ts) checks `user:manage` against the current definitions before validating the proposed catalog with `defineCatalog`. The app checks all custom definitions on these infrequent writes, including roles that refer to the edited role. Cycles, unknown entries, conflicts such as `reader, -reader` and attempts to replace presets return `422` without changing the saved definitions.

Blog writes require a matching origin. The app reads the body before opening the transaction, then checks current access and makes the change together. PGlite serializes these transactions on one connection. Don't rely on that with a pool of Postgres connections. Use serializable transactions with retries or lock all records that can affect the decision and the role limits.

[The blog panel](./components/BlogPanel.vue) receives posts and selected button answers from `GET /api/blog`. Without `post:read` it gets no posts. `GET /api/posts` requires `post:read`. Each write checks its own permission, even if a stale page still shows the button. The [directory](./components/BlogDirectory.vue) asks for users and custom role definitions only on demand. Only managers get the edit options. The page doesn't fetch permissions separately, ship the evaluator or add access to `/api/session`.

### Request and storage costs

PGlite runs in the server process, so there are no database network round trips. Counts below exclude transaction boundaries. A rejected access check needs at most one query. A missing cookie needs none. The optional admin setup checks one username and, on creation, inserts a user, identity and password hash in one transaction.

| Action | Browser requests | Local statements and response size |
| --- | --- | --- |
| Load the account page | No extra request for the blog | No blog lookup or blog data in the page payload |
| Open or refresh the blog | One | One live-access query, then one posts query if allowed. Three booleans and up to 20 posts with titles of at most 200 characters. |
| Load older posts | One | One access query and one page of up to 20 posts |
| List users and roles or page through users | Two | Each request checks access and runs one list query. Up to 20 account IDs, display names and role names, plus all custom roles and their entries. |
| Save a draft, publish, assign or edit a role | One write | One access query and one mutation. Assigning a custom role adds one existence query. Editing or creating a role adds one query for all custom definitions. The response describes only the change. |

Saving a draft or custom role, or changing your own assignment, also refreshes the blog once. Publishing and changing someone else's assignment update the display from the write result. The app accepts up to 32 custom roles with 16 distinct entries each. The server's live-access query and catalog preparation grow with the reachable definitions and their entries, not the number of users. The directory and write validation use all definitions within that limit. The queries check one extra row to reject overflow rather than use a partial catalog.

## What the store guarantees

[The session definition and store](./server/utils/session.ts) use one row and one accepted token per session. A session lasts at most 30 days. Seven days without recorded activity ends it earlier. Linking and unlinking count as activity. Background reads do not. This example does not enable automatic token renewal.

`create(data)` inserts a new session. Signing in clears the presented token first. `rotate` changes the token hash and keeps the session ID. `replace` changes both in a single conditional update. `end` removes the expected session. Each conditional change checks the hash, session ID, version and deadline in the database statement. A concurrent change can make the operation fail. See [opaque session semantics](../../docs/1.authn/2.sessions/2.opaque/2.store.md) for stores that accept multiple credentials.

On the server, the app's own `useAuthSession(event)` binds a handle without a lookup. Reading `record` retrieves the session. Routes that already query account data can instead include the credential checks in their own query. `/api/session` and `/me` share [one profile query](./server/utils/profile.ts). Each request with a usable token takes one database call. `/me` still requires sign-in. The [session list](./server/routes/sessions.get.ts) also takes one call. They do not send the token hash to the browser.

[The transaction wrapper](./server/utils/transaction.ts) gives the account and session operations the same database transaction. It isolates the provisional session handle and buffers its cookie until commit. Keep session work inside the callback and don't reuse a handle from outside it. A rollback discards the buffered cookie. After commit, delivery can still fail. GitHub linking keeps the provider round trip outside the transaction. The generated callback reads the session to compare it with the initiating session ID. The app reads it again inside the transaction before linking and rotating. This costs one more lookup than the old hand-written callback. It keeps the write conditional on a live session even if another request changed it after the first check.

## Existing installations

[The startup plugin](./server/plugins/migrate.ts) applies [migrations](./server/db/migrations) before serving requests. The session migration adds nullable columns. Earlier sessions lack the new version and deadlines, so users must sign in again. Account data and old rows remain in `.data/pglite`. Stop older servers before migrating so they cannot keep accepting old credentials.

The [blog migration](./server/db/migrations/20261228114131_blog/migration.sql) adds `blog_posts`, `blog_roles` and a `users.role` column. Existing accounts become readers without replacing identities, credentials or sessions.

After changing [the schema](./server/db/schema.ts), run `pnpm db:generate` in this folder and review the SQL before restarting. Do not remove the database.
