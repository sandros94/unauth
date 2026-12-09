# Nuxt 4 playground: opaque sessions, no grants

The traditional server-rendered application, on the unauth module `unauth/nuxt`. It is the same blog as [`nuxt-4`](../nuxt-4): they differ only by where the session and the permissions are kept.

- **The session lives in the database.** `session.kind: "opaque"`: the cookie carries a random token, the `sessions` table holds the session under the token's hash (`session.store` in [`server/unauth.config.ts`](./server/unauth.config.ts), over drizzle and PGlite under `.data/pglite`). The store follows the request's transaction (`useDB(event)`), so `DELETE /api/me/identities/:provider/:subject`, `DELETE /api/me` and linking GitHub write the account and the session as one unit. Signing out deletes the row.
- **No grants.** Every gated request asks the `statements` table, so a role changed by an admin applies on the user's very next request, with no new sign-in.
- **Stored roles.** Beside the presets of the catalog (`reader`, `author`, `editor`, `admin`), an admin creates and edits roles kept in the `roles` table, and assigns them like a preset. Editing a role changes what every holder may do, on their next request. A role is checked with `validateRole` before it is written, an assignment with `validateStatement`.
- **Answers, not the engine, in the browser.** The page gets the answers to what it declares (`usePermissions` in [`app/app.vue`](./app/app.vue) and [`app/pages`](./app/pages)), never a statement, the catalog or code of `unauth/z`.

`authz.statements` reads, in one query, the statements of the user at the places asked, narrowed to the values that can bear on the question when the module says which, with the stored roles they assign and every role those reference. This application has no groups: a user's statements are only their own.

Kept from before: password register and login, GitHub sign-in and linking, unlink, delete account, the list of a user's live sessions (`/api/me/sessions`) and "who am I" (`/api/me`) in one query that also checks the session.

## Database round trips

- A page load signed out: none.
- A page load signed in: two, at server render. The session row, then one read of the statements, which answers the page's questions. A read past half of `idle` adds one `UPDATE` that extends the session.
- The posts, for someone who may read them: three more at server render. They come through `useApiFetch("/posts")`, the application's own `useFetch` made with the module's add-on, which is a request of its own inside the render: the session row again, the statements for `post:read`, then the posts. The browser does not fetch them again.
- A gated route: two (the session row, then the statements), before its own queries.

## Run

```sh
pnpm install
pnpm dev:prepare
pnpm dev:nuxt-opaque
```

Run from the repository root. The server migrates the database at start and, when it is empty, creates the account `admin` with password `pw`, holding `admin`. GitHub needs the variables of [`.env.example`](./.env.example) in `.env`.

After changing [`server/db/schema.ts`](./server/db/schema.ts), run `pnpm db:generate` in this folder, remove `.data/pglite` and restart the server.
