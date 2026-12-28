# Keep the nuxt-auth-utils session and check blog permissions with unauth

`nuxt-auth-utils` signs people in and out. `unauth/nuxt` answers permission checks without a session of its own. Change a reader's role in one browser and try writing a draft in another. The server sees the change on the next request, with the same cookie.

## Run the blog

Use Node.js with `node:sqlite` and run these commands from the repository root:

```sh
pnpm install
pnpm dev:prepare
pnpm --dir playgrounds/nuxt-auth-utils dev:prepare
pnpm --dir playgrounds/nuxt-auth-utils dev --host localhost --port 4105
```

Open `http://localhost:4105`. Keep this demo local. All four accounts use the public password `pw`. Nuxt generates a development secret. A production build needs `NUXT_APP_SECRET` in the server environment.

The first login attempt seeds `.data/flat-blog.sqlite` in the playground. Changes persist across restarts. For a fresh demo without changing that file, start the dev command with `NUXT_BLOG_PATH=:memory:`. Restarting that process discards its changes.

## Try a role change

1. Sign in as `rose` (reader). You can read all posts, including drafts. You can't create one.
2. In a separate browser profile, sign in as `admin`. Under **Users**, change **Role of rose** to `author`. Keep the admin account until you've finished. Only another admin can give you that role back.
3. Reload Rose's page without signing in again. Enter a title and select **Save draft**. Like `alex`, the seeded author, Rose can now write but not publish.
4. Change Rose back to `reader`. Before reloading her page, try **Save draft** again. The server refuses the write with `403`. The page reloads the posts and removes the form.
5. Sign out and sign in as `erin` (editor). Publish Rose's draft. **Delete** permanently removes a post after confirmation. Editors can do both but can't list users or change roles.

## Follow one request

```text
nuxt-auth-session → requireUserSession(event) → user.id
  → SQLite role assignment → authz.with({ subject, rules }) → can(permission)
  → operation and selected answers → useAuthz(() => data.value?.access)
```

[Login](server/routes/auth/login.post.ts) verifies the password with `nuxt-auth-utils` and writes only the user's ID and name to its eight-hour session. The [page](app/pages/index.vue) uses `useUserSession()` and the native `GET` and `DELETE /api/_auth/session` routes. Sign-out clears the browser cookie and the page data. It doesn't revoke a retained copy of the sealed cookie.

[The unauth configuration](server/unauth.config.ts) declares only the catalog. There are no places, grants, generated session routes or separate access endpoint. [Every protected handler](server/utils/access.ts) reads the signed-in user's one current role from `statements`. It checks the permission and runs the operation in the same SQLite transaction. Writes use `BEGIN IMMEDIATE` so a role change can't slip between the check and the write. A missing session gets `401`. A signed-in user without permission gets `403`.

| Request                       | Required permission | Answers returned with the data            |
| ----------------------------- | ------------------- | ----------------------------------------- |
| `GET /api/posts`              | `post:read`         | `post:draft`, `post:publish`, `user:list` |
| `POST /api/posts`             | `post:draft`        | None                                      |
| `POST /api/posts/:id/publish` | `post:publish`      | None                                      |
| `DELETE /api/posts/:id`       | `post:publish`      | None                                      |
| `GET /api/users`              | `user:list`         | `user:manage`                             |
| `PUT /api/users/:id/role`     | `user:manage`       | None                                      |

[BlogBoard.vue](app/components/BlogBoard.vue) reads the posts response's decisions to show controls. [useCheckedFetch](app/composables/useCheckedFetch.ts) loads users only when `user:list` is `true`. A second `useAuthz` reads `user:manage` only from the users response. Each answer contains a permission and a boolean, never a rule or witness. Open pages keep their last answers until refreshed. The server never trusts those answers.

## What it costs

SQLite runs in the same process, with **no network storage round trips**. Counts below exclude initial schema creation, seeding and transaction control statements.

- Sign-in makes one `POST` with one indexed account lookup and one password check, then loads the page. Sign-out makes one `DELETE` and no database query.
- Loading `/` makes one browser request for HTML. Server rendering calls the native session endpoint internally without a database query. For a signed-in user it also calls the posts route, then the users route only for an admin. That's two SQLite statements for the posts and two more for the directory. Hydration reuses the results.
- Each protected request reads one assignment by subject, then runs one query or write if allowed. A permission refusal stops after the assignment read. Missing cookies cost no query.
- A post change makes one browser request and one posts refresh. A role change also refreshes users if still allowed. If the refreshed posts first confirm directory access, the directory loads then too.
- The cookie and session response grow with the user identity, not the role assignments. The page lists all posts and, for admins, all users. Response bytes grow with those rows, the caller's role label and three exact answers for posts plus one for users. `authz: "all"` ships the evaluator and full catalog in the client bundle. Local checks make no requests.

## Verify the example

```sh
pnpm --dir playgrounds/nuxt-auth-utils typecheck
pnpm --dir playgrounds/nuxt-auth-utils test:blog
```

[The HTTP test](test/blog.mjs) builds a production Nitro 3 listener, uses in-memory SQLite and generates a temporary app secret. It checks native session ownership, refused requests, the rendered controls, publishing, deletion and role changes without signing in again.
