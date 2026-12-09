# nuxt-auth-utils playground: authorization beside another module's sign-in

The flat blog of `playgrounds/nuxt-4`, with the sign-in of [`nuxt-auth-utils`](https://github.com/atinux/nuxt-auth-utils) and the authorization of the unauth module `unauth/nuxt`. It shows that the module can own authorization alone, with `session.kind: "external"`, while another module owns who is signed in.

## Who provides what

|  | `nuxt-auth-utils` | `unauth/nuxt` |
| --- | --- | --- |
| Session | its sealed cookie `nuxt-auth-session`, 8 hours (`runtimeConfig.session.maxAge`) | none (`session.kind: "external"`) |
| Server | `setUserSession`, `getUserSession`, `clearUserSession`, `hashPassword`, `verifyPassword` | `getUser`, `requireUser`, `authorize`, `answers`, `could`, `withUnauthErrors`, `defineUnauthConfig` |
| Routes | `GET` and `DELETE /api/_auth/session` | `GET /api/_unauth/session`, `POST /api/_unauth/answers` |
| Browser | `useUserSession()`: the user, `fetch()`, `clear()` | `usePermissions()` |

`nuxt.config.ts` sets `unauth.session.kind: "external"` and the catalog under `unauth.authz`. `server/unauth.config.ts` holds two functions. `session.user` tells the module who is asking: it reads the session of `nuxt-auth-utils`. `authz.statements` reads the statements of that user from SQLite. The application's own routes are `POST /auth/login`, and under `/api`: `GET` and `POST posts`, `POST posts/:id/publish`, `DELETE posts/:id`, `GET users`, `PUT users/:id/role`.

## The model

Permissions `post:read`, `post:draft`, `post:publish`, `user:list`, `user:manage`. Presets `reader`, `author` (reader and `post:draft`), `editor` (author and `post:publish`), `admin` (everything). No places, no grants: every gated request reads the statements, so a role changed by someone else holds on the next request of the user it changed.

| Route                         | Needs                 |
| ----------------------------- | --------------------- |
| `GET /api/posts`              | `post:read`           |
| `POST /api/posts` (a draft)   | `post:draft`          |
| `POST /api/posts/:id/publish` | `post:publish`        |
| `DELETE /api/posts/:id`       | `post:publish`, fresh |
| `GET /api/users`              | `user:list`           |
| `PUT /api/users/:id/role`     | `user:manage`, fresh  |

The page shows the signed-in user's role (`roles`, added to `GET /api/_auth/session` by its `fetch` hook in `server/plugins/session.ts`), the posts, the publish and remove buttons with `can()`, the draft form with `can()`, and the people panel with `can()`.

## Run

```sh
pnpm --dir playgrounds/nuxt-auth-utils dev --port 4105 --host localhost
```

From the repository root, after `pnpm install` and `pnpm dev:prepare`. In development Nuxt generates an `appSecret`. A build needs `NUXT_APP_SECRET` (see `.env.example`). The database is SQLite at `playgrounds/nuxt-auth-utils/.data/blog.sqlite`, through Nitro's `useDatabase`, seeded at the first request when empty. Remove the file and restart to reset it.

Seeded people, every password `pw`: `admin` (admin), `erin` (editor), `alex` (author), `rose` (reader).

## What it shows

1. **nobody-is-refused.** Without a session, the six gated routes answer `401` with `ERR_AUTHN_UNAUTHENTICATED` and set no cookie. The module's state is `{ user: null }` and every answer `false`. A wrong password is a `401`.
2. **admin-may-everything.** admin lists the posts, drafts one, publishes it, removes it, lists the people, sets a role. A role that is not a preset is a `422`.
3. **reader-only-reads.** rose reads the posts and is refused `403` on the five other routes.
4. **role-change-next-request.** admin makes rose an author: her next request drafts, with the same cookie. Back to reader, she is refused again.
5. **answers-in-order.** erin's `POST /api/_unauth/answers` answers in the order asked, both ways, with her role at the root. An unknown permission is a `400` with `ERR_AUTHZ_PERMISSION_UNKNOWN`.
6. **render-carries-answers.** The server render of `/` shows erin's publish button and draft form, not rose's, and each role. No statement is in the page.
7. **sign-out-reaches-authorization.** erin signs out with `DELETE /api/_auth/session`: her next gated request is a `401` and the module's state is `{ user: null }`.

## Database round trips

Measured with a query trace. Reading the cookie of `nuxt-auth-utils` needs no query.

- **A page render, signed in**: three, with no request to the module's API. One read of the statements answers everything the page asks (`usePermissions`). The posts come through `useAuthAsyncData`, a request of its own inside the render: one more read of the statements for its gate, then the posts. `nuxt-auth-utils` makes its own request to `GET /api/_auth/session` inside the render (its `server-first` load strategy), with one query, the user's roles.
- **A page render, signed out**: none. The same request of `nuxt-auth-utils`.
- **A gated request**: one read of the statements, then the route's own work (`GET /api/posts`: two, `POST /api/posts/:id/publish`: two).
- **A refused request**: one, the read of the statements.
- **`POST /api/_unauth/answers`**: one. Signed out: none.
- **`GET /api/_unauth/session`**: none, nothing in `client` asks.
- **Sign-in** (`POST /auth/login`): one, the person by name.

The payload of a signed-in render holds the user twice, once in each module's state, and the answers to the page's questions. Neither the catalog nor any code of `unauth/z` is in the browser bundle.

## Signing in and out in the browser

The module's browser state is filled at server render, from `user`. With `session.kind: "external"` a sign-in or a sign-out happens in `nuxt-auth-utils`, so the page tells the module with `usePermissions().refresh()`. It fetches the module's whole state again, then asks what the mounted needs still lack:

- **Sign-in**: `POST /auth/login`, `refresh()` of the permissions (`GET /api/_unauth/session`, then `POST /api/_unauth/answers`), `fetch()` of `nuxt-auth-utils` (`GET /api/_auth/session`), then on the posts page `POST /api/_unauth/answers` for its questions and the posts. Six requests, with no page load. The permissions come first, so the signed-in view appears with its answers.
- **Sign-out**: `clear()` of `nuxt-auth-utils` (`DELETE /api/_auth/session`), then `refresh()` (`GET /api/_unauth/session`). Two requests, no query. The page empties what it loaded for the person who left.
- **A role change of the signed-in user**: the same `refresh()`. Two requests where a session of the module needs one, since the module cannot tell that the user stayed the same.

A full page load after `POST /auth/login` (`navigateTo("/", { external: true })`) is the cheaper sign-in: two requests and three queries, the render answering everything from one read of the statements. Which one to use is the application's choice.

## Where the two modules got in each other's way

- **Auto-imports.** Both modules registered `setUserSession` and `clearUserSession` on the server and `useUserSession` in the app. Nuxt warned `Duplicated imports` and kept the first on the server (`nuxt-auth-utils`'s), the last in the app (the module's). The plugins of `nuxt-auth-utils` import `useUserSession` from `#imports`, so they got the module's. With `session.kind: "external"` the module now registers none of them, and none of `useUnauthSession`, `signInHooks`, `refreshGrants`: no warning is left.
- **An empty cookie for every visitor.** `getUserSession` of `nuxt-auth-utils` seals a new, empty session into the response when the request has no cookie. The module asks `user` at every render and every gated request, so a plain `session.user` answering with `getUserSession` set a `nuxt-auth-session` cookie for every visitor. `session.user` checks the cookie first, as `nuxt-auth-utils`'s own `GET /api/_auth/session` does.
- **Two `User` types.** `#auth-utils` and `#unauth` each declare a `User`. `shared/types/user.d.ts` augments both with the same fields, so `user` returns one as the other.
- **`Preset` and `Permission` in `shared/`.** The module's generated types reached the app and the server, not `shared/`: there `Preset` was `never`. The module now registers them for shared code too, and `shared/utils/people.ts` types its roles with `Preset`.
- **No clash**: config keys (`auth`, `unauth`), runtime config (`session`, `hash`, `oauth` against `unauth`), routes (`/api/_auth`, `/api/_unauth`), `useState` keys, plugin names, cookies (the module sets none). Both derive their keys from `appSecret`, for different purposes.
