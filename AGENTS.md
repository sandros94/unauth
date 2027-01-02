# unauth

unauth provides authentication and authorization tools for the web. It targets Node, Deno, Bun, workers and edge runtimes through Web APIs.

- `unauth/n`: sign-in flows and provider presets (`unauth/n/providers/<name>`).
- `unauth/session`: sealed (JWE) and opaque sessions. See `docs/1.authn/2.sessions/2.opaque/` for deadlines, conditional storage, transaction boundaries and migration.
- `unauth/nitro`: Nitro 3 module. `unauth/nitro/config` defines `server/unauth.config.ts`. The module generates `#unauth/server`, its declarations and unfiltered sign-in routes for configured providers. `authz.catalog` takes plain declarations and generates a typed `authz` reader independently of sessions. `authz.resolve` adds `authz.for(event)` and `authz.reset(event)`. Keep request reuse separate from `authz.with(evidence)` and application-owned freshness. See `docs/3.frameworks/2.nitro/` for sessions, providers and permissions.
- `unauth/nuxt`: Nuxt 4.7 and 5 integration. Use `unauth/nuxt/config` and handlers from `nuxt/server`. Detect the selected builder with `getNitroVersion(nuxt)`. Both Nitro 2 and 3 use the server generator in `src/nitro/_internal/server.ts`. Nuxt needs its declarations in both the server and app TypeScript projects for `$fetch`. Never import the server module or configuration at runtime in Vue. `unauth.authz` defaults to `"server"`. For `"catalog"` and `"all"`, `src/nuxt/_internal/catalog.ts` reads static declarations without executing server code. Publish the entire vocabulary through `#unauth/catalog`, never a subset inferred from Vue usage. Only `"all"` adds `useAuthz`, `$can` and `$could`. Keep `src/nuxt/runtime/access.ts` independent of Vue. The generated composable in `src/nuxt/_internal/access.ts` owns reactivity. Never fall back from a local view to shared access or fetch inside a check. See `docs/3.frameworks/3.nuxt/`.
- Configuration hooks take one object. Keep `event` and any `session` or `authz` capabilities separate from `identity` and `query`. External session methods and generated operations stay event-first. In Nuxt, auto-import `defineUnauthConfig`, `isUnauthError` and configured `session*` functions on the server only. Keep `session` and `authz` imports explicit. Never use generated operations in the configuration or its dependencies.
- In `"all"` mode, `#unauth/addons` exposes `fetchAccess` and `asyncDataAccess`. Only explicit `true` permits loading. Keep application data identity, cache keys and workspace changes out of the addons. Don't replace Nuxt's default cache callback because that disables cleanup of unused keys.
- Nuxt session endpoints: `src/nuxt/_internal/endpoints.ts` resolves path and ownership. Only managed sessions get generated handlers. Only `"all"` with `authz.public` adds access to the generated response. Keep generated server templates valid JavaScript because Nitro 2 can skip transpilation inside `node_modules/.cache`. Check `$fetch` inference on Nitro 3 too. Nuxt can emit bare imports for handlers in the build directory.
- `useAuthSession()` shares the accepted `unauth:view` snapshot with `useAuthz()`. Generate Vue code in `src/nuxt/_internal/session.ts`. Keep response validation and cookie handling in `src/nuxt/runtime/session.ts`. The `sessionCookies` addon is for sequential trusted local requests. Verify middleware, page and error cookies on both builders. In the opaque playground, explicitly import the server utility `useAuthSession(event)` so Nuxt's app project doesn't resolve it to the Vue composable.
- `src/nuxt/_internal/session-fetch.ts` injects `$sessionFetch(route, options)` without changing `$fetch`. A successful local request must return public session JSON directly. Replace the shared snapshot without starting a session GET. During private SSR, forward only managed session cookies automatically. Applications handle additional cookies in `onResponse` and order their own mutations.
- `unauth/token`: opaque tokens.
- `unauth/z`: the authorization engine under development. Read `spec/UNAUTHZ.md` before working on it. Grants transport selected evidence, not decisions. Preserve covered answers across JSON, including scheduled rules, contributing routes and policy boundaries. Keep evidence routing and cache fallback in the application.
- `unauth/z/digest`: optional catalog comparison. Keep hashing out of `unauth/z` and migration policy in the application.
- `unauth/jwk`, `unauth/jws`, `unauth/jwe`, `unauth/utils`, `unauth/dpop`, `unauth/error`: related tools from `unjwt` and `unsecure`. Password hashing and passkey verification belong to applications. See `docs/1.authn/4.how-to/`.

## Where unauth's responsibility ends

unauth computes answers from the inputs it receives. The application decides which permissions an operation requires, when to check them and how to act on the result. It owns its data, how it connects the tools to storage and how changes propagate.

Enforce what each operation can guarantee from its inputs alone. If a guarantee depends on application policy or how callers wire tools together, explain what the application must do rather than imposing one design on every caller.

## Authorization

`spec/UNAUTHZ.md` defines semantics, not a TypeScript API. Flag conflicts and open questions rather than silently deciding them in code. Keep `spec/experimental/` separate. The model must not refer to experimental material.

Start with the caller's question. Use the smallest API that answers it. There is no compatibility requirement for an earlier unreleased authorization design. Check the behavior against independent expected outcomes, not an earlier implementation. Keep application-specific concepts in examples, not in the model. Put application guides in `docs/2.authz/` and link to runnable examples in `playgrounds/` or `spec/examples/`. The UnAuthZ companion explains decisions with examples. Link to the working specification rather than maintaining a second copy.

Before merging authorization changes, verify realistic examples and playgrounds from sign-in through server-side enforcement, including refused operations and changes to access. Exercise simple and complex cases. Do not copy one application's policy into the library.

## Invariants

- Before adding anything that reads, fetches or sends, state its cost: storage round trips, client-to-server requests, bytes and what each grows with. Bound client data by what the page asks, not by what the user holds.
- Keep queries, query builders and storage bindings out of the library. Don't fetch unrelated holdings to filter in memory. Return plain values that an application can use in its query and show the query in the docs.
- Use Web APIs only in library runtime code. Node APIs are allowed in tests, build-time code and playgrounds.
- A refusal is an `UnauthError` with a stable `code`, a `cause` shaped as `UnauthErrorCauseMap` declares it and a `status` hint. The message is for logs. It must not be the only carrier of meaning.

## Commands

- `pnpm install`, then `pnpm dev:prepare`: stub the build, generate the Nitro playground's server declarations, prepare the Nuxt playgrounds and install the pre-commit hook (stub, lint, typecheck). Keep Nuxt preparation out of install hooks. The playgrounds need `unauth/nuxt` stubs first. Repeat `dev:prepare` after adding or renaming a Nuxt server util, before running type-aware lint.
- `pnpm dev:docs` runs the Undocs site. `pnpm docs:build` builds it in `docs/.output/`. Configure the landing page in `docs/.config/docs.yaml`. Keep the introduction and installation under `docs/0.getting-started/`. Numeric prefixes order the sections and their pages. Group related tasks in nested directories with `.navigation.yml` and a useful `0.index.md`. Give each task a direct route. Set icons on both groups and pages. Introduce authentication and authorization in plain language before showing the APIs. Use Alice and Bob in introductory examples, then Jane Doe if a third person is needed. Keep the original names when referring to specific walkthroughs. Inside the site, link to routes without prefixes or `.md`. In repository READMEs, link to actual files. Test runnable snippets with the package version the guide installs.
- `pnpm test` or `pnpm vitest run <path>`: run tests. This does not run lint or typechecking.
- `pnpm test:examples`: typecheck and run the in-process H3 walkthroughs under `spec/examples/`. Keep shared session and access code in `application/`, SQLite queries in `storage/` and platform policy in `platforms/`. The SQL comparison covers direct sources in one policy, not arbitrary nested routes.
- `pnpm test:playgrounds`: run the three Nuxt blog suites, Nitro, Chat, Cloud and Files access checks, then draft and opaque session checks. The builds for each app must run sequentially. Use in-memory stores and simulated services only.
- `pnpm test:nitro`: pack the library and install it in a temporary Nitro app. Requires `tar` to read dependency versions from the packed manifest because the app has no workspace catalog. Build sealed, opaque and external sessions, simulated provider flows, a standalone catalog and request authorization. Check generated utilities, downstream declaration use and HTTP behavior. `test/nitro/fixture/*.template` files become consumer sources only in the isolated app.
- `pnpm test:nuxt`: use `test/pack.mjs` as in `test:nitro`. Test isolated Nuxt 4.7.0 consumers on both builders and Nuxt 5.0.0-alpha.1 on Nitro 3. Check types, declaration consumers, production HTTP, credentials, projection and rejected Vue imports. Keep the final HTTP success assertion. Nitro 2 can log an uncaught startup error and still exit with code 0.
- `pnpm --dir playgrounds/nitro test:access`: build the standalone Nitro playground and check password sessions, notebook access, workspace switches and conditional writes over HTTP with in-memory SQLite.
- `pnpm --dir playgrounds/nuxt-4-opaque test:sessions`: check opaque sessions over HTTP against in-memory PGlite.
- `pnpm --dir playgrounds/nuxt-4 test:drafts`: build a Nuxt test listener and check draft sharing over HTTP with in-memory SQLite.
- `pnpm typecheck`: check the library and tests. `pnpm typecheck:playgrounds`: check each playground.
- `pnpm lint` and `pnpm fmt`: lint before formatting untracked files. `fmt` runs `oxlint --fix` and can rewrite code that has no Git history.
- `pnpm prepack`: build the published artifacts. Check what ships and its size, not only development stubs.

## Repository

- `src/nitro/runtime/` contains the shared server integration. Managed sessions require a fixed lifetime on both carriers. Keep user, session data and grants private by default. Pass only `user` and `data` to `session.public`. The separate `authz.public(event)` returns deliberately selected grants or exact decisions. Never infer the subject, disclose grants automatically or treat coverage as redaction.
- Each entry lives in `src/<entry>`. Put its internals in `_internal/` beside the modules they serve. Shared code such as `isRecord`, `configError`, `CacheDriver` and the `unjwt` error mapping lives in `src/_internal/`.
- Import internals and dependency subpaths from their defining modules, never through barrels. Only public entry points re-export.
- Tests mirror `src/` under `test/`. Update types and JSDoc with the public API. Change `package.json` exports and `build.config.ts` together.
- Mount a sign-in route without a method filter (`routes/auth/github.ts`, never `.get.ts`). The handler answers `GET` and `POST` and refuses other methods with `405`.
- Keep the Nuxt 4.7 builders explicit in each playground's `package.json`. `nuxt-4` declares `nitropack` for Nitro 2. The other five declare `nitro` for Nitro 3. Otherwise Nuxt can inherit the root's Nitro 3 choice. All use `typescript-native-bridge` for `vue-tsc`. Keep the library on stock TypeScript.
- `playgrounds/` holds `h3`, `nitro`, the three blogs (`nuxt-4`, `nuxt-4-opaque`, `nuxt-auth-utils`), `chat`, `cloud` and `files`. Files uses session grants for profiles, coherent KV snapshots for content and authoritative Postgres for administration and writes. Keep fallback in one request. Never deploy from tests. `playgrounds/h3/newsroom.ts` and `playgrounds/h3/forge.ts` are standalone authorization examples with HTTP walkthroughs. Apply a shared pattern everywhere it is used. **Never delete local databases.** Never edit `dist/` or a playground's `.nuxt/`, `.output/` or `.data/`.
- Keep this file current when structure, conventions or tooling change. Keep plans and design notes in project memory, not in the repository.
- Use Conventional Commits and follow the repository's recent scopes and style.
