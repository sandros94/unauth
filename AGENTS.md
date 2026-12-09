# unauth

unauth is a set of authentication and authorization tools for the web, built on Web APIs so they run in Node, Deno, Bun, workers and edge runtimes. Its entries:

- `unauth/n`: sign-in flows and the provider presets (`unauth/n/providers/<name>`).
- `unauth/session`: sealed (JWE) and opaque sessions.
- `unauth/token`: opaque tokens.
- `unauth/z`: the authorization engine, an implementation of the model in `spec/UNAUTHZ.md`.
- `unauth/nuxt`: the Nuxt module built on the entries above.
- `unauth/jwk`, `unauth/jws`, `unauth/jwe`, `unauth/utils`, `unauth/dpop`, `unauth/error`, `unauth/argon2`: mirrors of `unjwt` and `unsecure` subpaths.

## Invariants

- Every round trip and every byte is paid again on each request of every downstream app. Before adding anything that reads, fetches or sends, state its cost: storage round trips, client to server requests, bytes, and what each grows with. What a client receives is bounded by what the page asks, never by what the user holds.
- Storage belongs to the application. The library holds no query, no query builder and no storage binding, and never fetches more than a question needs to filter it in memory. When a query needs something only the library can compute, the library returns plain values and the docs show the query.
- `spec/UNAUTHZ.md` is the authority for `unauth/z`: the engine offers what the model defines. `spec/examples/` holds sample apps built on the engine, unreviewed, so they are weak evidence that a feature is needed.
- Library code runs in every runtime: Web APIs only. Node APIs are allowed in the Nuxt module's build-time files (`src/nuxt/*.ts`), in tests and in playgrounds.
- A refusal is an `UnauthError` with a stable `code`, a `cause` shaped as `UnauthErrorCauseMap` declares it (what a UI translates), and a `status` hint. The message is for logs and never the only carrier of meaning.

## Commands

- `pnpm install`, then `pnpm dev:prepare`: stubs the build, installs the pre-commit hook (stub, lint, typecheck) and prepares every Nuxt fixture and playground. Run `dev:prepare` again after adding or renaming a Nuxt server util, before `pnpm lint`, or the type-aware lint can't see the auto-import.
- `pnpm test`, or one file: `pnpm vitest run test/z/catalog.test.ts`. `test/nuxt/*.e2e.test.ts` build the Nuxt apps of `test/nuxt/fixtures` with `@nuxt/test-utils`, in their own Vitest project: `pnpm vitest run --project nuxt-fixture`.
- `pnpm typecheck`: the library and its tests, then `src/nuxt/runtime` and `test/nuxt/runtime` with their own `tsconfig.json`, then each Nuxt fixture of `test/nuxt/fixtures` after `nuxt prepare`.
- `pnpm typecheck:playgrounds`: each playground's own typecheck.
- `pnpm lint` and `pnpm fmt`. Run `pnpm lint` before `pnpm fmt` on untracked files: `fmt` runs `oxlint --fix`, and an autofix can rewrite code that has no git history to restore it from.
- `pnpm prepack`: the publishable build, to check what ships and its size.
- `spec/examples` tests run from that folder: `pnpm vitest run`.

The scripts are independent: `test` runs no lint or typecheck.

## Where code goes

- Each entry lives in `src/<entry>`. Its internals go in an `_internal/` folder next to the modules they serve. What no single entry owns (`isRecord`, `configError`, `CacheDriver`, the `unjwt` error mapping) lives in `src/_internal/`.
- Import internal code and `unjwt`/`unsecure` subpaths from their own module, never through a barrel, so TypeScript loads only what a file uses. The public entry points (`src/*/index.ts` and the top-level `src/*.ts`) are the only files that re-export.
- `src/nuxt/*.ts` runs at build time and is bundled for Node. `src/nuxt/runtime/` is transformed file by file into `dist/nuxt/runtime/`, and is type-checked against `src/nuxt/runtime/tsconfig.json` and the declarations beside it (`virtual.d.ts`, `augments.d.ts`), which stand in for what a Nuxt app generates.
- Every id the module adds is `#unauth/<name>`. A real file gets an alias, a module generated for the server gets a server template, and a module generated for the app gets an app template under `#build/unauth/`. Never `#unauth-<name>/`, and never a bare `#unauth` alias, which would collide with the other ids.
- A sign-in route is mounted with no method filter (`routes/auth/github.ts`, never `.get.ts`): the handler answers `GET` and `POST` and refuses other methods with `405`.
- Tests mirror `src/` under `test/`.

## Playgrounds

`playgrounds/` holds apps that run the library by hand: `h3`, `nitro`, and six Nuxt apps on `unauth/nuxt` (`nuxt-4`, `nuxt-4-opaque`, `chat`, `cloud`, `files`, `nuxt-auth-utils`). The Nuxt apps run on nitro v3, except `files`, which declares `nitropack` to stay on nitro v2 until `nuxt-pglite` supports v3. A change to a pattern one Nuxt playground shares with the others goes to all of them. Their `.data` folders hold local databases: never delete them.

## Generated files

Never edit `dist/`, or a playground's `.nuxt/`, `.output/` and `.data/`.

## Files that change together

- An entry in `package.json` `exports` and its entry in `build.config.ts`.
- The Nuxt module's public API and `src/nuxt/README.md`.
- This file, whenever a change makes a line of it wrong: replace the line rather than appending a correction.

## Read when

| Working on | Read                 |
| ---------- | -------------------- |
| `src/z`    | `spec/UNAUTHZ.md`    |
| `src/nuxt` | `src/nuxt/README.md` |
