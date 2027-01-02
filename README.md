# unauth

[![npm version](https://npmx.dev/api/registry/badge/version/unauth?name=true)](https://npmx.dev/package/unauth) [![npm downloads](https://npmx.dev/api/registry/badge/downloads/unauth)](https://npmx.dev/package/unauth) [![bundle size](https://npmx.dev/api/registry/badge/size/unauth)](https://npmx.dev/package/unauth)

Authentication and authorization tools for the web, built on Web APIs.

> [!WARNING]
> This package is in active development. It is not recommended for production use yet unless you are willing to help with testing and feedback. Expect breaking changes.

## Features

- **OAuth 2.1 and OpenID Connect** — one handler for both legs of a sign-in, presets for GitHub, Google, Apple, Microsoft, Discord, GitLab, LinkedIn, Facebook, Twitch, X, Spotify, TikTok, Netlify, Vercel and Cloudflare Access, generic `defineOAuth2Provider` and `defineOidcProvider`
- **AT Protocol** — sign in with any PDS account: handle resolution, PAR, PKCE, DPoP, the account verified against its PDS automatically
- **Custom providers** — any protocol over the same engine, with `start` and `complete` legs
- **Sessions** — `unauth/session` is unjwt's cookie sessions plus `defineOpaqueSession`: a random token in the cookie or a bearer header, the record in your store, explicit creation and conditional changes
- **One-time tokens** — `unauth/token`: signed, single-use, expiring tokens, and opaque tokens with their hash
- **Web-standard** — handlers take a request event `{ req, res: { headers } }`; `startFlow` and `completeFlow` take a `Request`
- **unjwt included** — `unauth/jwk`, `unauth/jws`, `unauth/jwe`, `unauth/utils`, `unauth/session` and `unauth/dpop` are unjwt's subpaths, one dependency to install

Built on:

- [`unjwt`](https://github.com/sandros94/unjwt) — JWT (JWS/JWE/JWK) and cookie sessions via Web Crypto
- [`unsecure`](https://github.com/sandros94/unsecure) — cryptographic utilities

## Usage

[Install the preview](docs/0.getting-started/1.installation.md) for the new authorization and framework APIs. Read the [introduction](docs/0.getting-started/0.index.md) or start with [authentication](docs/1.authn/0.index.md), [authorization](docs/2.authz/0.index.md), [framework integration](docs/3.frameworks/0.index.md) or the [import reference](docs/4.reference/0.index.md).

For the published package:

```sh
npx nypm install unauth
```

### Session

For [sessions in Nuxt](docs/3.frameworks/3.nuxt/0.index.md), add `unauth/nuxt` to `modules` and define `server/unauth.config.ts` with `unauth/nuxt/config`. Use `#unauth/server` in your server routes and `await useAuthSession()` for the public view in Vue. Managed sessions include [session and logout endpoints](docs/3.frameworks/3.nuxt/1.sessions/2.routes.md). Set `unauth.endpoints: false` to disable both.

For [managed sessions in Nitro 3](docs/3.frameworks/2.nitro/0.index.md), configure `unauth/nitro` and import `sessionCreate` and `sessionRequire` from `#unauth/server`. Try [switching between personal and read-only notebooks](playgrounds/nitro/README.md) with a local password account.

The standalone `unauth/n` sign-in handler doesn't read or write the application's session. `onSuccess(event, result)` gets the request event and the proven `result.identity`. The application saves whatever session it wants. Here are two ways to write the `createSession` and `useAuthSession` the examples below call:

A JWE cookie session with `unauth/session` (unjwt's `defineJWESession`, re-exported):

```ts
import type { H3Event } from "h3";
import { defineJWESession } from "unauth/session";

const sessions = defineJWESession<{ userId: string }, "1h">({ key, maxAge: "1h", rolling: "15m" });

export async function createSession(event: H3Event, { userId }: { userId: string }) {
  const session = await sessions.use(event);
  await session.clear();
  await session.update({ userId });
}

export async function useAuthSession(event: H3Event) {
  const session = await sessions.use(event);
  return session.id ? { userId: session.data.userId } : undefined;
}
```

With `defineOpaqueSession`, the cookie carries a random token. Your store holds the session. `use(event)` binds a handle without reading storage. The first `record` read looks up the token. Later reads on that request reuse the result.

```ts
import type { H3Event } from "h3";
import { defineOpaqueSession } from "unauth/session";

const sessions = defineOpaqueSession<{ userId: string }>({
  store,
  maxAge: "30D",
  token: { maxAge: "1h", rolling: "30m" },
});

export async function createSession(event: H3Event, { userId }: { userId: string }) {
  const session = sessions.use(event);
  await session.clear();
  await session.create({ userId });
}

export async function useAuthSession(event: H3Event) {
  const { data } = await sessions.use(event).record;
  return data;
}
```

Here each token lasts at most an hour. Reading a writable cookie after 30 minutes renews it, never beyond 30 days from sign-in. `clear()` revokes the presented token, not every credential. `create(data)` starts a new session. `update(patch)` only changes an existing one. See [the opaque session migration guide](./docs/1.authn/2.sessions/2.opaque/3.migration.md) before upgrading. The old `idle` option and stored format have changed.

The full versions, with lifetimes, rotation and sign-out, are [`playgrounds/nuxt-4`](./playgrounds/nuxt-4) and [`playgrounds/nuxt-4-opaque`](./playgrounds/nuxt-4-opaque).

### Sign in with a provider

One route serves both legs: without `code` or `error` it redirects to the provider with a sealed flow cookie; with one it completes the callback and calls `onSuccess` with the proven identity.

```ts
import type { H3Event } from "h3";
import { deriveJWK } from "unauth/n";
import { defineGitHubHandler } from "unauth/n/providers/github";

app.all(
  "/auth/github",
  defineGitHubHandler({
    clientId: process.env.GITHUB_CLIENT_ID!,
    clientSecret: process.env.GITHUB_CLIENT_SECRET!,
    key: () => deriveJWK(process.env.AUTH_SECRET!, { info: "unauth:flow" }),
    origin: "https://app.example",
    onSuccess: async (event: H3Event, { identity }) => {
      const user = await findOrCreateUser(identity);
      await createSession(event, { userId: user.id });
    },
  }),
);
```

- `key`: the key that seals the sign-in's flow cookie, or a callback returning it, called once on the first request. `deriveJWK(secret, { info })` turns a random secret of 32+ characters into one. Any symmetric JWE key works, the shapes unjwt's JWE sessions take: an `oct` JWK, a secret `CryptoKey`, or a JWK Set whose first key seals and every key opens, to rotate. A key naming no algorithm needs `jwe: { alg, enc }`; `onKeyLookup` picks the opening key from a token's header. A key pair is refused, since a token sealed to a public key could be minted by anyone holding it.
- `origin`: the callback is this route on that origin, and its forms may start a sign-in that links an account or names it; a request on any other origin is refused with a `421`. `redirectUri` names the callback outright instead. With `origin` too, both are where the sign-in runs.
- `onStart(event)`: optional; returns `{ redirect, memo, loginHint, scopes, params }` for this request. `memo` is anything the application wants back at the callback, sealed; `loginHint` names the account (OAuth's `login_hint`, an AT Protocol handle). A start that returns either `memo`, or `loginHint` for a custom provider, is taken only as a `POST` from the application's own origin (`ERR_AUTHN_CROSS_SITE_START`, a `403`, otherwise): start those sign-ins from a form, and return them only when `event.req.method === "POST"`.
- `onSuccess(event, result)`: required; `result` holds `identity`, `tokens`, `memo` and `redirect`. Returning nothing answers a `302` to `result.redirect`, else the `redirect` option, else `/`; returning a `Response` or a value answers that.
- Headers the application sets on `event.res.headers` in `onStart` or `onSuccess` (its session cookie), and the expiry of the consumed flow cookie, reach the browser because the framework sends them with whatever the handler returns, as h3, Nitro and Nuxt do; an adapter for another framework must apply them.
- `fetch`: optional; replaces the global `fetch` for every request a sign-in makes to a provider, where a deployment refuses private network ranges.
- `onError(event, error)`: optional; `error` is an `UnauthError` with `code`, `cause` and `status`, an `UnauthError` thrown by `onStart` or `onSuccess` included. Without it, or when it returns nothing, the failure is answered with a plain `Response` of that status: answer the codes you care about, return nothing for the rest.
- Annotate the `event` of the first hook you write with the framework's event type: every hook and the handler take it, `result` and `memo` stay inferred.
- `defineSignInHandler(provider, options)` is the same handler for any provider. It answers `GET` and `POST` and refuses other methods with a `405`: mount it without a method filter (`app.all(...)`, a `routes/auth/github.ts` rather than `.get.ts`).

### Linking another account

`onStart` notes the signed-in user in `memo`; it comes back as `result.memo`, sealed, and `onSuccess` decides what to do with it. Such a start comes from a form, never from a link: a link proves nothing about who chose it, a form on the application's own page does. `onStart` returns the memo only for a `POST`, so a signed-in user following a sign-in link signs in as usual instead of meeting a `403`.

```ts
onStart: async (event: H3Event) => {
  if (event.req.method !== "POST") return;
  const session = await useAuthSession(event);
  return session ? { memo: { userId: session.userId } } : undefined;
},
onSuccess: async (event, { identity, memo }) => {
  if (memo) return linkIdentity(memo.userId, identity);
  // a plain sign-in otherwise
},
```

```html
<form method="post" action="/auth/github"><button>Link a GitHub account</button></form>
```

### Sign in with AT Protocol

```ts
import { defineAtprotoHandler } from "unauth/n/providers/atproto";

app.all(
  "/auth/atproto",
  defineAtprotoHandler({
    clientId: "https://app.example/oauth-client-metadata.json",
    redirectUri: "https://app.example/auth/atproto",
    key,
    onStart: async (event: H3Event) => ({ loginHint: (await event.req.formData()).get("login") }),
    onSuccess,
  }),
);
```

- `onStart` names the account (a handle, a DID or a server URL) as `loginHint`; the handler reads nothing from the request. Naming the account picks the server the sign-in is pushed to, so the start is a `POST` form from the application's own pages (`ERR_AUTHN_CROSS_SITE_START` otherwise).
- The provider's `client.metadata` is the document to serve at `clientId`; define the provider once with `defineAtprotoProvider` and pass it as `provider` to share it with that route.
- A `clientId` on `http://localhost` is the development client; its callback must be on a loopback IP. `devOrigins: ["http://localhost:3000"]` maps a `localhost:3000` callback to `127.0.0.1:3000` and returns the result, or its failure, to `http://localhost:3000`, where `onSuccess` or `onError` runs.

### Custom providers

A custom provider runs its own two legs over the engine's flow. `state` and the flow cookie only prove that the callback came back to the browser that started the sign-in, and that browser may be anyone's: `complete` must take the identity from a proof the provider issued and verifies there, never from what `start` was told. A magic link, with the proof a one-time token sent to the address:

```ts
import { UnauthError, defineProvider } from "unauth/n";
import { defineOneTimeToken } from "unauth/token";

const magicLinks = defineOneTimeToken<{ email: string; state: string }>({
  key: signingKey,
  maxAge: "15m",
  purpose: "magic-link",
  consume: ({ jti, expiresAt }) => usedLinks.add(jti, expiresAt),
});

const magic = defineProvider<{ email: string }>({
  id: "magic",
  kind: "custom",
  start: async ({ record, redirectUri, loginHint }) => {
    if (!loginHint) {
      throw new UnauthError("Enter your email to sign in.", "ERR_AUTHN_LOGIN_HINT_REQUIRED", {
        status: 400,
      });
    }
    const link = new URL(redirectUri);
    link.searchParams.set("state", record.state);
    link.searchParams.set(
      "code",
      await magicLinks.issue({ email: loginHint, state: record.state }),
    );
    await sendMail(loginHint, link.href);
    return { url: new URL("/check-your-inbox", redirectUri) };
  },
  complete: async ({ params, record }) => {
    const claim = await magicLinks.open(params.code ?? "");
    if (claim.state !== record.state) {
      throw new UnauthError("This link belongs to another sign-in.", "ERR_AUTHN_STATE_MISMATCH", {
        status: 401,
        cause: { provider: "magic" },
      });
    }
    return {
      identity: {
        subject: claim.email,
        email: claim.email,
        emailVerified: true,
        profile: { email: claim.email },
      },
    };
  },
});
```

- `start` sends the user somewhere and may seal `data` in the record for `complete`; it is the application's input, sealed, not a proof. Here the proof is the token: only the inbox receives it, and it names the `state` of the sign-in it was issued for.
- `complete` receives the callback's `params` with `state` already checked against the record, and returns the identity it verified. A callback without a usable proof must throw: the engine never completes on its own.
- `consume` records each token's `jti` until `expiresAt` and answers whether this was its first use; `usedLinks` is whatever store the deployment has.

### Authorization (unreleased)

In [Nitro 3](./docs/3.frameworks/2.nitro/3.access/0.index.md), declare `authz.catalog` in `server/unauth.config.ts` and import `authz` from `#unauth/server`. No session is required. In Nuxt, you can [list roles and permissions in Vue](./docs/3.frameworks/3.nuxt/2.access/0.index.md#list-roles-and-permissions-in-vue) without shipping the authorization engine or [check a public view](./docs/3.frameworks/3.nuxt/2.access/1.checks.md) with `useAuthz()`. The [Fetch and AsyncData addons](./docs/3.frameworks/3.nuxt/2.access/2.loading.md) can clear a result when access changes.

`unauth/z` checks permissions against evidence your application supplies. Keep statements in whatever form suits your store. Pass the relevant rules to the reader. A role and one assignment are enough to start.

```ts
import { defineCatalog, read } from "unauth/z";

const catalog = defineCatalog({
  permissions: ["post:publish", "post:edit-others"],
  roles: { writer: ["post:publish"] },
});
const auth = read(catalog);
const access = auth.with({
  subject: "lea",
  rules: [{ subject: "lea", kind: "assign", value: "writer" }],
});

access.can("post:publish"); // true
access.could("post:publish").by?.value; // "writer"
access.can(["post:publish", "post:edit-others"]); // [true, false]
```

The outer `subject` identifies whom you are asking about. Each rule names its own source. Select evidence for **all** the permissions you plan to check, including applicable restrictions. `could` returns a decision with the original deciding rule when there is one. Don't send that rule to the client by default. It can contain private application data.

Use a stable, nonempty string for each subject. Safe integers are shorthand in questions, rules and links. `42` means `"42"`, not `"042"`. Keep larger IDs as strings from storage onward. Converting an already rounded number to a string cannot recover the original ID.

If a user and a team can both have ID `42`, give them distinct identifiers. No prefix is required. For example, an application can encode a fixed pair as UTF-8 bytes and use its hex string everywhere it names that subject:

```ts
const user = { type: "user", id: 42 };
const bytes = new TextEncoder().encode(JSON.stringify([user.type, user.id]));
const subject = bytes.toHex(); // "5b2275736572222c34325d"
```

A list returns one result per permission, in order, including duplicates. An array such as `[false]` is truthy. Use `access.can(permissions).every(Boolean)` to require all permissions or `.some(Boolean)` to require any. If at least one check is mandatory, require a nonempty list. `[].every(Boolean)` is true.

`with` keeps a reference to the evidence. Each `can` or `could` call reads it at one instant, now unless you supply `at` in seconds since the Unix epoch. Keep the evidence stable during the call. Reuse evidence only for questions it covers.

For [a resource shared by several teams](./docs/2.authz/3.places/0.index.md), give it one place and keep team assignments separate. Prepare a target from ordered named segments, a tagged template or an existing key. Use `target.key` in rules and `target.chain` to look up all covering keys, including `/`. Pass the original target or its key to `can` and `could`.

```ts
const site = "acme";
const post = "hello";
const target = auth.place({ site }, { post });

auth.place`/site=${site}/post=${post}`.key === target.key; // true
auth.place("/site=acme/post=hello").key === target.key; // true
access.can("post:publish", target); // true
```

To narrow a statement read, prepare the question first. `auth.related(input)` and `related(catalog, input)` are equivalent. Use `question.values` to look up all three rule kinds, not just assignments. The [newsroom example](./playgrounds/h3/newsroom.ts) uses one indexed query for the whole list.

```ts
const question = auth.related(["post:publish", "post:edit-others"]);
question.has("post:publish"); // true
question.values.includes("writer"); // true
access.can(question); // [true, false]
access.could(question)[0]?.by?.value; // "writer"
```

Use `question.has(permission)` to choose where to look for evidence **before** expanding the lookup with `question.values`. For example, a file service can accept cached evidence for reading but requires current evidence for sharing. If a batch asks about sharing, the service checks the whole batch against current evidence.

```ts
import type { PreparedQuestion } from "unauth/z";

const files = read(
  defineCatalog({
    permissions: ["file:read", "file:share"],
    implies: { "file:share": ["file:read"] },
  }),
);
const preview = files.related("file:read");
const toolbar = files.related(["file:read", "file:share"]);

function sourceFor(question: PreparedQuestion) {
  return question.has("file:share") ? "database" : "cache";
}

sourceFor(preview); // "cache"
sourceFor(toolbar); // "database"
preview.values.includes("file:share"); // true
```

A rule for `file:share` can affect reading, so the cached evidence must account for it. Using `values` to choose the source would send even the preview to the database. `has` checks what you asked for. Use `can` or `could` to check access.

`question.input` keeps the original order and duplicates. `question.catalog` is a lazy projection of the distinct permissions, implication arrows and role entries relevant to that input. It omits place constraints. Use the full catalog to validate places and writes. Pass the original question to the reader. If you only need lookup values, serialize `question.values` rather than the whole question.

To [carry a snapshot in a trusted session](./docs/2.authz/6.grants/0.index.md), call `auth.issue(evidence)` for unrestricted coverage or `auth.issue(evidence, question.input)` for just those permissions. Neither form filters the supplied facts. Read it with `auth.with({ subject, grants })`. Outside coverage, `can` and `could` return `undefined` for that question. A denial is an answer, not a reason to try another source.

Use `EvidenceQuery` to [type your own evidence lookup](./docs/2.authz/3.places/1.lookup.md). It pairs `subject` and `question` with an optional `target` and `at`. You can extend it with application fields.

If the catalog changes, [check that your selection still covers the question](./docs/2.authz/6.grants/3.catalog-changes.md). A previously empty role can now make a deny relevant. The optional `digest(catalog)` and `verify(catalog, expected)` from `unauth/z/digest` compare declarations, not access decisions.

See [direct memberships](./docs/2.authz/4.memberships/0.index.md) for how to select team rules and include a suspension that applies to the user even when it comes from outside their teams.

For [nested memberships](./docs/2.authz/4.memberships/1.nested.md), **keep the route**. Supply `links` as `[member, source]` pairs that apply at the requested place and time. Here the desk's exclusion blocks Lea's only route to the writers:

```ts
const desk = auth.with({
  subject: "lea",
  rules: [
    { subject: "writers", kind: "assign", value: "writer" },
    { subject: "desk", kind: "exclude", value: "post:publish" },
  ],
  links: [
    ["lea", "desk"],
    ["desk", "writers"],
  ],
});

desk.can("post:publish"); // false
```

Adding `["lea", "writers"]` gives Lea a route around the exclusion. A `deny` addressing Lea through the desk blocks both routes. Include every deny that addresses Lea, even from a group that contributes no assignments. Omitting `links` declares all sources direct. `links: []` leaves only personal assignments. Never omit links after a failed lookup.

Use `branches` only for independent sources of authority. For example, [a tenant can pause its staff without suspending platform Support](./docs/2.authz/5.policies/0.index.md). A platform suspension must govern both:

```ts
const events = defineCatalog({ permissions: ["event:edit"] });
const lee = read(events).with({
  subject: "lee",
  rules: [], // Put a platform suspension here.
  branches: [
    {
      rules: [
        { subject: "staff", kind: "assign", value: "event:edit" },
        { subject: "lee", kind: "deny", value: "event:edit" },
      ],
    },
    { rules: [{ subject: "support", kind: "assign", value: "event:edit" }] },
  ],
});

lee.can("event:edit"); // true through Support
```

The server chooses the branches, not the client. Each branch supplies its own links. Its restrictions also govern any branches nested inside it. Don't split ordinary groups into independent branches if one group's deny must bind them all.

A [snapshot can supply a whole branch](./docs/2.authz/5.policies/0.index.md#use-a-snapshot-for-one-branch), for example `branches: [{ grants: tenantGrants }, support]`. Enclosing restrictions still govern both. Every snapshot must cover the question or the combined result is `undefined`. Use `MixedEvidence` for this input and `Evidence` for direct evidence you can issue grants from.

When a [service acts under a limited delegation](./docs/2.authz/5.policies/1.delegation.md), check the person's authority and the specific delegation limit separately. Require **both** to allow the operation. If your application also requires approval of the service, check that independently. A service may have permission to act for someone but not on its own.

[Share a private draft in Nuxt](./playgrounds/nuxt-4/README.md#share-a-draft) to see a reader lose access without signing out. [Run the newsroom walkthrough](./playgrounds/h3/README.md#newsroom-who-can-publish-a-draft) to see a server check the draft's author, handle a suspension and refuse a write in the same session. [Run the forge walkthrough](./playgrounds/h3/README.md#forge-can-this-job-deploy-here) to combine a developer's team access and check a CI installation separately before queuing a deployment. The [model](./spec/UNAUTHZ.md) explains how rules, links and branches combine.

### Frameworks

Compare the same blog permissions in three Nuxt apps: [sealed session grants](./playgrounds/nuxt-4/README.md), [opaque sessions and editable roles](./playgrounds/nuxt-4-opaque/README.md) or [a session owned by Nuxt Auth Utils](./playgrounds/nuxt-auth-utils/README.md).

For hierarchical access, [move a project in Cloud](./playgrounds/cloud/README.md), [time out a member in Chat](./playgrounds/chat/README.md) or [share a folder in Files](./playgrounds/files/README.md). Cloud checks current statements, Chat caches room grants and Files selects a source for each operation.

The [H3 walkthroughs](./spec/examples/README.md) exercise Appendix A.1, GitHub repository access and WordPress capabilities without starting a server.

## Development

<details>

<summary>local development</summary>

- Clone this repository
- Install latest LTS version of [Node.js](https://nodejs.org/en/)
- Enable [Corepack](https://github.com/nodejs/corepack) using `corepack enable`
- Install dependencies using `pnpm install`
- Run `pnpm dev:prepare` once, then `pnpm dev` (h3), [`pnpm dev:nitro` with a local secret](playgrounds/nitro/README.md#run-locally) or `pnpm dev:nuxt`
- Run `pnpm dev:docs` to preview the guides or `pnpm docs:build` to build the site.
- Run `pnpm test:examples` for the H3 walkthroughs and SQLite comparisons. Run `pnpm test:playgrounds` for the Nitro and Nuxt HTTP checks.

</details>

## Why unauth?

I started by building `unjwt`, as I needed a cryptographically secure way to transmit sensitive information between various programming languages and servers. Not long after I started requiring some standardization, in particular on how to handle authentication flows, but as I was testing various libraries I've never been satisfied by their DX (either too basic or too complex to maintain). So I started building `unauth` as a collection of low-level primitives that get wrapped in high-level abstractions for every day use.

## Credits

- Thanks to [Vidbase, Inc.](https://github.com/vidbase) (in particular to [Van Nguyen](https://github.com/thegoleffect)) for the npm package name donation

## License

<!-- automd:contributors license=MIT -->

Published under the [MIT](https://github.com/sandros94/unauth/blob/main/LICENSE) license. Made by [community](https://github.com/sandros94/unauth/graphs/contributors) 💛 <br><br> <a href="https://github.com/sandros94/unauth/graphs/contributors"> <img src="https://contrib.rocks/image?repo=sandros94/unauth" /> </a>

<!-- /automd -->

<!-- automd:with-automd -->

---

_🤖 auto updated with [automd](https://automd.unjs.io)_

<!-- /automd -->
