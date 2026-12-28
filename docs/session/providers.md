# Provider sign-in in Nitro 3

Use `signIn.account` when unauth should establish a session after your application resolves a provider identity. Use `signIn.onSuccess` instead if you want to handle the result without a session integration. Neither operation automatically links an identity to the current account.

## Configure a provider

[Register the Nitro module](nitro.md#configure-the-server). In `server/unauth.config.ts`, put `signIn` before `session` so TypeScript can infer the user from `account`.

```ts
import { defineUnauthConfig } from "unauth/nitro/config";
import { findAccount, matchesAccount, linkIdentity } from "./accounts";

export default defineUnauthConfig({
  signIn: {
    providers: { github: true, google: { scopes: ["openid", "profile"] } },
    async account(event, identity) {
      const user = await findAccount(event, identity.provider, identity.subject);
      return { user, data: { source: identity.provider } };
    },
    async reauthenticate(event, { user, identity }) {
      return matchesAccount(event, user.id, identity.provider, identity.subject);
    },
    async link(event, { user, identity }) {
      return linkIdentity(event, user.id, identity.provider, identity.subject);
    },
  },
  session: {
    maxAge: "1h",
    public({ user }) {
      return { name: user.name };
    },
  },
});
```

The functions in `./accounts` are yours. Resolve a proven identity by provider and subject, not by email. Refuse disabled accounts and enforce uniqueness when linking. Only return a user from `account` when sign-in is allowed. You can include already issued `grants` in the same return value as `user` and `data`.

For GitHub, set these values **at runtime**:

- `NITRO_UNAUTH_ORIGIN`: the trusted application origin, such as `https://app.example`.
- `NITRO_UNAUTH_SECRET`: a random deployment secret. The flow cookie and sealed session use separate keys derived from it. The flow needs this secret even with opaque or external sessions.
- `NITRO_UNAUTH_PROVIDERS_GITHUB_CLIENT_ID` and `NITRO_UNAUTH_PROVIDERS_GITHUB_CLIENT_SECRET`: the credentials issued by GitHub.

Register `https://app.example/auth/github` as the callback. Use the same naming pattern for the other configured presets. The shorthand accepts `github`, `google`, `discord`, `facebook`, `gitlab`, `linkedin`, `microsoft`, `netlify` and `twitch`. It uses runtime credentials and accepts provider options such as `scopes`.

Nitro loads each generated route on demand. A missing GitHub client ID stops that route, not password login or another configured preset. Exercise every sign-in route when checking a deployment. Code you run at the top level of `server/unauth.config.ts` still runs wherever that configuration loads.

For other providers, pass the provider itself under its own key, for example `providers: { github: true, company }` where `company` is the result of `defineOidcProvider({ id: "company", ... })`. Give each provider a unique route key matching its `id`. Preset keys are reserved. Narrow `identity.provider` to access the corresponding `identity.profile`. Keep credentials in server-only runtime settings.

## Include grants in the first session write

If `authz.catalog` is configured, `account` receives the [catalog reader](../z/nitro.md) as a third argument, `{ authz }`. Use that argument instead of importing `#unauth/server` into `server/unauth.config.ts`. The generated module imports the config itself.

Here the application loads the local account and its profile rules together. The catalog has no places and the policy uses only personal rules.

```ts
import { defineUnauthConfig } from "unauth/nitro/config";
import { findAccountWithRules } from "./accounts";

export default defineUnauthConfig({
  signIn: {
    providers: { github: true },
    async account(event, identity, { authz }) {
      const profile = authz.related("profile:read");
      const { user, rules } = await findAccountWithRules(event, identity, profile.values);
      const grants = authz.issue({ subject: user.id, rules }, profile.input);
      return { user, grants };
    },
  },
  session: { maxAge: "1h" },
  authz: { catalog: { permissions: ["profile:read", "member:manage"], places: false } },
});
```

`findAccountWithRules` must verify the account and include every relevant rule, including denials and scheduled restrictions. Use the **new account's subject**, not the previous session. The snapshot can answer `profile:read` but not `member:manage`. [Coverage limits use, not disclosure](../z/grants.md#select-once-for-the-questions-that-travel).

Issuing adds no browser request, storage read or follow-up session write. If the account query doesn't provide the evidence, your application must retrieve it separately. The snapshot increases the sealed cookie or the server-side opaque record. Nitro passes only `user` and `data` to the public projection.

Omit `grants` to sign in without a snapshot. Throwing from `account` stops sign-in before session creation. For your own sign-in route, import `authz` and `sessionCreate` from `#unauth/server` and pass the same `{ user, grants }` to `sessionCreate(event, contents)`.

## Choose the operation at the start

```html
<a href="/auth/github">Sign in with GitHub</a>
<form method="post" action="/auth/github?intent=link">
  <button>Link GitHub</button>
</form>
<form method="post" action="/auth/github?intent=reauthenticate">
  <button>Confirm my account with GitHub</button>
</form>
```

A normal sign-in calls `account` even if someone is signed in. It creates a new session. It doesn't revoke previous credentials. If you need a coordinated transition, use reauthentication instead.

Linking and reauthentication require the corresponding hook and a same-origin form submission. The flow remembers the operation and initiating session ID. At the callback, a missing session or another sign-in, even to the same account, prevents the operation. Changing the callback query cannot switch operations. These forms are for providers with a redirect callback. Don't use them for a `form_post` callback that consumes `POST` itself.

- `link` associates the proven identity with the existing account. Refuse by returning `false` or throwing. The application must check the association is still allowed when writing it. Linking doesn't replace or refresh the session.
- `reauthenticate` must explicitly return `true` for that same account. On success, unauth replaces the session, carrying over the user but not old data or grants. Cancellation and refusal do not replace the session. [The session owner controls revocation](nitro.md#work-with-the-private-session).

**A matching account isn't proof that the provider just challenged the user.** If the operation requires fresh authentication, require provider-specific verified evidence before returning `true`. Don't infer freshness from the callback time, an account picker or an unverified profile field.

## Handle the result without a session

```ts
export default defineUnauthConfig({
  signIn: {
    providers: { github: true },
    onSuccess(event, identity) {
      return finishSignIn(event, identity);
    },
  },
});
```

`finishSignIn` can return a `Response` or finish without returning one. Without a response, the handler redirects to the configured same-origin `signIn.redirect` path, defaulting to `/`. The application owns the result and any session it creates.
