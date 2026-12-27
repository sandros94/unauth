# Nuxt 4 playground

This playground runs on Nuxt 4.7 with Nitro 2 and sealed sessions. For Nitro 3, see the [opaque session playground](../nuxt-4-opaque/README.md).

Run from the repository root:

```sh
pnpm install
pnpm dev:prepare
pnpm dev:nuxt
```

Open the local URL Nuxt prints. Use a throwaway username and password. You don't need a provider account for the draft walkthrough. For GitHub sign-in, see [`.env.example`](./.env.example).

[The Nuxt module configuration](./server/unauth.config.ts) defines GitHub sign-in, the session and the draft catalog. Set `NUXT_UNAUTH_ORIGIN` to the exact origin you open, including the port. The WebSocket handshake checks it too. If you used the previous example, replace `NUXT_PUBLIC_ORIGIN` and `NUXT_GITHUB_*` with the names in [`.env.example`](./.env.example). Sign in again. The new `__Host-unauth` cookie doesn't reuse the old `unauth-playground` cookie. Your SQLite accounts and drafts stay in place.

The session lasts at most eight hours. Each cookie lasts up to one hour. A read after 15 minutes can renew it within that limit. [The page](./app.vue) calls `await useAuthSession()`. Its [session endpoint](./server/api/session.get.ts) reads the sealed cookie and looks up linked identities once for a signed-in user. Nuxt reuses the result at hydration and forwards all parts of a renewed cookie to the browser. A WebSocket checks the cookie at upgrade and its deadline on each message. Signing out clears the browser cookie but doesn't revoke a retained copy or disconnect a socket.

`GET /api/session` returns `{ signedIn: false }` for a guest. The separate `/me` route still requires sign-in. If a session check fails, the page offers a retry instead of treating the failure as sign-out.

A normal GitHub sign-in starts a new session. Connecting GitHub instead submits a form with `intent=link`. The callback must see the same session that started the link. [AT Protocol](./server/routes/auth/atproto.ts) uses a separate route for the handle and the Nitro playground's [restricted discovery fetch](../nitro/server/utils/public-fetch.ts).

## Share a draft

Open two browser profiles or one regular and one private window. Two tabs in the same profile share the sign-in cookie.

1. Register a different account in each window. One will write a draft and the other will review it.
2. In the author's window, enter some text and click **Create draft**. Copy the draft ID. Keep it to reopen the draft after reloading the page.
3. In the reviewer's window, paste the draft ID and click **Open draft**. The draft is unavailable. Knowing its ID doesn't give access.
4. Copy the reviewer's ID from their window. In the author's window, click **Open draft**, enter the reviewer ID and click **Share draft**.
5. In the reviewer's window, click **Open draft** again. The text appears, but the reviewer can't share it.
6. Click **Stop sharing** as the author. Open the draft again as the reviewer, without signing out. The same request now fails and the page clears the preview.

Each draft has one author and at most one reviewer. Replacing the reviewer withdraws the previous reviewer's access. Deleting an account removes its drafts and clears its reviewer assignments. Withdrawing access stops future reads. It can't erase text someone has already received.

## What the server checks

The sealed session identifies the caller. It contains no draft permissions. [The server](./server/utils/drafts.ts) selects one draft by ID and the caller's relationship to it. It turns matching relationships into assignments at that draft's place. The `author` role gives `draft:read` and `draft:share`. The `reviewer` role gives only `draft:read`.

The preview returns the text and `canShare` for the controls. [Changing the reviewer](./server/api/drafts/%5Bid%5D/reviewer.put.ts) checks permissions again on the server. The write requires the same author and an existing recipient, or `null` to stop sharing. A failed replacement leaves sharing unchanged.

Each draft action takes one browser request. After database setup, the sealed session needs no database lookup.

| Action | SQLite statements | Data returned to the browser on success |
| --- | --- | --- |
| Create | One insert from the current account | Draft ID |
| Open | One lookup for the text and relationships together | Up to 2,000 UTF-16 code units of text and one boolean |
| Change reviewer | One lookup without text, then one conditional update | One boolean |

No list of accounts, drafts or rules travels to the browser. The server returns `401` without a session, `404` for an unavailable draft and `403` if a reviewer tries to change sharing.

Run the [HTTP test](./test/drafts.mjs) with `pnpm --dir playgrounds/nuxt-4 test:drafts`. The test build uses a loopback listener and in-memory SQLite, not your local account database.
