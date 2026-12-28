# Nuxt 4 playground

This playground runs on Nuxt 4.7 with Nitro 2 and sealed sessions. For Nitro 3, see the [opaque session playground](../nuxt-4-opaque/README.md).

Run from the repository root:

```sh
pnpm install
pnpm dev:prepare
pnpm dev:nuxt
```

Open the local URL Nuxt prints. Use a throwaway username and password. You don't need a provider account for either walkthrough. For GitHub sign-in, see [`.env.example`](./.env.example).

[The Nuxt module configuration](./server/unauth.config.ts) defines GitHub sign-in, the session and the blog catalog. Set `NUXT_UNAUTH_ORIGIN` to the exact origin you open, including the port. The WebSocket handshake checks it too. If you used the previous example, replace `NUXT_PUBLIC_ORIGIN` and `NUXT_GITHUB_*` with the names in [`.env.example`](./.env.example). Sign in again. The new `__Host-unauth` cookie doesn't reuse the old `unauth-playground` cookie. Your SQLite accounts and drafts stay in place.

The session lasts at most eight hours. Each cookie lasts up to one hour. A read after 15 minutes can renew it within that limit. [The page](./app.vue) calls `await useAuthSession()`. Its [session endpoint](./server/api/session.get.ts) reads the sealed cookie and looks up linked identities once for a signed-in user. Nuxt reuses the result at hydration and forwards all parts of a renewed cookie to the browser. A WebSocket checks the cookie at upgrade and its deadline on each message. Signing out clears the browser cookie but doesn't revoke a retained copy or disconnect a socket.

`GET /api/session` returns `{ signedIn: false }` for a guest. The separate `/me` route still requires sign-in. If a session check fails, the page offers a retry instead of treating the failure as sign-out.

A normal GitHub sign-in starts a new session. Connecting GitHub instead submits a form with `intent=link`. The callback must see the same session that started the link. [AT Protocol](./server/routes/auth/atproto.ts) uses a separate route for the handle and the Nitro playground's [restricted discovery fetch](../nitro/server/utils/public-fetch.ts).

## Publish a blog post

Use two browser profiles so each has its own cookie. **Keep this playground local.** The first registered account becomes the blog administrator. If your SQLite database already has accounts, [setup](./server/utils/accounts.ts) gives the oldest account `admin` and the others `reader` when it first adds blog roles. Existing accounts and private drafts stay in place. For a session created before the blog was added, click **Refresh blog access** or sign in again.

1. Register an administrator and a second account. In the second window, click **Show posts**. Readers can see published posts, but can't save or publish one.
2. In the administrator's window, click **Manage roles**. Choose `author` for the second account. In that account's window, click **Refresh blog access**, enter a title and click **Save blog draft**. Click **Show posts** to see it.
3. As the administrator, change the author to `editor`. Refresh blog access in the second window, show the posts and click **Publish**. Every signed-in reader can now see the title.
4. Change the editor back to `reader`. As the administrator, save another blog draft. Without refreshing access in the other window, click **Show posts**. The second account can't see the new draft. **Save blog draft** is still visible, but the server refuses the write. Click **Refresh blog access** to remove the control.

Administrators can change other accounts, not their own. Before deleting the only administrator, give another account `admin`. Deletion removes the account's blog posts, including published posts. It doesn't promote a replacement.

### Which access changes immediately?

```text
Sign in or refresh → SQLite role → grants in the sealed cookie
Cookie → /api/session → five decisions → blog controls
Cookie → list request → SQL limits private rows to current access
Write request → current SQLite role → conditional insert or update
```

[The flat catalog](./server/utils/blog.ts) gives `reader` the `post:read` permission. `author` adds `post:draft`, `editor` adds `post:publish` and `admin` adds `user:list` and `user:manage`. Each account holds one role. Blog drafts are title-only posts, separate from [private draft review](#share-a-draft). Not even a blog administrator can open a private review draft by ID alone.

Password, GitHub and AT Protocol sign-in seal the assignment with the account. The session endpoint projects exact decisions through `authz.public`, not grants, witnesses or credentials. Nuxt's `authz: "all"` publishes the entire blog vocabulary. [The blog component](./components/BlogPosts.vue) uses `useAuthz()` and [a Fetch factory with `fetchAccess`](./composables/useBlogFetch.ts). Only an explicit `true` lets the requested list load. Neither list loads when you open the page.

[The read check](./server/utils/blog-access.ts) evaluates the sealed grants. Every current account can read published posts and its own drafts. To see other people's drafts, the snapshot must allow publishing and the same role must still hold in the [posts query](./server/api/posts/index.get.ts). The [account list](./server/api/users/index.get.ts) also requires a matching current role. This prevents a retained cookie from reading new private data after demotion. It can't erase data someone already saw.

Writes check the current role, even if the cookie still says otherwise. Each SQL write requires that same role in the statement that changes the row. The server returns `401` without a session and `403` for insufficient permission. [Refreshing blog access](./server/api/blog/refresh.post.ts) replaces the grants in this browser's session and clears both displayed lists. Rereading `/api/session` or rolling a cookie alone doesn't update its grants.

### What each action costs

SQLite runs in process with no network round trips. After setup, sign-in adds one role lookup and no extra browser request. One sealed assignment travels with every cookie. With six-letter password usernames, the test listener returned a 543-byte `name=value` for an administrator and 545 bytes for a reader. Their `access` objects took 231 and 235 bytes of JSON respectively. Cookie size grows with the user fields and evidence. The projection grows with the permissions shown, not the number of accounts or posts.

| Action | Browser requests | SQLite statements | Response |
| --- | --- | --- | --- |
| Open the page | No extra browser request for access. SSR calls `/api/session` internally once. | One identity lookup for a signed-in account | Public profile, linked identities and five decisions |
| Show posts or accounts | One per page | One query, up to 21 rows to detect the next page | Up to 20 posts or accounts and a `more` flag |
| Save, publish or change a role | One | One current role lookup and one conditional write | One post or an account ID and role |
| Refresh blog access | Two, a POST then `/api/session` | One role lookup and one identity lookup | Replacement cookie, confirmation and public session view |

Saving with the post list open also reloads the first page. Titles have a limit of 160 UTF-16 code units. Account rows include an ID, a role and up to 80 characters of a display name or password username. SQL can scan more rows for later pages or when filtering private posts.

Run `pnpm --dir playgrounds/nuxt-4 test:blog` from the repository root. [The HTTP test](./test/blog.mjs) uses a loopback listener and in-memory SQLite. It checks signed-out and unauthorized requests, promotion, demotion, retained cookies, role refresh, pagination and isolation from private drafts.

## Share a draft

Open two browser profiles or one regular and one private window. Two tabs in the same profile share the sign-in cookie.

1. Register a different account in each window. One will write a draft and the other will review it.
2. In the author's window, enter some text and click **Create draft**. Copy the draft ID. Keep it to reopen the draft after reloading the page.
3. In the reviewer's window, paste the draft ID and click **Open draft**. The draft is unavailable. Knowing its ID doesn't give access.
4. Copy the reviewer's ID from their window. In the author's window, click **Open draft**, enter the reviewer ID and click **Share draft**.
5. In the reviewer's window, click **Open draft** again. The text appears, but the reviewer can't share it.
6. Click **Stop sharing** as the author. Open the draft again as the reviewer, without signing out. The same request now fails and the page clears the preview.

Each draft has one author and at most one reviewer. Replacing the reviewer withdraws the previous reviewer's access. Deleting an account removes its drafts and clears its reviewer assignments. Withdrawing access stops future reads. It can't erase text someone has already received.

### What the draft routes check

The sealed session identifies the caller. It contains no draft permissions. [The server](./server/utils/drafts.ts) selects one draft by ID and the caller's relationship to it. It turns matching relationships into assignments at that draft's place. The `author` role gives `draft:read` and `draft:share`. The `reviewer` role gives only `draft:read`.

The preview returns the text and `canShare` for the controls. [Changing the reviewer](./server/api/drafts/%5Bid%5D/reviewer.put.ts) checks permissions again on the server. The write requires the same author and an existing recipient, or `null` to stop sharing. A failed replacement leaves sharing unchanged.

Each draft action takes one browser request. After database setup, the sealed session needs no database lookup.

| Action | SQLite statements | Data returned to the browser on success |
| --- | --- | --- |
| Create | One insert from the current account | Draft ID |
| Open | One lookup for the text and relationships together | Up to 2,000 UTF-16 code units of text and one boolean |
| Change reviewer | One lookup without text, then one conditional update | One boolean |

Draft review sends no list of accounts, drafts or rules. The server returns `401` without a session, `404` for an unavailable draft and `403` if a reviewer tries to change sharing.

Run the [HTTP test](./test/drafts.mjs) with `pnpm --dir playgrounds/nuxt-4 test:drafts`. The test build uses a loopback listener and in-memory SQLite, not your local account database.
