# Personal and read-only notebooks on Nitro 3

Sign in, save a private note, then switch to an example you can read but can't edit. This playground uses SQLite and a sealed session. It runs locally on Node, not on Workers.

## Run locally

From the repository root:

```sh
pnpm install
pnpm dev:prepare
export NITRO_UNAUTH_SECRET="$(openssl rand -base64 32)"
pnpm dev:nitro
```

Open `http://127.0.0.1:3000`. If you change the address, set `NITRO_UNAUTH_ORIGIN` to the exact origin before starting Nitro. Use HTTPS away from loopback. Keep the same random secret across restarts if existing cookies should remain readable. Don't use production credentials or real notes.

Password login doesn't need provider credentials. For GitHub, [set the provider credentials](../../docs/3.frameworks/2.nitro/2.providers/0.index.md#configure-a-provider) and register `/auth/github` on the same origin. AT Protocol uses a [separate handler](server/routes/auth/atproto.ts) because it needs a handle from the form and a restricted fetch for discovery. Use the loopback IP for its local callback. Connecting either identity starts with an explicit `POST` to `?intent=link`. Signing in again doesn't link accounts.

This version uses `NITRO_UNAUTH_SECRET` instead of `SESSION_PASSWORD` and `NITRO_AUTH_SECRET`. Sign in again after upgrading. The new cookie has a different name. The existing accounts database stays in place. The playground adds a `notes` table when it opens the database.

## Try a change of access

1. Register a test user. Click **Open current notebook**, enter a note and save it.
2. Open the same site in another tab and open the notebook there too.
3. In the first tab, click **Switch to example**, then **Open current notebook**. The example is read-only. The server refuses a save even if the client submits one.
4. Try to save from the second tab. The browser now sends the new cookie with the old form. The server returns `409` rather than saving into a different notebook.
5. Reopen the current notebook and switch back to personal. Your original note is still there. A different account starts with its own empty note.

Run `pnpm --dir playgrounds/nitro test:access` to check the HTTP flow with in-memory SQLite. It also checks a refused edit, stale forms across accounts, a cookie cleared on an error and a retained cookie after account deletion. The test stops at the provider redirect and doesn't contact GitHub.

## Where the checks happen

- [Server config](server/unauth.config.ts) registers GitHub, projects only the display name and resolves notebook questions from the authenticated session. [Password login](server/routes/login.post.ts) and provider sign-in call the same [application issuer](server/utils/session.ts). Issuing adds no lookup or second session write.
- [Switching](server/routes/workspace.post.ts) accepts only two choices. Every account can enter both. The server derives the role and changes the workspace, form identifier and grants in one session edit. The form identifier detects a stale view. It isn't proof of access or a version of the text.
- [Opening](server/routes/note.get.ts) asks for read and edit together. [Saving](server/routes/note.put.ts) checks edit again. The owner comes from the authenticated user. The SQL write requires that account to still exist. Concurrent edits to the same personal note use last-write-wins.

After database initialization, each open, save or switch uses one browser request. Opening a personal note reads one row. Saving writes at most one row. Switching and reading the example need no database calls. Opening after a switch is a separate action. The note is limited to 2,000 UTF-16 code units. The cookie carries one workspace's grants and the user, never the text or the list of linked identities. `/me` reads the linked identities separately for the account controls.

The session lasts at most eight hours. Its one-hour credential can roll after 15 minutes. A retained sealed cookie can outlive a logout or workspace switch. An open WebSocket uses the credential deadline at upgrade, not subsequent browser changes. This demo doesn't implement remote revocation, provider account recovery or production abuse controls.
