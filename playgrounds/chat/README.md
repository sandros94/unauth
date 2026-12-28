# Switchboard chat

Try changing someone's access while they have a conversation open. The browser uses scoped grants to show controls. The server uses its own grants for reads and **current membership and rules for writes**.

## Run locally

From the repository root, after `pnpm install` and `pnpm dev:prepare`:

```sh
pnpm --dir playgrounds/chat dev:prepare
pnpm --dir playgrounds/chat dev
```

Open `http://localhost:4102`. Use the public practice password `pw` for every account. Keep this demo on localhost. Anyone who can reach it can sign in as the administrator. It needs no provider, deployment secret or database. Restart the server to reset all conversations, roles and sessions.

## Try two accounts

Use separate browser profiles or a private window. Tabs in the same profile share a cookie.

1. Sign in as `bob`. Open **acme**, then **#chat**. Send a message and add a reaction. The **#chat → faq** thread has its own messages. Try **#welcome** and **#hall-of-fame**. You can read both but can't post. Neither `staff-room` nor `old-news` appears. Switch to **initech** to see a channel directly under a server.
2. In the other profile, sign in as `alice`. Open **acme** and **Moderation**. Select `bob` and set a 30-second timeout. Try sending from Bob's open page. The old form is still there, but the server refuses the post. Click **Refresh access and data** while the timeout is active. Bob can read but can't post or react. When the timeout ends, the form returns without another request. The browser clock controls the display. The server clock controls writes.
3. As Alice, add `helpers` to `erin`. Sign in as Erin and open **acme**. Helpers can set timeouts. As Alice, edit `helpers`, replacing `member:timeout` with `member:kick`. Click **Save role**. Erin's old timeout control no longer works. Refresh to see the kick control instead. Remove `helpers` to withdraw both. To make another role, type a new lowercase name and select its permissions.
4. As Alice, under **Room overwrites**, choose `faq`, `bob`, `thread:send` and `deny`. Bob can still post in **#chat**, but not in the thread. Apply `remove` to the same selection to undo the restriction. Try a role instead of a person or a category instead of a thread.
5. Sign in as `dave`. Moderators can see **#staff-room**, but Quarantine blocks his posts even there. As Alice, remove `mods` from `frank` and check that Frank can no longer moderate.
6. Kicking a member removes their membership until the playground restarts. As Alice, kick `gina` from Acme. Gina loses Acme on the next read or write, but can still use **globex**. **Sign out** revokes only the presented opaque credential.

## How access travels

```text
session cookie → account → selected server membership
  read  → exact server or room grants → server check → selected data
  write → current assignments, overwrites and timeout → server check → change
```

[The Nuxt configuration](nuxt.config.ts) enables `authz: "all"`. [The server configuration](server/unauth.config.ts) declares the public vocabulary and three fixed presets. The eight-hour opaque session holds the account, not all its grants. The generated session endpoint discloses only sign-in state and the account ID.

[Server documents](server/utils/servers.ts) own editable roles. Each is a group with concrete permissions, not a catalog role. `everyone` applies to every member. Assignments from different groups add up. `exclude` cuts off a contribution through its subject from the same or a wider place. A narrower assignment can restore it. `deny` blocks every source, including `admin`. The archive excludes each chat permission from `everyone`. A narrower assignment restores reading in `hall-of-fame`. An implication gives a permission, not a prerequisite. Posting requires view, read and the relevant send permission. Threads also require access to their parent.

[Access selection](server/utils/access.ts) takes the target from the stored room, not a caller's path. It selects the actor and their groups, including groups that only impose restrictions. It looks up overwrites by `target.chain` and source, then selects candidate values with `authz.related(permissions).values`. A timeout supplies dated personal denies. Each server caches grants by account and exact target. A moderation change clears that server's cache in the same synchronous operation. A timeout ends without a write.

`GET /api/rooms?server=acme&room=chat` returns visible room names and two separate views: moderation at Acme and chat actions at the selected room. Coverage isn't redaction. These views can reveal the actor's relevant group names, restrictions, place keys and timeout. The browser never supplies evidence for a server check. `useAuthz` evaluates the local views. [The Fetch addon](app/composables/useChatFetch.ts) loads messages or moderation data only for explicit permission. The API checks again. Moderators who can manage channels can inspect all overwrite targets. Role managers can grant any declared permission. Administrators' memberships and the caller's own membership are protected from member actions.

Navigation, sign-in, sign-out and successful moderation changes load a new page. This replaces the account, grants and data together. Posting or reacting refreshes just the messages. Other open pages don't poll. Refresh them to see new messages and access changes. Revocation can't retract content already delivered.

## Costs and limits

The production HTTP test and local app both use Nitro memory KV for hashed session keys and in-process maps for server documents, membership indexes, grants and conversations. **No storage network round trips.** Table counts exclude assets and development tooling.

| Operation | Browser requests | Storage work |
| --- | --- | --- |
| Sign in from a guest page | POST, then a page load | One password verification and one session write. The first login also hashes the practice password. |
| Signed-in home or server page | One page load | Two internal requests and two session lookups for the session and directory. Home looks up the account's server IDs. A server page also checks each room there. |
| Room or authorized moderation page | One page load | The two above plus one internal request and session lookup for the conversation or panel. |
| Post or react | POST, then GET | Two session lookups. Check current rules and change one conversation, then reread it. |
| Moderate | POST, then a page load | One session lookup for the write. Update the server and invalidate its grants. A kick also updates the member index and removes personal overwrites. |
| Sign out | POST, then a guest page load | One credential deletion. A guest without a cookie needs no session lookup. |

A cold grant lookup visits the member's groups and matching overwrite lists along one chain. Warm reads still check membership and evaluate the cached grant. The cache grows with requested account and target pairs, not session count. The client bundle includes the static catalog and evaluator. Directory bytes grow with server IDs, visible rooms and the selected views. In a fresh production build for Bob in Acme's empty chat, the cookie pair took 48 bytes, session JSON 37 bytes and directory JSON 744 bytes, including 236 bytes for room access and 157 for server access. These are uncompressed examples, not limits.

Each conversation keeps its last 50 messages of up to 1,000 UTF-16 code units each. Reactions count each member once per kind. The panel grows with the selected server's members, up to 16 groups and the overwrites the moderator can inspect. JSON commands are limited to 8,192 bytes.

Use one process. Chat checks and changes don't yield after the session read. This isn't a transaction with the session store. Logout can't stop an in-flight operation. Multiple workers wouldn't share state or invalidations. Replacing the maps with asynchronous KV reads and writes would need conditional writes or transactions covering membership, policy and the protected change. There is no durable history, cross-tab synchronization or rate limiting.

## Verify

```sh
pnpm --dir playgrounds/chat typecheck
pnpm --dir playgrounds/chat test:access
```

[The HTTP test](test/access.mjs) builds a production Nitro 3 listener on loopback. It checks JSON grants against the generated catalog, rendered controls, refusals, changes during a session and the exact timeout boundary without sleeping.
