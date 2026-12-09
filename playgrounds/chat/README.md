# chat playground

A small chat platform, shaped like the permission model of a well-known one, on the unauth module (`unauth/nuxt`). It is the grant-based case: every read is answered from grants carried in the session, with no read of the statements, and the browser answers "may I see this channel, may I send here" by itself from the same grants. Every write asks the statements.

## Run it

```sh
NUXT_UNAUTH_ORIGIN=http://localhost:4102 pnpm --dir playgrounds/chat dev --port 4102 --host localhost
```

Storage lives in `.data/chat` and `.data/sessions` (Nitro's `fs` driver, `nitro.kv` in `nuxt.config.ts`). The seed is written on the first request when the storage is empty. Delete `.data` to start over.

## People

Every password is `pw`.

| Name  | Acme                      | Globex | Initech |
| ----- | ------------------------- | ------ | ------- |
| alice | Admins                    | member |         |
| bob   | member                    |        | member  |
| carol | member                    |        |         |
| dave  | Moderators and Quarantine |        |         |
| erin  | member                    |        |         |
| frank | Moderators                |        |         |
| gina  | member                    | member |         |

## The model of it

Places are `/server=<id>/category=<id>/channel=<id>/thread=<id>`, and a channel may sit directly under a server. The catalog in `nuxt.config.ts` declares that structure, nine permissions and three presets:

- `message:send`, `reaction:add` and `thread:send` imply `message:read`, which implies `channel:view`.
- `member` = sending, reacting, sending in threads. `mod` = `member` with `member:kick`, `member:timeout`, `channel:manage`. `admin` = `*`.

A role of a server is a group, `role:<server>:<role>`, with a preset or a stored role assigned to it at the server. `everyone` is a group too. Users are `alice`, `bob`, and so on, never with a `:`, so a user can never take a group's identifier. Stored roles are named `<server>-<role>` (`acme-helpers`), since a user in two servers holds both servers' roles in one set of grants and two stored roles may not share a name.

Acme holds these overwrites:

- `#welcome`: an `exclude` of `message:send` about everyone. Read only, except for roles that give sending themselves.
- Staff and Archive: an `exclude` of `channel:view` about everyone. Hidden from plain members.
- `#hall-of-fame`, in Archive: an `allow` of `message:read` about everyone. Readable again, sending stays excluded.
- `/server=acme`: a `deny` of `message:send` and of `thread:send` about Quarantine.

A timeout is a `deny` of `message:send`, `thread:send` and `reaction:add` about the member at the server, with an end.

## Where things live

- `servers:<id>`: one document per server: its categories and channels with their place keys, its roles, its members and their roles, its stored roles, its statements.
- `members:<id>`: one document per person: name, password hash, the servers they belong to.
- `channels:<server>:<channel>`: the messages of one channel and of its threads, with the place key of each.
- `sessions:<hash>`: an opaque session, under the SHA-256 of its token, through `kvSessionStore`.

Ids are short lowercase tokens and never hold `:`, `/` or `?`. A place key is never part of a storage key. A route derives the place it asks about from the document it reads, never from the URL.

## Grants and when they are issued again

Grants are issued at sign-in for one base per server the person belongs to (`authz.grants.bases` in `server/unauth.config.ts`), kept in the session record and sent to the browser (`authz.client.grants`, on by default). Presets travel by name (`omit: ["presets"]`). Stored roles travel with their definitions.

Grants answer as the statements stood when they were issued, for 5 minutes at most on the server: `authz.grants.maxAge` in `nuxt.config.ts`. The first request that reads them after that issues them again, once, before it answers. The browser reads its copy with the `clockTolerance` of 5 beside, the room its own clock gets: left to itself it holds the copy 305 seconds. Once it is too old, the page keeps answering from it and fetches `GET /api/_unauth/session` once, and a `POST /api/_unauth/answers` that issued the grants again brings them in its response. A kick, a role given or taken, a role edited, an overwrite or a timeout reaches the grants of the people it is about only then, or with their next sign-in. Reading a channel or a thread, the channels a page lists and the moderation panel wait for it. A page already open keeps the channels it listed until it loads them again.

Every route that writes asks the statements with `authorize(event, question, { fresh: true })`, and sees every change at once: sending a message, sending in a thread, reacting, and the moderation writes (kick, timeout, roles given or taken, roles edited, overwrites). A timed out member's next post is refused, and so is a kicked member's. These routes read no grants, so they never issue them again.

An overwrite about the moderator or about a role they hold, `everyone` included, and an edit of a role they hold change what the moderator holds. The route issues their grants again with `refreshGrants(event)` and says `refreshed: true`, so that the page fetches its state again. The overwrite and role routes are the only ones whose response carries `refreshed`. Nobody else's grants are issued again.

## Storage reads per request

Measured on the dev server, with the session read counted:

| Request                                                  | Reads | Writes |
| -------------------------------------------------------- | ----- | ------ |
| Read a channel                                           | 2     | 0      |
| Post a message or a reaction                             | 4     | 1      |
| Signed-in render of a channel (two servers)              | 6     | 0      |
| `GET /api/_unauth/session` (two servers)                 | 1     | 0      |
| Moderation write (timeout)                               | 3     | 1      |
| Overwrite about a role the moderator holds (two servers) | 4     | 2      |
| Sign-in (two servers)                                    | 3     | 1      |
| Read a channel when grants are too old (issued again)    | 5     | 1      |
| Render of a channel when grants are too old              | 10    | 1      |
| `GET /api/_unauth/session` when grants are too old       | 4     | 1      |
| `POST /api/_unauth/answers` when grants are too old      | 4     | 1      |

- Read: the session, then the channel document.
- Post or reaction: the session, the channel document, then the statements for the question (the member document and the server document), then the channel document is written.
- Render of a channel: the session, the member document and one server document per server for the list of servers, the open server's document for its channels, then the channel document. The list, the channels and the messages are three requests inside the render, so the open server's document is read twice. `GET /api/_unauth/session`: the session alone.
- Moderation write: the session, the server document, then the member document for the statements of the question, then the server document is written. With `refreshGrants`, one more server document per other server, and one session write.
- Issuing grants: the member document and one server document per server, then one session write. A document already read in the request is not read again.

The session store extends an idle session with one more read and write once half of `idle` has passed.

## What it shows

1. Bob sees the channels his roles give, and neither `#staff-room` nor its name.
2. Archive is excluded for everyone. `#hall-of-fame` inside it is given back for reading, not for sending. Frank's Moderators role still gives the whole Archive, since an exclusion about everyone takes out only what everyone gave.
3. Quarantine's deny blocks Dave in every channel, though Moderators give him sending. He still reads.
4. Carol is timed out for three seconds. She reads, she may not send: her post asks the statements and is refused at once, while her grants, issued before the timeout, still say she may. Once the end has passed she sends again, with nothing written in between.
5. Erin is given Helpers. Her grants do not say she may time out until they are issued again, but her timeout is allowed at once, since it asks the statements.
6. Helpers is edited. Erin's grants keep the old definition until they are issued again, then follow the new one. Her moderation writes follow the new one at once.
7. Alice holds grants for Acme and Globex. A question about Initech is not covered by them, and the server, asking the statements, refuses it.
8. Frank is demoted. His grants still say he may kick, and still open the moderation panel until they are issued again. His kick is refused at once, since it asks the statements. Gina is kicked. Her post is refused at once, she reads Acme until her grants are issued again, then loses it.

## What the model does not do here

- **An administrator above every overwrite.** The real product's administrator permission and server owner pass every channel overwrite. Here nobody stands above a statement: `admin` is `*`, and a deny about one of Alice's roles would block her too.
- **A role's allow beating another role's deny.** In the real product, on one channel, an allow of any role wins over a deny of another. Here a `deny` blocks whatever gives the permission (G2). The application uses `exclude` where a narrower allow must give something back, and `deny` only for what nothing may lift (Quarantine, timeouts).
- **An overwrite on everyone that takes from every role.** In the real product, an overwrite on everyone takes the permission out of what any role gave server-wide, unless a role overwrite gives it back. Here an exclusion about a group takes out only what that group gave (G4). The application keeps roles additive over everyone (Helpers holds only `member:timeout`), so that an exclusion about everyone hides a category from everyone who holds nothing more.
- **Overwrite layers in a fixed order.** The real product applies everyone's overwrite, then the roles', then the member's, at one channel. Here the order is depth, and at one place an exclusion wins over what the same place gives (Section 7).
- **A hidden category's existence.** The grants sent to the browser hold the key of a place their holder is excluded from (Section 13), so Bob's browser learns that `/server=acme/category=staff` exists, not the channels in it.
- **Timeouts end with the clock tolerance in the browser.** A dated deny lasts `authz.grants.clockTolerance` (5 seconds) longer when grants are read (Section 8.3). A send asks the statements, so the server ends a timeout on time. Grants that hold the deny keep it in the browser 5 seconds longer.

## What the application leaves out

- Who may act on whom: a moderator may time out or kick an administrator, and whoever holds `role:manage` can make a role give anything (Section 13).
- Moving or deleting channels, invites, and messages beyond the last 200 of a channel.
- Concurrent writes to one document: the last write wins.
