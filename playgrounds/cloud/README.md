# Acme cloud console

Try changing someone's access while they stay signed in. Nuxt seals just their demo identity in an eight-hour session. **Every protected request checks current statements on the server.** There are no grants, permission cookies, browser catalog or browser evaluator.

## Run locally

Use Node with `node:sqlite` (tested on Node 26) and pnpm. From the repository root:

```sh
pnpm install
pnpm dev:prepare
pnpm --dir playgrounds/cloud dev:prepare
pnpm --dir playgrounds/cloud dev
```

Open `http://localhost:3000`. Choose an account and enter `pw`. These public accounts and sample secrets are for local use only. Build and deploy record operations without contacting a service. Don't enter real secrets. SQLite runs in memory in one server process. Restart that process to restore the seed. Signing out clears the browser cookie, not retained copies.

## Change access without signing in again

Use two browser profiles or a private window so the accounts have separate cookies. Make the change in one window and try the original action in the other. The old button can still be visible. The server checks again when you click it. Reload to update the controls.

1. Sign in as `erin`. Open `site`, read `index.html` and save a new object. Run a build on `web-prod` and deploy `frontend`. The `editor` assignment on `eng` reaches these resources through `web`. It doesn't reach `tf-state` under `ops`.
2. As `sam`, open `analytics`. Enter `user:olivia`, choose **deny**, enter `secret:access` and click **Save rule**. Even `olivia`, the owner, can't reveal `db-pass`. She can still reveal `web-token`. As `sam`, use **Remove rule** with the same three fields to restore access.
3. As `carl`, open `web-token`. You have `editor` on `web-prod` but the contractors group has a deny on `acme`. As `sam`, open `acme`, choose `group:contractors` and `carl`, then **Remove member**. Reload as `carl` to reveal the sample value. `cora` remains blocked. Removing `max` from `group:acme` leaves him with an empty tree.
4. As `olivia`, choose **Custom roles**, then `release-manager`. Add `bucket:write` to the comma-separated entries and save. `rita` can now save objects in `site` and `pia` in `stage-site`. Changing a role affects rules that restrict access too.
5. As `sam`, open `site` and assign `viewer` to `user:gina` with an expiry a minute ahead. `gina` sees only that bucket, not its ancestors. After the deadline, opening an object fails even without another write.
6. As `olivia`, move `web-stage` to `data`. `wes` loses the team's inherited ability to deploy `stage-frontend`. `dora` gains it. `pia` keeps the assignment on the project itself. Moving a folder changes ancestry for every descendant too.
7. As `sam`, assign `bucket:*` to `user:erin` on `infra`. Now she can write to `tf-state`. Add an **exclude** with the same subject and value at `infra` to cut that assignment. Assigning the permission at `tf-state` restores it. A deny would still block it.

To preview a vocabulary change, start a fresh run with `CLOUD_CATALOG=next pnpm --dir playgrounds/cloud dev`. Open `tf-state` as `mia`. Her `operator` wildcard covers the new `bucket:delete` permission without giving her access management. The preview doesn't delete buckets. **Delete project** does remove the project, descendants, data and attached rules from the running instance.

## Where checks happen

```text
sealed identity → SQLite snapshot → current role catalog → relevant rules → server decision
                                                                          ↓
                                                        panel controls or protected operation
```

[Session configuration](server/unauth.config.ts) uses `unauth/nuxt` with its generated session and logout routes. The [access checks](server/utils/access.ts) use `unauth/z` directly because the application edits the catalog in SQLite. A protected request combines presets and up to 16 custom roles of 24 entries each. The server validates edits against the complete proposed catalog, including referenced roles. Preset names are reserved. Only `role:manage` at `/` permits editing.

The caller supplies resource IDs, never ancestry. The server pairs each target chain with the candidate values from `related()`. One query selects live assignments, denies and exclusions for the account and its direct groups. The query and reader use the same time in seconds. Use `assign` for both permissions and roles. `bucket:write` implies `bucket:read`, not `object:read`.

- Rule changes require `access:manage` at the resource. Managers can delegate more than they hold, but can't change rules about themselves or their own groups. A save replaces the expiry for the same resource, subject, kind and value. The console never lists statements.
- Group changes require `access:manage` on `acme`. Nobody can change their own membership. Only managers see the roster.
- A move requires `resource:move` at both ends. The [move handler](server/api/move.post.ts) rewrites the canonical path of the source and its descendants. Rules reference stable resource IDs, so their places follow automatically.
- Writes use `BEGIN IMMEDIATE` before the policy read. The check and the write run synchronously in one SQLite transaction. Refusals roll back. Reads use one snapshot. This doesn't prevent a later authorized edit from replacing an earlier one.

## Costs and limits

SQLite makes **zero storage network trips**. Counts below are local SQL statements after initialization, excluding transaction boundaries.

| Request | Local SQL | Response |
| --- | --: | --- |
| Sign in, session read or logout | 0 | Identity or empty response. Cookie size doesn't grow with access. |
| Console | 3-4 | At most 21 visible nodes and one panel. The optional fourth query returns up to 32 object names and sizes, 20 operations or the three groups and their members. |
| Object or secret read, build, deployment, upload, project deletion or membership change | 4 | One value or a short confirmation. Object text is limited to 20,000 characters and JSON requests to 64 KiB. |
| Rule change or move | 5 | Confirmation only. A move writes one row per moved resource. |
| List or save custom roles | 2-3 | Custom definitions for a role manager, or the saved name. |

A navigation makes one page request. Server rendering calls the session route internally, then the console for a signed-in user and the roles route only for an authorized editor opening **Custom roles**. Hydration reuses those results. Opening content takes one browser request. A successful write takes a POST and one refresh or navigation. Sign-in and sign-out also navigate. The server's rule lookup grows with requested chains, candidate values and matching personal and group rules, not assignments in unrelated subtrees. The fixed tree can shrink but can't grow. The object list shows the first 32 names in order. Other objects can be opened by name.

## Verify

```sh
pnpm --dir playgrounds/cloud typecheck
pnpm --dir playgrounds/cloud test:access
```

The [HTTP test](test/access.mjs) builds Nuxt 4.7 with Nitro 3, starts a production middleware listener on loopback with a temporary sealing key and exercises refusals and changes using the original cookies.
