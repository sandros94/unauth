# Cloud console playground: statements only

A small cloud console on the unauth module `unauth/nuxt`. Its permissions have the shape of a cloud resource hierarchy: an organisation, folders inside folders, projects, and the buckets, services and secrets of a project. It is the fully statement-based corner of the module:

- **No grants.** The catalog is in [`nuxt.config.ts`](./nuxt.config.ts), with no `authz.grants`. The session is a sealed cookie holding the user and nothing else (`{ id, name }`).
- **Every gated request asks the statements.** Each check reads the statements of the resource and of every place above it, so a deny someone writes holds on the very next request, and so does a removed membership, an edited role or a move. Nothing about permissions travels in the cookie.
- **The browser gets answers only.** A resource's page asks, through one `usePermissions(need)`, the actions of the resource it shows. No statement, no catalog and no code of `unauth/z` reaches the browser.

## The model of this console

**Places.** `/org=acme/folder=eng/folder=web/project=web-prod/bucket=site`. The catalog declares the structure: `org` under the root, `folder` and `project` under `org` and under `folder` (so folders nest), `bucket`, `service` and `secret` under `project`. Each value is the resource's id, which never changes. Every route takes a resource id and reads its key from the `resources` table, never from the request.

**Permissions.** `resource:read` (see it in the console), `resource:move`, `bucket:read`, `bucket:write` (implies `bucket:read`), `object:read`, `build:run`, `service:deploy`, `secret:access`, `project:delete`, `access:manage`, `role:manage`.

**Presets.**

| Preset     | Entries                                                                  |
| ---------- | ------------------------------------------------------------------------ |
| `viewer`   | `*:read`                                                                 |
| `editor`   | `viewer`, `bucket:write`, `build:run`, `service:deploy`, `secret:access` |
| `deployer` | `resource:read`, `build:run`, `service:deploy`                           |
| `operator` | `*`, `-access:manage`, `-role:manage`                                    |
| `owner`    | `*`                                                                      |

**Stored roles.** Custom roles live in the `roles` table, seeded with `release-manager = ["deployer", "bucket:read"]`. An edit reaches everyone who holds the role on their next request. Stored roles are one namespace for the whole application, so editing one needs `role:manage` at the root `/`.

**Groups.** `group:acme` (the staff), `group:web-team`, `group:contractors`. A statement about a group applies to each member. Subjects are `user:<name>` and groups `group:<name>`, so the two never collide.

**Statements.** `allow`, `assign`, `deny` and `exclude`, at any place, with an optional end (`expires_at`).

**Writes, and who may make them.** These are the application's rules, not the model's:

- Placing or removing a statement at a resource needs `access:manage` there. Nobody writes about themselves or about a group they are in. Anyone with `access:manage` may hand out any role there, as the real platforms allow.
- Editing a stored role needs `role:manage` at `/`. A stored role cannot take the name of a preset.
- Moving a folder or a project needs `resource:move` on it and on where it goes, both answered from one read.
- Adding or removing a member needs `access:manage` at the group's organisation. Nobody changes their own memberships.

Statements are checked with `validateStatement` before they are written, every issue at once. Roles are checked with `assertRole` inside `withUnauthErrors`, which answers the first issue with its status and its `code` in `data`.

The write routes call `authorize(..., { fresh: true })`, and a move `answers(..., { fresh: true })`. With no grants every answer is already fresh: `authorize` reads the statements on every call, with or without the option. It is kept so that turning grants on later cannot open these routes to grants issued before a change.

**Moves.** The model cannot know that a thing moved. `POST /api/resources/:id/move` rewrites, in one transaction, the key of the resource and of everything under it, in `resources` and in `statements`, with the range `placeRange` gives. Statements placed on the moved project move with it. What applied through the old folder no longer does, what is placed on the new folder now does.

**The statements read.** `authz.statements` in [`server/unauth.config.ts`](./server/unauth.config.ts) runs one query ([`server/utils/statements.ts`](./server/utils/statements.ts)): the subject and every group it is a member of, joined from `memberships`, the statements of those identifiers at the keys of `scope.chain`, narrowed to `scope.values` when the module passes them, and every stored role those statements assign with each role they reference. The query leaves out the statements that ended by `scope.at`, the time the engine decides from this read with, never the clock of the database.

## Run

```sh
pnpm --dir playgrounds/cloud dev
```

From the repository root, after `pnpm install` and `pnpm dev:prepare`. The database is SQLite at `playgrounds/cloud/.data/cloud.sqlite`, through Nitro's `useDatabase`. When it is empty, the server writes the seed of [`server/db/seed.ts`](./server/db/seed.ts) at the first request. Remove the file and restart to reset it.

## What it shows

1. **folder-role-reaches-down.** erin's `editor` on `eng` gives `bucket:write` on `site`, five levels down, and on `warehouse`. Not on `tf-state` (ops), `scratch` (sandbox) or the organisation.
2. **deny-blocks-the-owner.** olivia holds `owner` on acme. sam denies her `secret:access` on `analytics`: she is refused there and on `db-pass`, still allowed on `web-token` and `tf-token`, and still writes `warehouse`. She cannot remove the deny herself. Once sam removes it, she is allowed again.
3. **team-deny-and-leaving.** `group:contractors` is denied `secret:access` on acme. carl and cora both hold `editor` on `web-prod` and are refused `web-token`. sam takes carl out of the group: carl reads `web-token` on his next request, cora is still refused.
4. **exclusion-and-wildcard.** mia's `operator` on `ops` gives `bucket:write`, `project:delete` and `secret:access` there, not `access:manage`. sam allows erin `bucket:*` on `infra`: she writes `tf-state`. `bucket:delete` is not in the catalog, so asking it is refused with `ERR_AUTHZ_PERMISSION_UNKNOWN`. Start the server with `CLOUD_CATALOG=next`, a catalog that declares `bucket:delete`, and erin's `bucket:*` and mia's `*` give it with no new write.
5. **stored-role-edit.** rita (on `web`) and pia (on `web-stage`) hold `release-manager` and may not write buckets. olivia adds `bucket:write` to the role: both write on their next request, with the session they had.
6. **temporary-guest.** gina is outside acme. sam assigns her `viewer` on `site`, ending three seconds later. Her tree shows `site` alone, she reads it, and nothing else. At the end she is refused, with nothing written in between.
7. **project-move.** olivia moves `web-stage` from `web` to `data`. wes (through `group:web-team` on `web`) and rita (on `web`) lose it, dora (`editor` on `data`) gains it, pia's own assignment on the project moved with it.
8. **removed-member.** max holds only what `group:acme` gives. sam removes him from the group: his next request is refused and his tree is empty.

## Seeded people

Every password is `pw`.

| Name | Holds |
| --- | --- |
| olivia | `owner` on acme, `role:manage` at `/`, in `group:acme` |
| sam | `allow access:manage` on acme, in `group:acme` |
| erin | `editor` on `eng`, in `group:acme` |
| carl, cora | `editor` on `web-prod`, in `group:contractors` (`viewer` on `eng`, denied `secret:access` on acme) |
| mia | `operator` on `ops`, in `group:acme` |
| rita | `release-manager` on `web`, in `group:acme` |
| pia | `release-manager` on `web-stage`, in `group:acme` |
| wes | in `group:web-team` (`editor` on `web`) and `group:acme` |
| dora | `editor` on `data`, in `group:acme` |
| max | in `group:acme` (`viewer` on acme) only |
| gina | nothing: a guest from outside acme |

## Database round trips

Measured with a query trace. Reading the cookie needs no query. Every read of the statements is one query.

- **A page render, signed out**: none.
- **A page render, signed in**: three. The render fetches `GET /api/resources` through `useRequestFetch()`, with the browser's cookie: the resources, then one read of the statements that answers whether each node is visible (`resource:read` on every node of the organisation). The page's own `usePermissions(need)` then reads the statements once more, in the render's own request. A resource's page adds the request of its panel, one read and one query, as in the browser.
- **A gated action** (a build, a deployment, an upload, a secret or an object read): three. The resource, one read of the statements, then the read or the write.
- **The tree in the browser** (`GET /api/resources`): two, as the render.
- **Placing or removing a statement**: four, five for an assignment. The resource, the statements, the subject check, the stored role it names, the write.
- **Editing a stored role**: three. The statements, every stored role for `assertRole`, the write.
- **A move**: two reads and one transaction. Both resources in one query, one read of the statements for the two questions, then two `UPDATE`s, of `resources` and `statements`, in one transaction.
- **A membership change**: three. The group, the statements, the write.
- **After a write in the browser**: a move or a deletion fetches `GET /api/resources` (two), then one `POST /api/_unauth/answers` (one read) for the places that changed. A role edit calls `usePermissions().refresh()`: one `POST /api/_unauth/answers`, no `GET /api/_unauth/session`.

What a page asks is bounded by what it shows: the visible check covers every node of the organisation, a resource's page the actions of that resource and the folders it may move into. Past 64 questions, the browser splits its `POST /api/_unauth/answers`, one read each.

The access panel places and removes statements by their four identifying fields, typed in. It cannot list the statements at a node: statements never reach the browser.

## What the model does not do here

- **Conditions.** A real platform attaches conditions to a role binding: a resource tag, a request attribute, a time of day. A statement's only condition is its end. A condition on the state of a thing would be another permission, and one on the request is the application's check before it asks.
- **Exceptions to a deny.** A real deny policy can name principals it does not apply to. Here a deny about `group:contractors` blocks every member, and nothing lifts it for one of them: an exempt person stays out of the group.
- **Service accounts and credentials narrower than their user.** A downscoped token or an impersonated account holding less than the person behind it is an intersection, and the model only adds and blocks. Nothing here models them.
- **A membership with an end.** Group memberships in a real directory can expire. Here a membership lasts until it is removed. Temporary access is a statement with an end, as gina's.
- **Who has access to a resource.** The model answers a question for one subject. Listing every subject that holds a permission at a place is a scan of the store, which the model offers no operation for. The console does not show it.
- **Custom roles scoped to an organisation or a project.** A stored role is defined once, for every place. This console has one namespace of custom roles, edited with `role:manage` at the root.
- **Limits on what a writer may hand out.** Who may grant which role, and whether a writer may restrict someone who holds more, are the application's rules. This console has only those listed above.
