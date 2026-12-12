# Files playground: grants for the platform, statements for the content

A small file platform on the unauth module `unauth/nuxt`. Its permissions have the shape of a well-known shared-drive product: an organisation, drives, folders inside folders, files, people and teams, shares with an end. It is the hybrid corner of the module:

- **Grants for one small place.** Each member of an organisation carries grants for its administrative area, `/org=acme/area=admin`, issued at sign-in (`authz.grants.bases` in `server/unauth.config.ts`). They hold what sits on that area's chain (`/`, `/org=acme`, the area) and nothing under a drive. Billing, members and creating a drive are asked there, on every page, and answered from the grants with no read of the statements, on the server and in the browser (`authz.client.grants`, on by default).
- **Statements for everything deep or numerous.** What one person was shared has no bound, so no file, folder or drive is in the grants. A question on content is not covered by them, and the module asks the statements: one read, joining the person's teams in the same query.
- **The browser gets answers only.** The page asks, through one `usePermissions(need)`, the actions of the items on screen. No statement reaches the browser. The grants it holds name two places, the organisation and its area.

## The model of it

**Places.** `/org=acme/area=admin` and `/org=acme/drive=company/folder=design/folder=drafts/file=sketch`. The catalog declares the structure: `org` under the root, `area` and `drive` under `org`, `folder` and `file` under `drive` and under `folder`. A value is the item's id, which never changes. Every route takes an id and reads the key from the `items` table, never from the request. The area is no row: its key is built under the organisation's key.

**Permissions.** `file:read`, `file:comment`, `file:write`, `file:share`, in a chain (each implies the one before), `folder:create`, `drive:create`, `drive:manage`, `member:manage`, `billing:read`.

**Presets.** No stored roles.

| Preset      | Entries                                         |
| ----------- | ----------------------------------------------- |
| `viewer`    | `file:read`                                     |
| `commenter` | `file:comment`                                  |
| `editor`    | `file:write`, `folder:create`                   |
| `manager`   | `editor`, `file:share`, `drive:manage`          |
| `org-admin` | `member:manage`, `drive:create`, `billing:read` |
| `billing`   | `billing:read`                                  |

**Subjects.** People are `user:<name>`, teams `team:<id>`. A statement about a team applies to its members: `statements` reads the person's memberships in the same query as the statements. Membership of the organisation is a column of `people`, not a group. Erin belongs to none: she holds no grants and every answer of hers comes from the statements.

**Rules of this application, not of the model.**

- Seeing a file or a folder is `file:read` there. A folder is listed to whoever may read it, with the children they may read.
- Creating a file needs `file:write` in the folder, a sub-folder `folder:create`. Nothing is written for the creator: what applies to the folder applies to the new item.
- Sharing places an `assign` of `viewer`, `commenter`, `editor` or `manager` on the item, with an optional end. It needs `file:share` there, a manager also `drive:manage`. Nobody shares with themselves or with a team they are in.
- Moving needs `file:write` on the item and on where it goes, inside its organisation.
- Members, platform roles and drives need `member:manage` or `drive:create` in the area. Nobody changes their own.

Every route that writes a statement or a membership asks with `{ fresh: true }`. Every statement is checked with `validateStatement` before it is written.

**Moves.** `POST /api/items/:id/move` rewrites, in one transaction, the key of the item and of everything under it, in `items` and in `statements`, with the range `placeRange` gives. The keys are `text COLLATE "C"`, so that range is byte by byte. A share on the item moves with it. No grants need issuing again: none covers content.

**When grants are issued again.** Grants answer as the statements stood when they were issued, for 5 minutes at most on the server: `authz.grants.maxAge` in `server/unauth.config.ts`. The first request that reads them after that issues them again, once, before it answers. The browser reads its copy with the `clockTolerance` of 5 beside, the room its own clock gets: left to itself it holds the copy 305 seconds. Once it is too old, the platform bar keeps answering from it and the page fetches `GET /api/_unauth/session` once, then asks the items on screen again in one `POST /api/_unauth/answers`. A platform role given or taken, or a team joined or left that holds something in the area, reaches the grants of the person it is about only then, or with their next sign-in. `GET /api/billing`, `GET /api/teams` and the platform bar of the page wait for it. The routes that write in the area ask fresh and see the change at once. Nobody changes their own platform roles or memberships, so no route issues the writer's grants again. Content never waits: no grant covers it, so every question on content asks the statements, and a request about content alone never issues grants again.

## Run

```sh
NUXT_UNAUTH_ORIGIN=http://localhost:4104 pnpm --dir playgrounds/files dev --port 4104 --host localhost
```

From the repository root, after `pnpm install` and `pnpm dev:prepare`. The database is PGlite in `.data/pglite`, through `nuxt-pglite`, its schema the migrations of `server/db/migrations`, applied from `init` in `server/pglite.config.ts`. When it is empty, `init` writes the seed of `server/db/seed.ts`. Sessions are opaque, kept in `.data/sessions` (Nitro's `fs` driver) under the SHA-256 of their token. Delete `.data` to start over.

## What it shows

1. **folder-role-reaches-a-new-file.** Alice creates Notes in Plans. Carol, `editor` of Plans, writes it. She reads Logo in Design, as staff, and may not write it.
2. **dated-share-ends.** Alice shares Budget with Dave as `editor`, ending three seconds later. Dave writes it the second before the end and is refused at it. He still reads it, through his `viewer` on Plans.
3. **guest-reads-one-file.** Erin holds no grants, sees no drive, and finds Roadmap alone under "Shared with me". She reads it, may not write it, may not read Budget beside it nor open Plans.
4. **team-join-next-request.** Alice adds Frank to Design. His next request writes Logo, with the same session and the same grants: Design holds nothing in the area.
5. **exclude-gives-back-deny-holds.** HR excludes `file:read` for Staff, Handbook gives `viewer` back to Staff. Bob does not see HR, reads Policies in Handbook, not Salaries. Irene writes Salaries through HR's own role, which the exclusion does not touch. Henry's deny on HR holds in Handbook, even once Alice shares Policies with him as `editor`.
6. **move-carries-its-share.** Alice moves Brief from Design to Plans. Judy (Design) no longer writes it, Carol (Plans) does, and Dave's `commenter` share on Brief itself moved with it.
7. **the-split-measured.** Billing in the area is covered by Alice's grants: allowed, zero reads. So is Bob's billing through Finance. Budget is not covered: it is asked of the statements, one read. So is `drive:manage` at `/org=acme`: her grants hold her statement there but do not cover the organisation.
8. **demoted-admin.** Alice takes `org-admin` from Grace. Grace's grants still say she manages members, in her page and on the server: `GET /api/teams` and `GET /api/billing` still answer her. Her membership write asks fresh and is refused at once. Her first request once her grants are too old issues them again, and they say no. Alice's grants are not issued again.

## Seeded people

Every password is `pw`.

| Name | Holds |
| --- | --- |
| alice | `org-admin` in the area, `allow drive:manage` at `/org=acme`, `manager` of Company, staff |
| bob | staff, in Finance (`billing` in the area) |
| carol | staff, `editor` of Plans |
| dave | staff, `viewer` of Plans, `commenter` of Brief |
| erin | outside Acme, `viewer` of Roadmap |
| frank | staff |
| grace | `org-admin` in the area, staff |
| henry | staff, `deny file:read` on HR |
| irene | staff, in HR (`editor` of HR) |
| judy | staff, in Design (`editor` of Design), `manager` of Labs |

Staff is `viewer` of Company. HR holds `exclude file:read` about Staff, Handbook `viewer` for Staff.

## What a request costs

Measured with temporary traces on the dev server, signed in as Alice. A database round trip is one query, a transaction counted as its statements. Storage is the session store.

| Request                                       | Database | Reads of the statements | Storage  |
| --------------------------------------------- | -------- | ----------------------- | -------- |
| Sign-in, member                               | 2        | 1, for grants           | 1 write  |
| Sign-in, guest                                | 1        | 0                       | 1 write  |
| Platform question (`GET /api/billing`)        | 1        | 0                       | 1 read   |
| Signed-in page render of a folder             | 3        | 2                       | 2 reads  |
| Guest page render                             | 3        | 2                       | 2 reads  |
| Folder in the browser: `GET /api/folders/:id` | 2        | 1                       | 1 read   |
| then `POST /api/_unauth/answers`              | 1        | 1                       | 1 read   |
| `GET /api/_unauth/session`                    | 0        | 0                       | 1 read   |
| Open, write or comment a file                 | 2, 3     | 1                       | 1 read   |
| Share                                         | 3        | 1                       | 1 read   |
| Move                                          | 4        | 1                       | 1 read   |
| Membership or platform role change            | 4        | 1                       | 1 read   |
| A request that reads too old grants           | +1       | +1, for grants          | +1 write |

- The page render: it fetches `GET /api/folders/:id` through `useRequestFetch()`, with the browser's cookie: the folder with its parent and children in one query, then one read of the statements for every item on screen. The page's `usePermissions(need)` reads the statements once more, in the render's own request, and the platform bar is answered from the grants. Each of the two requests reads the session once. The payload holds the user, grants of 190 bytes naming `/org=acme` and its area, and the answers for the items shown, 7.9 kB of HTML for Plans.
- A folder opened in the browser costs two requests of one read each: the route reads the statements to know which children to list, and the page asks their actions. The route's answers cannot reach the page's state.
- Checking the age of the grants reads nothing. Grants found too old cost the read of the statements that issues them again, and one session write. A page render, `GET /api/_unauth/session` and a platform question read the grants. A request about content alone does not.
- Platform questions in the browser cost nothing: they are answered from the grants in the state. Once the grants in the state are too old, the page fetches `GET /api/_unauth/session` (one read of the statements and one session write, when the server has not issued them again yet), then `POST /api/_unauth/answers` for the items on screen (one read), since the new state holds no answers.

## What the model does not do here

- **An owner above every share.** The real product has one owner per file whom no share can lock out, and owners transfer ownership. Here nobody stands above a statement (Section 12): a creator holds what the folder gives them, and Alice's `manager` role yields to a deny about her like anyone's.
- **A folder limited to the people added to it.** The real product lets a folder stop inheriting access from above. An exclusion about a group takes out only what that group gave (G4): HR closes to Staff, while Alice's `manager` of the whole drive still reads Salaries. Closing a folder to everyone above it takes an exclusion about each group or subject, or a separate permission asked there.
- **Link sharing.** "Anyone with the link" is an attribute of the request, not a subject. The model has no conditions (Section 12), and this application has no links.
- **Sharing settings that hold for every editor but a few.** "Editors cannot share" applies to all editors except managers. A deny on a group blocks every member and nothing lifts it for some (Section 12).
- **Who has access.** The model answers for one subject. Listing everyone who may read a file is a scan of the store it offers no operation for, and the page does not show it. "Shared with me" is this application's query of the statements placed on items about the person directly, not through a team.
- **One file in two folders.** One thing has one place (Section 6). A move rewrites keys, and a second location would have to be a shortcut of the application.
- **Administrators who see everything.** An organisation administrator here reads nothing of the content unless something gives it: `org-admin` holds platform permissions only, and the area covers no drive.
- **A membership with an end.** A team has members until they are removed. A temporary share is a statement with an end.
