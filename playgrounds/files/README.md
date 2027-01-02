# Files: shared drives in Nuxt

Sign in, share a file, change a team and try the same action again. Each action makes **one browser request**. Read responses include the controls for that resource. There’s no follow-up permissions request.

## Run locally

From the repository root, with the workspace dependencies installed:

```sh
pnpm dev:prepare
pnpm --dir playgrounds/files dev --host localhost --port 4104
```

Open `http://localhost:4104`. The default `FILES_STORAGE=memory` uses in-memory PGlite and a process-local KV map. Restarting the process discards changes. No local database directory, external account or service is required. Nuxt can create the development session secret.

Use the password `pw` for every seeded account. These credentials are for the in-memory playground only. Use separate browser profiles for different users.

1. Sign in as `alice`. Open **Drives and shared items**, then **Company** and **Plans**. Create a file. Open its ID as `carol` and edit it. Carol can read Logo in Design but can’t edit it.
2. Open `budget` as Alice. Under **Manage sharing**, give `user:dave` the `editor` role for 30 seconds. Dave can save until the deadline. Afterward he can still read Budget. To remove an assignment early, enter the same recipient and role and choose **Remove share**.
3. Sign in as `erin`. Only Roadmap appears. Opening `plans` or `budget` by ID fails. Erin’s profile comes from Postgres on a cold read and KV on a repeat read within the same cache window.
4. As Alice, open **People** and add `frank` to Design. Frank can now save Logo. Remove him and the server refuses another save immediately, even if an old page still shows the button.
5. Move `brief` from Design to Plans. `judy` loses editing through Design and Carol gains it through Plans. Dave’s direct commenter role follows Brief. Alice can also create a drive from **Drives and shared items**. Its creator becomes its manager.
6. Remove `grace`’s `org-admin` role. Her existing session no longer opens People or Billing or authorizes changes. Refresh the page to update the navigation. `bob` still sees Billing through Finance.
7. Bob can’t open HR or Salaries. He can open `policies` by ID. HR excludes the Staff route and Handbook restores it with a narrower assignment. `irene` can edit Salaries through the HR team. `henry` has a personal deny on HR that even a direct share of Policies cannot lift.

### How access works

```text
Profile           sealed session → Workers KV → Neon Postgres
Content           Workers KV → Neon Postgres
Administration    Neon Postgres
Every write       Neon Postgres selection → conditional Postgres statement
```

[The catalog](shared/catalog.ts) defines the vocabulary. [The session configuration](server/unauth.config.ts) projects a username, selected profile grants and three exact administrative answers. The session itself has a fixed 5-minute lifetime. It contains neither admin authority nor content assignments. Members carry their own profile and `profile:read`. The guest’s grants leave that question uncovered. The [profile handler](server/api/profile.get.ts) then checks a separate profile snapshot. No tier retrieves fresher profile fields to pair with older permissions.

The initial server render uses `useAuthSession()`. The page reuses its result at hydration. On sign-in, [the page](app/app.vue) calls `$sessionFetch('/api/login', { method: 'POST', body })`. The [login response](server/api/login.post.ts) updates both `useAuthSession()` and `useAuthz()` without a second request or another admin query. Sign-out returns no JSON, so the page uses `$fetch` and clears local state after success. Each open item has its own `useAuthz()` reader. Billing uses `fetchAccess` from `#unauth/addons` with manual execution. The controls are hints. The server checks every operation again.

[Content reads](server/api/content.get.ts) ask for one item or page, not all the user’s shares. [The SQL function `facts(actor, target)`](server/db/schema.ts) follows parent IDs to the root, selecting personal rules and rules from current teams. Only the single Acme tree is modeled. Items have one parent. Moving a folder changes one edge, so descendants keep their own rules and inherit the destination’s rules. Both ends must allow writing. A move cannot create a cycle. Sharing requires `file:share`, plus `drive:manage` to assign a manager. Nobody can share with themselves or a team they belong to, or change their own platform roles or teams.

[KV](server/utils/storage.ts) stores one complete JSON value per subject, item or list, mode, page and 5-second generation. The value holds the data and scoped evidence selected by **one SQL statement**. Each read checks the key binding, evaluates timed rules at one instant and projects only allowed data and exact decisions. A missing key or uncovered selection goes to Postgres. A denial stops that check. Storage errors, a mismatched key or malformed evidence encountered during the read fail the request. The app trusts its own snapshot writer. It doesn't validate unrelated entries on every read. An explicitly denied item and an absent item both return `404`.

Reads can lag for the remainder of the generation. A revoked reader may see the old file, never a later edit with that old access. Independent cold readers can publish different whole snapshots under the same key. No read merges them. KV retention is 60 seconds, but the next generation uses a different key. Eventual consistency can cause extra misses. Keep application and database clocks synchronized. Change the key prefix and rotate session secrets before incompatible policy changes or reusing identifiers.

[Content changes](server/api/change.post.ts) and [administrative changes](server/api/admin.post.ts) read the authority’s revision with the evidence. [The conditional write](server/utils/changes.ts) advances that revision only if it still matches and the supporting timed rules have not ended. Every mutation depends on that update in the same statement. Competing writes can return `409` even on unrelated files. Reopen and check the values before retrying. This protects the authorization decision between selection and mutation. It doesn’t merge simultaneous edits made from older browser views. Every writer must participate in this revision protocol.

## Costs and limits

Each row represents one browser action. PGlite runs the same queries without network round trips. Sealed cookies need no session store. No handler contacts Hyperdrive.

| Action | KV requests | Postgres requests |
| --- | --- | --- |
| Sign in | 0 | 2: password and profile, then admin navigation |
| Signed-in initial render or session refresh | 0 | 1 for admin navigation |
| Guest initial render or sign out | 0 | 0 |
| Covered profile | 0 | 0 |
| Content or uncovered profile, warm | 1 GET | 0 |
| Cold successful read | 1 GET and 1 PUT | 1 |
| Existing but uncovered KV entry | 1 GET | 1 |
| People or Billing | 0 | 1 |
| Write | 0 | 1 selection and 1 conditional write, or just the selection on denial |

Measured locally with Alice and the seed data: a 527-byte cookie name and value on authenticated requests, 75 bytes of public grants, 403 bytes of sign-in JSON, 49 bytes for Profile, 855 bytes for Plans and 868 bytes for Budget on a cold read. These exclude transport overhead. Cookie size depends on profile fields, not file count. Postgres and KV data grow with the selected paths, applicable rules, teams, contents and comments. Only the app server receives content evidence. The browser receives item names, IDs, the open item’s place and controls, not the underlying policy.

The app checks up to 20 candidates per page before filtering. A page may be empty even when another page has results. Higher offsets can require more work inside Postgres. People uses 20 members per page and the fixed team directory. Files hold up to 4,000 characters and show the latest 20 comments of up to 500 characters each. Use **Open by ID** to reach a share without knowing its parents. After saving, the app offers the affected ID instead of automatically making a second request.

## Deployment adapter

The Cloudflare Worker and Nitro 3 Node builds can use the [Neon HTTP SQL and Cloudflare Workers KV REST adapter](server/utils/storage.ts). It contacts the Neon endpoint directly, without a query cache. It rejects redirects from either service without forwarding credentials. This is an adapter example, not automated provisioning. The app does not create remote tables, accounts or credentials.

- Use a dedicated database with [the schema](server/db/schema.ts). Supply your own people, password hashes, teams, memberships, items and rules. The [password verifier](server/password.ts) accepts Argon2id v19 PHC strings with a 16-byte salt, a 32-byte tag and integer costs `m=19456-65536` (KiB), `t=2-4`, `p=1-4`. Check CPU and memory limits before choosing costs. The JavaScript calculation blocks the isolate. The first login also creates a dummy hash for missing accounts. Keep the `acme` organization and its `admin` area. The [in-memory seed](server/db/local.ts) illustrates the relationships, not deployment credentials. Reserve `home` for the listing. Only content assignments may have deadlines.
- Set `FILES_STORAGE=neon`, `FILES_DATABASE_URL` (a direct `postgresql://` Neon connection string), `FILES_KV_ACCOUNT`, `FILES_KV_NAMESPACE` and `FILES_KV_TOKEN` in the server environment. Use a private, dedicated namespace and a token scoped to KV reads and writes. Treat its contents as confidential and trusted. No browser receives these credentials.
- Set `NUXT_APP_SECRET` to a shared random secret of at least 32 characters and `NUXT_UNAUTH_ORIGIN` to the public HTTPS origin. Forward that scheme and host accurately. Keep personalized responses out of shared caches. For Node, use `pnpm --dir playgrounds/files build` and `pnpm --dir playgrounds/files start`.
- To build for Workers without deploying, run `pnpm --dir playgrounds/files build:worker`. Use the generated `.output/server/wrangler.json` and set the variables above on the Worker. Use secrets for credentials and `NUXT_APP_SECRET`. Only the Node build supports the in-memory mode. This example uses the KV HTTP API, not a native namespace binding.

This playground has no production account lifecycle, password rate limiting or individual sealed-cookie revocation. Sign-out clears the browser cookie, not retained copies. Don’t expose the demo account set to the internet.

## Verify

```sh
pnpm --dir playgrounds/files typecheck
pnpm --dir playgrounds/files test:access
```

[The HTTP checks](test/access.mjs) build a production listener and run twice. The second pass [simulates the remote APIs](test/deployment.mjs) over in-memory PGlite and KV. It counts calls and exercises an uncovered snapshot, a final denial, a KV outage, refused redirects and a concurrent revision change. It doesn’t verify provider behavior against live services.
