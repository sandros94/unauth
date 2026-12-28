# Opaque sessions

A browser sends a secret token. Your store decides whether the token still identifies a live session. The session ID is a stable name, not a credential. Two tabs sending the same token present one credential. Two sign-ins to the same account can have different session IDs.

```text
Sign in       → session A, token 1
Rotate        → session A, token 2
Reauthenticate and replace → session B, token 3
```

Authentication is the application's job. `create` does not verify a password, check a provider or look up an account. A session can also hold anonymous state. Keep the authenticated origin separate from whoever the user may be acting for.

## Choose the deadlines

```ts
import { defineOpaqueSession } from "unauth/session";

const sessions = defineOpaqueSession<{ userId: string; workspace?: string }>({
  store,
  maxAge: "30D",
  token: { maxAge: "1h", rolling: "30m" },
  inactivity: "45m",
});
```

These are example values, not defaults. Durations are seconds or duration strings. Stored times are milliseconds since the Unix epoch.

- `maxAge` sets the session's absolute deadline at creation. Changing the configuration does not recalculate existing deadlines. A row missing a deadline required by the reader is rejected. To shorten an existing lifetime, change the stored limits consistently or retire the session.
- `token.maxAge` bounds each credential. Without it, a new credential lasts until the session deadline. Without either limit, the cookie has no persistent expiry and the server has no time limit unless you configure inactivity.
- `token.rolling` controls automatic renewal. Omit it or set it to `false` to disable rolling. A duration is the minimum age of the current credential. `true` makes the next request eligible once time has advanced. A duration must be shorter than the token lifetime. Rolling needs room before the session deadline.
- `inactivity` limits time since creation or the last activity you recorded. Call `touch()` for a qualifying action or pass `{ activity: true }` with an edit or rotation. A page refresh, background poll, data edit or renewal does not by itself count as activity.

At any deadline the session or credential is already invalid. `expiresAt` is the earliest of `absoluteExpiresAt`, `idleExpiresAt` and `credential.expiresAt`. The cookie uses the credential deadline, not the shorter inactivity deadline. A touch can extend inactivity without sending the cookie again. The server still refuses an expired credential even if a browser sends it.

In this example, a sign-in at noon issues a token until 13:00. A passive read at 12:31 renews it until 13:31. Without subscriber activity the session still ends at 12:45. A qualifying edit at 12:40 instead moves the inactivity deadline to 13:25. No renewal moves the original 30-day deadline.

## Use the handle

```ts
const session = sessions.use(event);
const { id, data } = await session.record;
if (id === undefined) return new Response(null, { status: 401 });

// After checking that this user may enter the workspace:
await session.update({ workspace }, { activity: true });
```

Treat session data as read-only, including nested values and objects you pass to `create` or `update`. The handle can share those objects with other readers and the store. Direct mutation can affect a later write even if an update callback throws. Return a patch instead. To change one nested field, supply a new object for that field's parent.

`use(event)` and `sessions.token(event)` do no storage I/O. The token is unverified. A route doing its own lookup can hash it and check the binding, version of the stored format, retirement and deadlines in the same query as its application data. Such a query does not roll or record activity. See the [Postgres example](../../playgrounds/nuxt-4-opaque/server/routes/me.get.ts).

The first `record` read shares one lookup across callers on that request. It can also renew a writable cookie once. Later reads check time again, not changes in storage. Missing or invalid credentials produce an empty record. `session.error` distinguishes an unknown token, expiry or malformed header from absence. Storage failures reject the read. Don't convert them to a guest session.

| Intent | Operation | Store work after any required lookup |
| --- | --- | --- |
| Start a session after sign-in | `create(data)` | `save` without reading an old session |
| Edit live data | `update(patch)` | `update` for a nonempty patch, no new token |
| Record activity | `touch()` | `touch` when inactivity is configured |
| Change credentials | `rotate(patch?)` | `rekey`, preserving the credential deadline |
| Renew with an edit or rotation | `update(patch, { renew: true })` or `rotate(undefined, { renew: true })` | One `rekey` with a fresh token window if configured |
| Revoke the presented token and remove its cookie | `clear()` | `delete` by token, no preliminary read |
| Terminate the whole session | `end()` | Conditional `end` including all accepted credentials |
| Succeed a session after reauthentication | `replace(expectedId, data)` | Conditional `replace` with fresh ID, data, token and deadlines |

`create` does not retire previous credentials. `replace` checks the initiating session ID, not proof of identity. Verify the same account and the required authentication freshness before calling it. Do not copy privileged data from the previous session by default. Failed authentication should not destroy the existing session.

Use `sessions.issue(data)` to create a credential without an event and `sessions.open(token)` to read one without renewal. `open` throws `ERR_SESSION_TOKEN_INVALID` for expired or unknown tokens. `sessionHeader: true` also accepts a bare or Bearer token. A distinct header takes precedence over a cookie. With a header or `sessions.use({ token })`, deliver a newly issued `session.token` yourself. Protect tokens from logs and browser-visible responses that do not need them.

No operation above requires an extra browser request. With the default 32 random bytes, `__Host-unauth=` plus the token is 57 ASCII bytes regardless of data size. Storage traffic grows with the record. A conditional SQL operation can be one statement. The generic KV adapter needs another read before a change and writes two keys for rotation.

## Make writes conditional

A single-token store can keep one row per session. A store allowing overlap can keep credential records pointing to shared session state. Return one combined record for the presented credential. In the latter design, compute `expiresAt` for that credential and apply retirement restrictions on every read and change. An older valid token can see changes to shared data. Before elevating privileges, retire every credential that must not see the change.

`save` inserts a fresh session. For `update`, `touch`, `rekey`, `end` and `replace`, check the presented credential, expected ID and version, operation eligibility and current deadlines **at the write**, not just before it. Commit the condition and change atomically. Use a trustworthy clock. Reject collisions without overwriting another session. Return `false` when a condition fails and throw for a storage failure. Never recreate a terminated session under its old identity.

- `ERR_SESSION_NONE` means no live session was available for a change.
- `ERR_SESSION_CONFLICT` means a conditional change failed. The credential may have moved or the data may have changed. This does not confirm logout. Do not blindly retry a callback or authorize termination using only a client-supplied ID.
- `ERR_UNAUTH_CONFIG_INVALID` includes asking a store without `end` or `replace` for that guarantee.
- `ERR_SESSION_DELIVERY` means storage changed but writing the response failed. A successful response write still cannot prove the browser received the cookie.

`kvSessionStore(driver)` hashes token keys and uses `expiresAt` as a TTL hint. Separate reads, writes and deletes cannot guarantee atomicity. A pending write can restore a deleted key. Replicas may return stale data. Do not rely on this adapter for immediate revocation, conflict-free changes or session-wide termination. It implements neither `end` nor `replace`.

A store factory receives the request event at each operation. It can use the current transaction even if a previous read used a different connection. If a transaction can roll back, buffer the cookie and isolate provisional request state until commit. The [playground transaction wrapper](../../playgrounds/nuxt-4-opaque/server/utils/transaction.ts) demonstrates this. Database commit and browser receipt cannot be atomic. Your application chooses its recovery policy.

## Migrate from the earlier opaque API

1. Separate sign-in from editing. Replace initial `update(data)` with `create(data)`. A partial update never creates a session on a miss. An empty edit returns the existing record.
2. Remove `idle`. The old option sampled reads halfway through the interval. It is rejected rather than silently reinterpreted. Choose which actions count, configure `inactivity` and record those actions explicitly. Exact inactivity requires writing each qualifying advance that matters.
3. Add conditional `update` and the `expected` argument to changed store operations. Persist the returned version and separate deadlines. `updatedAt` is not a token issuance time. The old minimum `expiresAt` alone cannot reconstruct those deadlines.
4. Stop legacy writers and migrate direct queries as well as `find`. Require fresh sign-in for unverifiable rows or use a separate migration that never extends a prior limit. The [playground migration](../../playgrounds/nuxt-4-opaque/server/db/migrations/20261225001241_session_lifetimes/migration.sql) preserves old rows and rejects them for authentication. Use a fresh KV prefix if old processes can still write old records.

These changes apply to `defineOpaqueSession`, not `defineJWESession` or `defineJWSSession` re-exported from `unjwt/session`. A self-contained token cannot by itself enforce session-wide termination or shared inactivity across independently accepted copies.
