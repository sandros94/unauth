# Check permissions in Nitro 3

Declare your permissions in `server/unauth.config.ts`. Nitro generates a typed `authz` reader for server code. You can use it without sign-in, a session or a deployment secret.

```ts
// nitro.config.ts
import { defineConfig } from "nitro";

export default defineConfig({
  serverDir: "./server",
  modules: ["unauth/nitro"],
});
```

```ts
// server/unauth.config.ts
import { defineUnauthConfig } from "unauth/nitro/config";

export default defineUnauthConfig({
  authz: {
    catalog: {
      permissions: ["draft:read", "draft:share"],
      places: { "/": ["draft"] },
    },
  },
});
```

Install `unauth`, `nitro` and `rolldown`. Run Nitro once and include `node_modules/.nitro/types/unauth.d.ts` in your server `tsconfig.json`. If you set `buildDir`, use its `types/unauth.d.ts` instead. Restart Nitro after changing which sections or resolver hooks you configure.

Use named fields in the configuration and in `authz`. Pass plain declarations to `catalog`, not a call to `defineCatalog`. The server validates and prepares the catalog when it loads `#unauth/server`.

## Check a draft

This example has one reviewer and one assignment. The reviewer can read the draft but cannot share it.

```ts
import { authz } from "#unauth/server";

const preview = authz.related(["draft:read", "draft:share"]);
const target = authz.place({ draft: "notes" });
const access = authz.with({
  subject: "lea",
  rules: [{ kind: "assign", subject: "lea", value: "draft:read", place: target.key }],
});

const [canRead, canShare] = access.can(preview, target); // [true, false]
```

Preparing the question and checking supplied evidence do not read a session or a store. In a route, establish the subject on the server and derive the target from the actual draft. [Select the evidence for both permissions](places.md#pass-the-question-and-target-to-your-application), including applicable restrictions. Enforce the answer before returning protected content or writing a change.

## Resolve access for a request

Use `authz.for(event)` when the server should ask your application for the subject and evidence. Use `authz.with(evidence)` when you already have both. The first is asynchronous. The second runs immediately without consulting request state.

This example adds a [managed session](../session/nitro.md) and two hooks. Here `selectDraftRules` is your own query for a flat policy with personal rules only. It must include applicable exclusions and denials. Return an empty list only when the query succeeded and found no rules.

```ts
// server/unauth.config.ts
import { defineUnauthConfig } from "unauth/nitro/config";
import { selectDraftRules } from "./drafts";

export default defineUnauthConfig<{ id: string }>()({
  session: { maxAge: "1h" },
  authz: {
    catalog: {
      permissions: ["draft:read", "draft:share"],
      places: { "/": ["draft"] },
    },
    resolve: {
      async subject(_event, { session }) {
        return (await session.require()).user.id;
      },
      async evidence(event, { subject, question, target, at }) {
        const rules = await selectDraftRules(event, {
          subject,
          values: question.values,
          places: target?.chain ?? ["/"],
          at,
        });
        return { rules };
      },
    },
  },
});
```

### Protect a draft preview

Return the text only when `draft:read` is **`true`**. The second answer controls a Share button. It doesn't authorize the request that changes reviewers.

```ts
// server/routes/notes.get.ts
import { defineHandler, HTTPError } from "nitro";
import { authz } from "#unauth/server";

const draft = { id: "notes", text: "Private notes" };
const target = authz.place({ draft: draft.id });
const preview = authz.related(["draft:read", "draft:share"]);

export default defineHandler(async (event) => {
  event.res.headers.set("Cache-Control", "no-store");
  event.res.errHeaders.set("Cache-Control", "no-store");

  const [canRead, canShare] = await authz.for(event).can(preview, target);
  if (canRead === false) throw new HTTPError({ status: 404, message: "Draft not found." });
  if (canRead !== true) throw new Error("No evidence covers this draft.");

  return { text: draft.text, canShare };
});
```

This route uses a fixed draft. For a dynamic route, derive the target from the actual resource and send the same `404` for a missing draft and a denied read. Nitro uses `errHeaders` on thrown errors, so set the cache policy on both paths.

Creating the handle costs no I/O. With a sealed session and one query for both permissions this check costs one evidence read. An opaque session can add a session read. There is no extra browser request or automatic response body. The query sends candidate values and covering place keys. The response from storage grows with the matching evidence. For a listing, [group compatible queries](places.md#select-for-the-target-not-its-entire-subtree) yourself and use `authz.with` for each corresponding selection. The request reader doesn't batch distinct targets.

### Handle each outcome

- No session: the `session.require()` in this example stops the request with `401`. Authorization alone doesn't require sign-in.
- `false`: stop. This route hides the draft with `404`. If a reader can see the draft but can't manage reviewers, the management route can return `403`.
- `undefined`: a snapshot didn't cover that permission. [Get sufficient evidence or stop](grants.md#distinguish-a-miss-from-a-denial). The direct rules above always give a boolean on success. With grants, an uncovered `canShare` drops out of the JSON object without blocking an allowed preview. An uncovered **required** check stops this example with a server error.
- Invalid evidence or a failed lookup: let the error propagate unless you handle that specific failure. Don't retry it as a miss or send internal messages, rules or witnesses to the client. Nitro’s default production handler returns a generic `500` for unhandled errors.

Check individual answers. `[false]` and a `could` result like `{ allowed: false }` are both truthy in JavaScript. For one permission use `await access.can(permission, target)` or inspect `(await access.could(permission, target))?.allowed`. For a list, decide which answers the operation needs. If it requires at least one check, remember that `[].every(Boolean)` is `true`.

### Which hooks run?

| Call | Required hooks |
| --- | --- |
| `await authz.for(event).subject()` | `subject` only |
| `await authz.for(event, { subject: 0 }).can(permission, target)` | `evidence` only |
| `await authz.for(event).can(permission, target)` | `subjectWithEvidence` if present, otherwise `subject` then `evidence` |

`could` follows the same path as `can` and returns a decision with an optional witness. Only configured capabilities are available. An explicit subject comes from trusted server code. It skips default resolution and inherits no session grants. Checking a subject doesn't authenticate the caller. A separate `subject()` call doesn't bind a later joint lookup to that identity.

If one query can establish identity and retrieve the relevant facts, supply `subjectWithEvidence(event, { question, target, at })` and return `{ subject, rules }` instead. Both subject hooks receive `session.read()` and `session.require()` only when a readable owner exists. No session is required to use the hooks. The reader never retries another hook on failure.

Evidence can include [links and branches](policy-boundaries.md), or your resolver can return `{ grants }` bound to the selected subject. Use the supplied `at` (seconds) for any time filtering. Never replace it in the return value. `true` and `false` settle a question. `undefined` means a snapshot didn't cover it. [Obtain sufficient evidence or stop](grants.md#distinguish-a-miss-from-a-denial). Errors reject the call and are not cached.

### When access changes

On the same event, `can` and `could` share pending and completed decisions for the same subject binding, target and permission input, including list order and duplicates. Reuse preserves the original evaluation time, even across a scheduled rule change. Memory grows with distinct checks and their witnesses. Treat witness rules as read-only.

Call `authz.reset(event)` after changing access, acting context or an externally managed identity, or when you need a new evaluation time. Generated session mutations already reset authorization. Existing handles see the reset. A pending call can still return its earlier result to its own caller.

**Resetting does not refresh the session, update grants or bypass a cache.** A committed rule change and delivering new grants to a browser are separate operations.

### Protect the write itself

Suppose a reviewer loses access after middleware checked the draft. Repeating the same check in the handler reuses the earlier answer. Even a fresh lookup leaves time for another change before the write.

If the permission must still hold when you write, keep the check and the change together:

- [Newsroom](../../playgrounds/h3/newsroom.ts) starts a SQLite write transaction, reads the session, post and current rules, checks the required permissions with `auth.with(evidence).can(question)` and rolls back on failure. In Nitro, use `authz.with(evidence)` inside the same boundary.
- [Forge](../../playgrounds/h3/forge.ts) inserts a deployment only if the job, developer and installation satisfy the conditions in the insert itself.

When several permissions must hold together, use evidence that describes one consistent state. Two `true` answers from different versions can describe access nobody held at any one time.

## Choose what the browser may know

Add `authz.public` in `server/unauth.config.ts` when several routes need the same public view. A route can also return its own hints, like `canShare` above. Neither approach authorizes a later operation.

Suppose a page needs to decide when to show profile controls, but only needs a yes or no for managing members. At sign-in, this application stores two things in the managed session:

- `grants` issued from **only the facts safe to disclose**, complete for `profile:edit` and covered only for that permission.
- `data.manageMembers`, an optional answer the application is willing to display until it refreshes the session data. The server checks current access before changing members.

```ts
// server/unauth.config.ts
import { defineUnauthConfig } from "unauth/nitro/config";

export default defineUnauthConfig<{ name: string }, { actor: number; manageMembers?: boolean }>()({
  session: {
    maxAge: "1h",
    public: ({ user }) => ({ name: user.name }),
  },
  authz: {
    catalog: { permissions: ["profile:edit", "member:manage"] },
    async public(_event, { session }) {
      const current = await session.read();
      if (!current?.data) return;
      const { actor, manageMembers } = current.data;
      return {
        subject: actor,
        grants: current.grants,
        decisions:
          manageMembers === undefined
            ? []
            : [{ permission: "member:manage", allowed: manageMembers }],
      };
    },
  },
});
```

Call `authz.public(event)` from server code. It doesn't create an endpoint or change `sessionPublic(event)`. This route sends both views in **one browser request**:

```ts
// server/routes/me.get.ts
import { defineHandler } from "nitro";
import { authz, sessionPublic } from "#unauth/server";

export default defineHandler(async (event) => {
  event.res.headers.set("Cache-Control", "no-store");
  event.res.errHeaders.set("Cache-Control", "no-store");
  const view = await sessionPublic(event);
  return { ...view, access: await authz.public(event) };
});
```

Both projections reuse the managed session on this event. An ordinary signed-in read needs no store lookup for a sealed session or one for an opaque session. Configured rolling can renew the credential. The response grows with the public user, every fact in the selected grants and the number of decisions.

The callback receives the configured `authz` reader. Use `authz.with(evidence)` to compute from facts you have, or `authz.for(event)` with your resolvers to select evidence when needed. The callback runs on each call. Identical request checks [reuse their results](#when-access-changes), not the callback's output. Only readable session owners supply `session.read()` and `session.require()`. If an external owner can change between reads, derive related fields from one read in your own route.

### What the view contains

- `decisions`: each `{ permission, place?, allowed }` answers one exact question. Omit `place` for the root or use `authz.place(...).key`. A root answer doesn't apply to descendants. Keep `false` for denial and omit uncovered answers. Duplicate questions are invalid. The projection drops `by` and extra application fields.
- `grants`: the projection checks the [snapshot format](../../spec/UNAUTHZ.md#84-the-grants-object) and copies its model fields, not custom claims. It doesn't evaluate the snapshot. **Coverage doesn't hide facts.** If the session holds private grants, select complete, browser-safe evidence before issuing a separate snapshot or send decisions instead.
- `subject`: include it when the recipient needs it to bind the grants. Otherwise supply that same subject through your own application context before evaluation. Don't infer it from the signed-in user.

Use `PublicAccess` and `PublicDecision` from `unauth/nitro/config` or `unauth/nuxt/config` to type application-owned views and individual answers. The optional type parameter narrows the permission names, for example `PublicDecision<"member:manage">`.

Return grants, decisions or both. The projection doesn't resolve disagreements. Keep their questions separate or choose the source explicitly in your application. Return `undefined` to omit the view. A thrown error rejects the call, not the user's session. Never trust a view sent back by the browser to enforce access.

## Check a dynamic name

With the [draft catalog](#check-a-draft), TypeScript rejects `access.can("draft:shrae")`. It also checks lists, prepared questions and [grant coverage](grants.md). If you move the catalog into a separate variable, use `as const satisfies CatalogData` with `CatalogData` from `unauth/z` to retain the literal names.

When a name comes from outside your code, check it before use. If TypeScript only knows the catalog as `CatalogData`, it cannot tell which names are declared. Check those names too.

```ts
function previewPermission(value: unknown) {
  if (!authz.isPermission(value)) throw new Error("Unknown draft permission");
  return access.can(value, target);
}
```

`authz.isPermission(value)` checks **catalog membership, not access**. It rejects role names, wildcards and undeclared permissions. The server still chooses which permission an operation requires. Never let a caller substitute `draft:read` for `draft:share`.
