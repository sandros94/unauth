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

In a server handler, derive `target` from the draft you loaded. Prepare a repeated question once, not once per draft:

```ts
import { authz } from "#unauth/server";

const preview = authz.related(["draft:read", "draft:share"]);

// Inside the handler:
const target = authz.place({ draft: draft.id });
const access = authz.for(event);
const [canRead, canShare] = await access.can(preview, target);
if (canRead !== true) throw new Error("Draft unavailable");
```

Creating the handle costs no I/O. With a sealed session and one query for both permissions this check costs one evidence read. An opaque session can add a session read. There is no extra browser request or automatic response body. The query sends candidate values and covering place keys. The response from storage grows with the matching evidence. For a listing, [group compatible queries](places.md#select-for-the-target-not-its-entire-subtree) yourself and use `authz.with` for each corresponding selection. The request reader doesn't batch distinct targets.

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

**Resetting does not refresh the session, update grants or bypass a cache.** If a write requires current statements, select them in the application's write transaction and check with `authz.with`. See the [Newsroom transaction](../../playgrounds/h3/newsroom.ts) and [Forge conditional write](../../playgrounds/h3/forge.ts). A committed rule change and delivering new grants to a browser are separate operations.

## Check a dynamic name

With the inline catalog above, TypeScript rejects `access.can("draft:shrae")`. It also checks lists, prepared questions and [grant coverage](grants.md). If you move the catalog into a separate variable, use `as const satisfies CatalogData` with `CatalogData` from `unauth/z` to retain the literal names.

When a name comes from outside your code, check it before use. If TypeScript only knows the catalog as `CatalogData`, it cannot tell which names are declared. Check those names too.

```ts
function previewPermission(value: unknown) {
  if (!authz.isPermission(value)) throw new Error("Unknown draft permission");
  return access.can(value, target);
}
```

`authz.isPermission(value)` checks **catalog membership, not access**. It rejects role names, wildcards and undeclared permissions. The server still chooses which permission an operation requires. Never let a caller substitute `draft:read` for `draft:share`.
