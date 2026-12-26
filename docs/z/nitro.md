# Use a catalog in Nitro 3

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

Install `unauth`, `nitro` and `rolldown`. Run Nitro once and include `node_modules/.nitro/types/unauth.d.ts` in your server `tsconfig.json`. If you set `buildDir`, use its `types/unauth.d.ts` instead. Restart Nitro after adding or removing `authz`.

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
