# Check a catalog change before deployment

Changing a role can affect a deny as well as an assignment. A release can therefore change which rules you need to retrieve even when nobody edited a rule.

Use `unauth/z/digest` if you want to detect changes to the declarations. The authorization reader doesn't import it, hash the catalog or decide whether to accept a change. The examples below run in order with data already in memory. They add no storage reads, requests or network traffic.

## Compare with a baseline

A menu service lets Alice edit a menu. It also has a `paused` role for temporarily blocking operations. Initially that role is empty. The next release adds editing to it.

```ts
import { defineCatalog, read, type Rule } from "unauth/z";
import { digest, verify } from "unauth/z/digest";

const previous = defineCatalog({
  permissions: ["menu:edit"],
  roles: { paused: [] },
});
const next = defineCatalog({
  permissions: ["menu:edit"],
  roles: { paused: ["menu:edit"] },
});

const expected = await digest(previous);
const result = await verify(next, expected);
result.matches; // false
```

In CI, keep `expected` from a reviewed release. Compare the candidate catalog with that baseline, not with a digest you just made from the candidate. `result.actual` is the new digest. A mismatch doesn't block a deployment. Your application decides when to update the baseline and whether to migrate data or refresh evidence first.

## Identify which sections changed

If you need section names, **save a section digest from the start**. A compact digest can't tell you where a difference occurred. `verify` reads the format from the saved string.

```ts
const baseline = await digest(previous, { sections: true });
const review = await verify(next, baseline);
review.changed; // ["roles"]
```

`changed` is absent for a compact digest and an empty array for matching section digests. It lists changed declarations, not their effects. For example, adding a permission matched by a role's existing wildcard changes `permissions`, not `roles`. Use the source history to see the edits.

A malformed baseline raises `ERR_AUTHZ_MALFORMED` with `cause.field` set to `"digest"`. Use `defineCatalog` or `prepareCatalog` first. Passing unprepared declarations raises `ERR_AUTHZ_CATALOG_INVALID`.

## Recheck what you selected

Alice has the same two rules in both releases. The old selection contained only the assignment because `paused` contributed nothing. Under the new catalog, that selection is incomplete.

```ts
const rules: Rule[] = [
  { subject: "alice", kind: "assign", value: "menu:edit" },
  { subject: "alice", kind: "deny", value: "paused" },
];
const oldQuestion = read(previous).related("menu:edit");
const selected = rules.filter((rule) => oldQuestion.values.includes(rule.value));

const auth = read(next);
const edit = auth.related("menu:edit");
auth.with({ subject: "alice", rules: selected }).can(edit); // true
auth.with({ subject: "alice", rules }).can(edit); // false
```

The first result illustrates the mistake. Preparing a new question didn't recover the missing deny. In a real lookup, select with `edit.values` from the start. Keep one catalog for selection and evaluation, including across `await`. If you change catalogs in between, establish that the selection still covers the question or select again.

Before removing a role, account for assignments, exclusions and denies that name it, including scheduled rules. The reader refuses an unresolved role it encounters. A lookup using only the new catalog's candidate values can't find a name that no longer exists there.

**A digest compares declarations only.** A match doesn't authenticate a catalog, prove that evidence is complete or detect a revoked assignment. A mismatch doesn't prove any particular decision changed. Store a baseline where your application can trust it.

## Reuse a prepared question or place

Readers sharing one catalog object can reuse the same prepared work. A reader with a separately prepared catalog checks the original permission names and place key against its own declarations, even if the two catalogs have identical contents. It does not change the original objects.

```ts
const oldTarget = read(previous).place({ menu: "X" });
auth.with({ subject: "alice", rules }).can(oldQuestion, oldTarget); // false
oldQuestion.values.includes("paused"); // false
edit.values.includes("paused"); // true
```

The new reader applies the deny because you supplied both rules. It can't add the deny to an old selection or snapshot. For repeated checks with the new catalog, prepare `auth.related(oldQuestion.input)` and `auth.place(oldTarget.key)` once. Use the new question's `values` for selection. A copy made by spreading or serializing a prepared object is just data. Prepare it again from the input or key.

## Reproduce the digest

Hash the [catalog declarations](../../spec/UNAUTHZ.md#52-catalog-data-and-fingerprint), not resolved permissions, indexes or application fields. Sort object keys and list entries in ascending ASCII byte order. Preparation removes repeated entries from child and role lists. Duplicate permissions are invalid. Omit empty sections and empty child lists, but keep empty named roles and `places: false`. Keep each declared implication, including a direct shortcut alongside an indirect path.

- Compact: write the normalized object as UTF-8 JSON without whitespace. Encode its SHA-256 hash as unpadded base64url (43 ASCII bytes). An empty catalog hashes `{}`.
- Sections: apply the same procedure to four objects, each containing just one section, in the order `permissions`, `implies`, `roles`, `places`. An absent section hashes `{}`. Join the four hashes with `.` (175 ASCII bytes).

Both forms process the entire catalog. Run the comparison when you load or deploy a catalog rather than on every permission check.
