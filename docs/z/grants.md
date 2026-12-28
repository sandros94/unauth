# Answer a question from a snapshot

Files wants a profile service to answer `profile:read` without fetching statements on every request. It keeps folder shares out of the session because there can be many. It checks `member:manage` against current statements because it cannot wait for the session to change after a revocation.

```text
Question             Where Files starts     Where it looks on a miss
profile:read         Session grants         KV, then Postgres
file:read            KV                     Postgres
member:manage        Postgres               No other source
```

This split belongs to Files. UnAuthZ neither contacts a store nor retries a denial. The examples below run in order with data in memory. Issuing and reading add no storage calls or client requests. A carrier pays for the snapshot wherever it sends it. Size grows with the supplied rules, distinct subjects and values, places, links, branches and declared coverage. Measure the encoded session, not just the JSON.

## Select once for the questions that travel

```ts
import { defineCatalog, read, validateGrants, type Evidence, type Permission } from "unauth/z";

const auth = read(
  defineCatalog({
    permissions: ["profile:read", "profile:edit", "file:read", "member:manage"],
    implies: { "profile:edit": ["profile:read"] },
    roles: { editor: ["profile:edit"] },
  }),
);
const profile = auth.related(["profile:read", "profile:edit"]);
const files = auth.related("file:read");

function start(permission: Permission) {
  if (profile.has(permission)) return "session";
  if (files.has(permission)) return "kv";
  return "postgres";
}

start("profile:read"); // "session"
start("file:read"); // "kv"
start("member:manage"); // "postgres"
```

`has` checks the **requested names**. Select the corresponding facts with `values`. If you ask for `profile:read` alone, a rule assigning `profile:edit` can still affect the answer. That does not make `profile:edit` a requested question.

```ts
const view = auth.related("profile:read");
view.has("profile:edit"); // false
view.values.includes("profile:edit"); // true
```

Here Files already has the relevant evidence. When selecting from storage, consider `profile.values` for assignments, exclusions and denies. Preserve the [applicable links](./nested-memberships.md) and [policy boundaries](./policy-boundaries.md). Include scheduled rules for future reads. Select what may travel **before** issuing.

```ts
const evidence = {
  subject: "lea",
  rules: [
    { subject: "desk", kind: "assign", value: "editor" },
    { subject: "lea", kind: "deny", value: "profile:edit", notBefore: 20 },
  ],
  links: [["lea", "desk"]],
} satisfies Evidence;

const grants = auth.issue(evidence, profile.input);
```

`auth.issue(evidence)` leaves coverage unrestricted, including permissions added later. Use it when your application can supply enough evidence for every question it will ask. For a limited snapshot, give a concrete permission or list as the second argument. `[]` covers nothing. Coverage limits **use**, not disclosure. A wildcard assignment in a profile snapshot stays a wildcard. Without a coverage limit, it could give an incorrect answer about administration if Files omitted an administrative deny.

## Bind the snapshot to its subject

The JSON round trip below stands in for transport, not authentication. Store the grants with the subject in a trusted session or another protected carrier. Verify the carrier, intended use and subject before accepting its data. Never take the subject from an unverified request field.

When a user switches accounts, replace the subject **and** the grants together. Updating only the subject can give the new account the previous account's access. The [H3 sign-in test](../../test/n/h3/sign-in.test.ts) clears the old session before writing `{ subject, grants }`. With a sealed session, the encrypted snapshot travels in the cookie. With an opaque session, only a token travels in the cookie and the server reads the snapshot from the session store.

```ts
const received: unknown = JSON.parse(JSON.stringify(grants));
validateGrants(received);
const access = auth.with({ subject: "lea", grants: received, at: 20 });

access.can(["profile:edit", "profile:read", "file:read"])[0]; // false
access.can("file:read") === undefined; // true
access.could("profile:edit")?.by?.kind; // "deny"
auth.with({ subject: "lea", grants: received, at: 19 }).can("profile:read"); // true
```

`validateGrants` checks the entire structure, including entries at other places. It does not check authenticity, age, coverage for an operation or whether a role still exists. A read checks the tables and coverage, then reconstructs only the rule groups on the target's chain for a covered question. It evaluates them under the **reader's catalog**. The reader checks role names on that chain even if the rule has ended. A missing definition causes a refusal. [Review catalog changes](./catalog-changes.md) before relying on old selections.

Use the full catalog for an existing snapshot unless you know it matches the question's catalog projection. For example, a snapshot can contain a rule naming an empty role. The full catalog knows the role gives nothing. The projection omits it, so a reader using only the projection refuses when it encounters that name. When preparing both together, check the target under the full catalog, select rules with `question.values` and limit coverage to the questions you selected them for.

`could` returns a reconstructed deciding rule when there is one. Application fields on rules and branches do not travel. The question subject comes from the carrier binding. `issue` writes other subject identifiers as strings. For example, `42` and `"42"` share a slot, but `"042"` is distinct. Readers still accept safe integer identifiers in earlier snapshots. The numbers in links and rules refer to slots, not the original identifiers. Other identifiers, relationships, restrictions and place keys can be visible to anyone who can inspect the grants. Do not send the whole snapshot to a browser just to display a button.

The application may add `iat`, `nbf` and `exp` to the grants object before protecting it, for example `{ ...grants, exp: sessionEnd }`. Use seconds since the Unix epoch. Fractions are valid. If readers use different languages, don't depend on them distinguishing times closer together than their common [JSON number precision](https://datatracker.ietf.org/doc/html/rfc7493#section-2.2) allows. `iat` is informational. A read before `nbf` or at or after `exp` throws `ERR_AUTHZ_GRANTS_INACTIVE`. A historical `at` evaluates the supplied facts at that instant. It does not reconstruct past storage or override carrier checks.

## Distinguish a miss from a denial

- `true` or `false` is an answer. Stop. An empty complete rule list can give a denial.
- `undefined` means the question is outside coverage. Files can obtain sufficient evidence from the next source **in the same server request**. A missing cache entry is not an empty rule list.
- A refusal is not an answer or a cache miss. Do not grant access. Handle the specific error or stop.

A list preserves order, duplicates and `undefined` entries. Resolve any misses before combining required results. Do not send the raw list over JSON expecting `undefined` to survive. Array elements become `null`. A refusal interrupts the batch.

With a session already available, a covered profile check takes no additional storage round trips. A miss can cost one batched KV call and, if still missing, one Postgres read in a layout that returns all necessary facts together. This excludes separate metadata or membership lookups and cache population. A KV batch can still cost one read per key. Fetch only the missing questions, preserving their targets and contexts. Return only the results the page needs. Recheck access on the server for the operation itself.

Here Lea's session covers editing but not reading. Files has already accepted the snapshot for this use. The two functions stand in for application lookups for Lea at the root at time `20`. KV has no entry. Postgres has a newer assignment. The session denial still ends the edit check.

```ts
const editOnly = auth.issue(evidence, "profile:edit");
const session = auth.with({ subject: "lea", grants: editOnly, at: 20 });
const lookups: string[] = [];

function fromKV(): Evidence | undefined {
  lookups.push("kv");
  return undefined;
}

function fromPostgres(): Evidence {
  lookups.push("postgres");
  return { subject: "lea", rules: [{ subject: "lea", kind: "assign", value: "editor" }] };
}

function checkProfile(permission: "profile:read" | "profile:edit") {
  const answer = session.can(permission);
  if (answer !== undefined) return answer;
  const current = fromKV() ?? fromPostgres();
  return auth.with({ ...current, at: 20 }).can(permission);
}

checkProfile("profile:edit"); // false
lookups.length; // 0
checkProfile("profile:read"); // true
lookups; // ["kv", "postgres"]
```

A slightly old snapshot and a mixture of unrelated versions are different. If the desk loses access before Lea joins, today's membership plus yesterday's assignment could give access she never had. Keep a coherent selection or retrieve it again. A new file version may require evidence at least as recent as a prior revocation. Google's [Zanzibar paper, Section 2.2](https://www.usenix.org/system/files/atc19-pang.pdf#page=4) illustrates why the age of an entry alone cannot establish that ordering. The application determines which version it can accept.

## Pair permissions with places

For this example the same team and rules apply throughout the selected places. A `target` covers only that exact key. A `subtree` includes that key and its descendants. Use a subtree only if you have selected enough evidence for those descendants, including their narrower restrictions.

```ts
const x = auth.place({ area: "x" });
const y = auth.place({ area: "y" });
const scoped = auth.issue(evidence, [
  { permissions: "profile:edit", target: x.key },
  { permissions: "profile:read", subtree: y.key },
]);
const limited = auth.with({ subject: "lea", grants: scoped, at: 19 });
limited.can("profile:edit", x); // true
limited.can("profile:read", x) === undefined; // true
limited.can("profile:read", "/area=y/section=one"); // true
limited.can("profile:edit", "/area=x/section=one") === undefined; // true
```

Pairs say where one selection is sufficient. They cannot make different memberships apply to different places. When [relationships depend on context](./context-dependent-memberships.md), keep separate snapshots. Do not pool partial grants with direct rules or use one authority as a fallback after another denies access.

## Combine independent branches

When restrictions have different reach, [supply a snapshot as an explicit branch](./policy-boundaries.md#use-a-snapshot-for-one-branch). A `{ grants }` branch supplies its own rules, links and nested branches. Enclosing restrictions still apply. Keep the subject and time on the outer question.

Every snapshot in the combination must cover the requested permission at the target. An uncovered branch makes that question return `undefined`, even if another branch would allow it. A refusal in another branch still interrupts the call. A covered branch need not allow the operation. Independent contributions can still allow it.
