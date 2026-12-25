# Check a permission with direct memberships

Can Alice publish an article for Acme? She belongs directly to Editorial and Photography. Acme lets her use both teams' assignments. It also pauses publishing for everyone on its suspension list.

```text
Alice → Editorial     assigns the writer role
Alice → Photography   no publishing assignment

Acme's suspension list → a publishing deny for people on the list
```

Your application knows which teams Alice belongs to and whether the suspension applies to her. **The reader doesn't look up memberships or check a suspension list.** It decides what the rules you supply allow together.

## Start with what you already know

Use evidence your server trusts for the operation, organization and time in question. A verified session might contain everything you need, only the user's identity or a list of teams from the last organization switch. Your application decides how recent that information must be. Check that the article belongs to the organization you're using.

The examples below run in order with `unauth/z`. They use one policy and no places. All the evidence is already available, so the checks add no storage reads, client requests or transferred bytes.

```ts
import { defineCatalog, read, type Rule } from "unauth/z";

const catalog = defineCatalog({
  permissions: ["article:publish"],
  roles: { writer: ["article:publish"] },
});
const auth = read(catalog);
const question = auth.related("article:publish");
const session = { user: "alice", organization: "acme", teams: ["editorial", "photography"] };
```

If you need to retrieve statements, `question.values` gives you candidate values, including `writer` and matching wildcards. Look for assignments, exclusions **and** denies. If all applicable rules come from the user and their direct teams, one list of subjects suffices: `[session.user, ...session.teams]`.

At Acme, that list alone would miss a suspension. You can account for suspensions in the same lookup, in a separate check of who is on the list or with information already in the session. Keep all applicable rules together for the reader to evaluate under Acme's policy.

## Supply the rules that apply to Alice

Suppose Alice isn't suspended. The only relevant rule is Editorial's assignment. Omitting `links` tells the reader that every selected assignment source contributes directly.

```ts
const editorial: Rule = { subject: "editorial", kind: "assign", value: "writer" };
const active = { subject: session.user, rules: [editorial] };

auth.with(active).can(question); // true
```

Now Alice joins Acme's suspension list. Her team memberships and Editorial's assignment haven't changed. The application includes the deny because it knows Alice is on the list.

```ts
const pause: Rule = { subject: "suspended", kind: "deny", value: "article:publish" };
const suspended = { subject: session.user, rules: [editorial, pause] };

auth.with(suspended).can(question); // false
```

The name `"suspended"` has no special meaning. Passing that deny for someone who isn't on the list would block them too. Omitting it for Alice because the list isn't a team would let her publish. If your application stores the suspension as a personal deny on Alice instead, no list identifier is needed.

## What changes with explicit links?

If you already have the direct relationships, you can supply them as `[member, source]` pairs. You don't need a link to the suspension list.

```ts
const links = session.teams.map((team) => [session.user, team] as const);

auth.with({ ...active, links }).can(question); // true
auth.with({ ...suspended, links }).can(question); // false
auth.with({ ...active, links: [] }).can(question); // false
```

`links` says how Alice receives assignments. An empty list leaves only personal assignments. **A link does not determine whom a deny addresses.** In this policy, the selected deny blocks publishing through Editorial and would also block a personal publishing assignment.

## Can one team both grant and restrict access?

Yes. Suppose Alice is no longer suspended and Photography now also assigns `writer`. Compare two possible restrictions on Photography. Both address Alice because she's a member. All these rules apply at the same place.

```ts
const photography: Rule = { subject: "photography", kind: "assign", value: "writer" };
const exclude: Rule = { subject: "photography", kind: "exclude", value: "article:publish" };
const deny: Rule = { ...exclude, kind: "deny" };
const alice = { subject: session.user, links };

auth.with({ ...alice, rules: [photography, exclude] }).can(question); // false
auth.with({ ...alice, rules: [photography, editorial, exclude] }).can(question); // true
auth.with({ ...alice, rules: [photography, editorial, deny] }).can(question); // false
```

The `exclude` cuts the route through Photography. Editorial still gives Alice a way to publish. The `deny` blocks both routes. Your application selects the restriction that applies. The reader works out which assignments it affects.

## Avoid unnecessary reads and transfers

If your trusted session already supplies the applicable teams, you don't need to fetch their names, profiles or member lists to check Alice's access. When the rules live elsewhere, use the subject IDs and `question.values` to request relevant rows together rather than making one request per team. Include all applicable restrictions. Compare the cost of the lookup with the bytes carried on each request if you keep more evidence in the session.

## When direct memberships aren't enough

If Editorial receives assignments from Newsroom, knowing only Alice's direct teams may leave out Newsroom's assignment. Adding Newsroom as a direct source can make the opposite mistake: it creates a route around an exclusion on Editorial. Supply the actual links `Alice → Editorial → Newsroom`. Never treat a failed lookup as proof that no restriction applies.

Continue with [nested memberships](./nested-memberships.md) to see how one more link can change the answer without changing Alice's teams or any rules. The [Forge walkthrough](../../playgrounds/h3/README.md#forge-can-this-job-deploy-here) shows a server selecting a developer's personal and team rules in the same SQLite statement that conditionally queues a deployment.
