# Check a permission through nested memberships

Can Alice publish an article for Acme? As in [direct memberships](./direct-memberships.md), she belongs to Editorial and Photography. This time neither team assigns `writer`. Only Newsroom does. Acme lets Editorial receive Newsroom's assignments, but Editorial excludes publishing.

```text
Alice → Editorial → Newsroom
      → Photography
```

Each arrow means the member on the left can receive assignments from the source on the right. Your application decides which relationships have that meaning for this article. A box on an organization chart doesn't establish a link.

## Supply links, not every possible route

A _link_ is one `[member, source]` pair. A _route_ is a sequence of subjects connected by those links. Supply the pairs and let the reader follow them. You don't need to copy Newsroom's assignment onto Editorial or calculate Editorial's permissions first.

Run the snippets in order with `unauth/z`. They use one policy, no places and evidence already available to the server. The checks add no storage reads, client requests or transferred bytes.

```ts
import { defineCatalog, read, type Rule } from "unauth/z";

const catalog = defineCatalog({
  permissions: ["article:publish"],
  roles: { writer: ["article:publish"] },
});
const auth = read(catalog);
const question = auth.related("article:publish");
const session = { user: "alice", teams: ["editorial", "photography"] };
const direct = session.teams.map((team) => [session.user, team] as const);

const writer: Rule = { subject: "newsroom", kind: "assign", value: "writer" };
const exclude: Rule = { subject: "editorial", kind: "exclude", value: "article:publish" };
const evidence = {
  subject: session.user,
  rules: [writer, exclude],
  links: [...direct, ["editorial", "newsroom"]] as const,
};

auth.with(evidence).can(question); // false
```

Alice's only route to Newsroom goes through Editorial. The exclusion cuts that route. Omitting `links` would tell the reader that Alice receives Newsroom's assignment directly. That would incorrectly allow publishing.

## Keep a second link to a source you've already found

Acme now lets Photography receive Newsroom's assignments too. Alice doesn't join another team. No rule changes.

```diff
 Alice → Editorial → Newsroom
-      → Photography
+      → Photography → Newsroom
```

```ts
const both = {
  ...evidence,
  links: [...evidence.links, ["photography", "newsroom"]] as const,
};

auth.with(both).can(question); // true
auth.with(both).could(question).by === writer; // true
```

Both arrangements name the same four subjects. **You can look up Newsroom's rules once for this question, but keep both links to Newsroom.** The route through Photography avoids Editorial's exclusion. Photography matters even though it has no rules of its own.

What if Acme instead prohibits every member of Editorial from publishing? The application knows the prohibition addresses Alice. It supplies a `deny` in the same policy:

```ts
const deny: Rule = { ...exclude, kind: "deny" };
auth.with({ ...both, rules: [writer, deny] }).can(question); // false
```

The deny blocks both routes. If Acme also has a suspension list, include any applicable deny from that list even if it supplies no assignments.

## What if the session only names Alice's teams?

The session above gives you Alice's two direct links. It doesn't tell you what either team receives. Both arrangements fit that session.

Missing a membership can change the answer in either direction. Missing Photography's link to Newsroom hides a way to publish. Now consider a different policy: Alice has a personal assignment, but Newsroom prohibits all its members, including indirect members, from publishing. If the application stops at Alice's direct teams, it can miss the deny and let her publish.

- If the server already has sufficient evidence for this operation and accepts its freshness, use it. Nesting alone doesn't require another lookup.
- If you have the links but still need rules, use `question.values` to narrow the read for all three rule kinds. Include intervening subjects such as Editorial when selecting restrictions. Keep the links even for subjects with no matching rules.
- If you only have the first layer, establish the missing relationships from a trusted source. Check that the links apply together for the same organization, target, time and policy. Don't join links from different organizations just because a team appears in both.

A relational query can return membership rows, a graph traversal can return edges, and a document can list each team's sources. If your application follows these relationships itself, it can skip expanding a team twice when its applicable sources are the same. **Still record the link that led back to it.** Keeping only the first route can lose access through Photography. Turning every reachable team into a direct membership can invent access through Newsroom.

The reader accepts repeated links and cycles. Neither grants access by itself. If a lookup fails or stops at a traversal limit, don't treat the partial result as complete. Obtain sufficient evidence or stop the operation. The reader can't detect a missing link or restriction.

## Reduce repeated work and transferred data

- **Compute:** If several permissions need the same evidence at the same place and time, prepare them together with `auth.related(permissions)`. The reader can index the supplied links once within a batch. It still checks each permission separately. Reuse the prepared question across requests with the same catalog and permissions, not the previous user's evidence.
- **Bandwidth:** If a store can return links, ask for pairs rather than every complete route. In the example above, both routes end at Newsroom. You need its assignment once, not once per route. Return only the decisions the client needs. Keep the rules and `could().by` on the server unless the client is entitled to see them.
- **Measure separately:** A small result can still take a large traversal to find. Compare work inside the store, round trips and bytes returned. If you put memberships in a cookie to avoid lookups, count the cookie bytes on every request that carries it.

For an example where two valid links form an invalid route, see [context-dependent memberships](./context-dependent-memberships.md).
