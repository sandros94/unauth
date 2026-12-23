# Keep a tenant pause separate from a platform stop

Acme runs a ticketed show. Lee edits shows for Acme and also works for the ticketing platform's Support team. Acme has suspended Lee from editing. **Can Lee still edit this show?**

Acme can suspend its own editors, but it doesn't control Support. The platform can stop Lee from editing a particular show in either capacity. The endpoint asks one question: can Lee perform `event:edit` here?

```text
Platform            A stop here applies to both branches
├── Acme            Lee's personal and team assignments, subject to Acme's pause
└── Support         The platform's independent assignment to Support
```

A _branch_ keeps a set of contributions under its own restrictions. Use one because the restrictions have different reach, not because the rules came from different teams, sessions or stores. If Acme's pause must bind all of Lee's teams, keep those teams together.

## Select the evidence for one operation

Run the snippets in order with `unauth/z`. The examples use trusted data already on the server and add no storage reads, client requests or transferred bytes. The server has verified that the show belongs to Acme.

```ts
import { defineCatalog, read, type Rule } from "unauth/z";

const catalog = defineCatalog({
  permissions: ["event:edit"],
  roles: { editor: ["event:edit"] },
  places: { "/": ["org"], "org": ["event"] },
});
const auth = read(catalog);
const edit = auth.related("event:edit");

const org = "acme";
const company = auth.place({ org });
const show = auth.place({ org }, { event: "night" });
const keys = show.chain;
// ["/org=acme/event=night", "/org=acme", "/"]
```

If you need to retrieve statements, use `edit.values` and `keys` to narrow the read. Include assignments, exclusions and denies. Here the show, its organization and the root can all supply relevant rules. An omitted rule place means `/`.

For each restriction, keep two facts together: **does it address Lee, and which contributions does it govern?** The server knows that Lee is on Acme's suspended editors list. It selects the list's deny for Acme, even though the list gives Lee no assignments. It also knows that Lee belongs to Acme's crew.

```ts
const pause: Rule = { subject: "suspended", kind: "deny", value: "event:*", place: company.key };
const acme = {
  rules: [
    { subject: "lee", kind: "assign", value: "editor", place: company.key },
    { subject: "crew", kind: "assign", value: "event:edit", place: show.key },
    pause,
  ],
  links: [["lee", "crew"]],
} as const;

const start = 1_800_000_000;
const tenantOnly = { subject: "lee", at: start, rules: [], branches: [acme] };
auth.with(tenantOnly).can(edit, show); // false
```

The deny blocks both assignments, including the narrower one at the show. There's no link to the suspension list. If Lee weren't on it, the application would leave out `pause`.

## Add independent Support access

Now suppose Lee is also on Support duty. The server includes the Support assignment and Lee's applicable link to it. Each branch supplies its own links.

```ts
const supportRule: Rule = { subject: "support", kind: "assign", value: "editor" };
const support = { rules: [supportRule], links: [["lee", "support"]] } as const;
const dual = { ...tenantOnly, branches: [acme, support] };

auth.with(dual).can(edit, show); // true
auth.with(dual).could(edit, show).by === supportRule; // true
```

Support doesn't outrank Acme. Acme's pause never governed Support. Merging both branches into one rule list would let Acme suspend Support too. Conversely, putting the pause in its own branch would leave both Acme assignments untouched.

## Stop editing for one show in both branches

The platform stops Lee from editing the night show for ten minutes. The stop belongs **above both branches**. Its place is still just the night show. Conversely, Acme's organization-wide pause stays inside one branch.

```ts
const end = start + 600;
const stop: Rule = {
  subject: "lee",
  kind: "deny",
  value: "event:edit",
  place: show.key,
  notBefore: start,
  expiresAt: end,
};
const platform = { ...dual, rules: [stop] };

auth.with({ ...platform, at: start - 0.5 }).can(edit, show); // true
auth.with(platform).can(edit, show); // false
auth.with({ ...platform, at: end }).can(edit, show); // true
```

The stop applies at `notBefore` and no longer applies at `expiresAt`. When it ends, Lee can edit through Support again. Acme's pause still binds both tenant assignments.

What if Lee's Support shift also ends at that instant? The server knows the shift has ended, so it leaves out the Support branch. The same question at the same time now has a different answer:

```ts
const offDuty = { ...platform, at: end, branches: [acme] };
auth.with(offDuty).can(edit, show); // false
```

This works because no Support rule applies to off-duty staff in this example. If a restriction still addressed Lee, the server would have to keep it in the policy it governs.

## Use a snapshot for one branch

Suppose the server accepts a [snapshot](./grants.md) of Acme's rules and links for this show. It still checks the current Support shift and platform stop. Only the Acme branch changes. The example uses the same in-memory data. The reader makes no requests, and a session carrying the snapshot adds bytes for Acme's evidence and coverage, not for Support or the platform stop.

```ts
const tenantGrants = auth.issue({ subject: "lee", ...acme }, [
  { permissions: edit.input, target: show.key },
]);
const mixed = { ...platform, branches: [{ grants: tenantGrants }, support] };

auth.with(mixed).can(edit, show); // false
auth.with({ ...mixed, at: end }).can(edit, show); // true
```

Acme's pause travels with the assignment it restricts. The platform stop still applies to both branches. The snapshot doesn't get its own subject or clock. Verify that every snapshot belongs to Lee and applies to this operation before combining it with current evidence.

Now ask about another show. Even though the Support assignment applies there, the snapshot doesn't cover it:

```ts
const matinee = auth.place({ org }, { event: "matinee" });
auth.with(mixed).can(edit, matinee) === undefined; // true
```

Obtain sufficient evidence for Acme at the matinee and check the whole combination again. Don't drop Acme or return Support's answer alone. For an application function that builds this input, use `MixedEvidence` from `unauth/z`. To issue new grants, supply direct evidence, not a combination containing earlier snapshots.

## Keep one selection consistent

- Use one instant in seconds since the Unix epoch, for example `const at = Date.now() / 1000`. If you filter by time, use that same `at` for membership selection, rule selection and the outer evidence. Don't sample a different clock for each branch. The reader checks rule windows, not duty rosters.
- When the server already holds the rules, let the reader check their time bounds. If you filter before retrieval, keep rules with `notBefore <= at` and `at < expiresAt`. An absent bound imposes no condition on that side. This can save bytes for one instant, but a selection that omits a future stop can't answer a later question during that stop.
- You can fetch several branches together. Keep the association between each selected rule and its branch. A field such as `tenantId` on a rule doesn't tell the reader where to apply it. Place the rule in the appropriate `rules` list. Keep common restrictions once at the enclosing level.
- Don't call Support as a fallback after checking Acme. Neither check alone sees the platform stop. The server chooses the branches and checks the combined evidence before editing. A failed lookup isn't evidence that a branch has no restrictions.

For a different problem, see [checking a delegation](./delegation.md). If two independent answers must **both** be yes, they aren't alternative branches. For choosing the target itself, see [places and shared resources](./places.md).
