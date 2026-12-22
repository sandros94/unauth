# Keep memberships tied to the operation

Acme sells tickets to two shows. Each show is an event in the ticketing application and a _place_ in `unauth/z`. In `access.can(question, place)`, the second argument is the show's place key.

Alice works the day show. Her crew handles admission at the night show. Can Alice admit guests at either show?

```text
Day show     Alice → Crew
Night show           Crew → Gate
```

**Neither show has a complete route from Alice to Gate.** Combining both lists would create `Alice → Crew → Gate` for a show where that route doesn't exist.

## Check every link for the same event

In this application, each appointment applies to one event. The server verifies the event for the ticket and checks which appointments apply at the time of the request. The only assignment lets Gate read tickets and admit guests at all Acme events. One policy governs both teams.

Run the snippets in order with `unauth/z`. The examples start with trusted data already on the server. They add no storage reads, client requests or transferred bytes.

```ts
import { defineCatalog, read, type Rule } from "unauth/z";

const catalog = defineCatalog({
  permissions: ["ticket:admit", "ticket:read"],
  roles: { attendant: ["ticket:admit", "ticket:read"] },
  places: { "/": ["org"], "org": ["event"] },
});
const auth = read(catalog);
const question = auth.related("ticket:admit");
const day = "/org=acme/event=day";
const night = "/org=acme/event=night";
const gate: Rule = {
  subject: "gate",
  kind: "assign",
  value: "attendant",
  place: "/org=acme",
};
const alice = { subject: "alice", rules: [gate], at: Date.now() / 1000 };
const shifts = {
  [day]: [["alice", "crew"]],
  [night]: [["crew", "gate"]],
} as const;

auth.with({ ...alice, links: shifts[day] }).can(question, day); // false
auth.with({ ...alice, links: shifts[night] }).can(question, night); // false
```

The reader checks the place on `gate`. It can't check the event on a link because a link contains only `[member, source]`. Passing the right event to `can` doesn't repair a list assembled from both events:

```ts
// Wrong: neither event has both links.
const pooled = [...shifts[day], ...shifts[night]];
auth.with({ ...alice, links: pooled }).can(question, day); // true
```

Compare a schedule where Alice also works with Crew at the night show. Both links apply there. Her day shift hasn't changed.

```ts
const nightShift = {
  ...alice,
  links: [["alice", "crew"], ...shifts[night]],
} as const;

auth.with(nightShift).can(question, night); // true
```

A membership can also depend on a contract, a selected account or a time window. Keep those conditions with the relationship until you've established that it applies. For example, a row `(member, team, event)`, an edge with an event property or a list of appointments in an event document can all preserve the same fact. Separate lists of Alice's teams and events don't tell you which team she represents at each event.

## Keep the assignment at its original place

Suppose Acme excludes Alice from admission across the organization. Her new night shift doesn't move Gate's organization-wide assignment to the event.

```ts
const exclusion: Rule = {
  subject: "alice",
  kind: "exclude",
  value: "ticket:admit",
  place: "/org=acme",
};
auth.with({ ...nightShift, rules: [gate, exclusion] }).can(question, night); // false
```

Rewriting `gate.place` to `night` would make the assignment narrower than the exclusion and incorrectly restore access. The shift tells you which show Alice works. It doesn't change where Acme made the assignment. Likewise, don't miss an organization-wide deny that addresses Alice through her membership at this event.

## Share the work without combining the shifts

The server can prepare `question` once because the catalog and requested permission are the same for both events. It can also retrieve Gate's assignment once if the same rule applies to both. If you request both schedules together, keep each link paired with its event until you select the links for that check. Batching can save a round trip without saving any bytes.

If the server only needs to display whether Alice can admit guests, send one answer per requested event instead of the shifts and rules. Check again on the server when someone tries to admit a guest.

## What changes when a service acts for Alice?

A shift can give Alice a route to Gate's authority. A delegation limit can only narrow what a service may do for Alice. Even at the same show, the service might be acting under a scanning delegation or a reporting delegation. Continue with [checking a service acting for itself or for someone else](./delegation.md) to see why only one of those requests can admit a guest.
