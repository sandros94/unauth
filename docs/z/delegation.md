# Check a service acting for itself or for someone else

Acme sells tickets to a night show. A service called Turnstile reads tickets to sync its own guest list. It also scans tickets for Alice, a gate attendant. **Can Turnstile admit a guest?**

```text
Own job            Turnstile's own access
Delegated scan     Alice's access AND this delegation's limit
With approval      Alice's access AND this delegation's limit AND Acme's approval of Turnstile
```

The last two lines compare two policies for the same scan. Your application decides which checks the operation requires. Don't try each line until one succeeds.

## Establish who's acting and for whom

Start with a verified request. Identify the caller, the intended API and the show the ticket belongs to. For a delegated request, establish whom the caller represents and which valid delegation authorizes it to act for that person. If you can't establish that, stop. A missing or expired delegation doesn't turn the request into the service's own job.

Run the snippets in order with `unauth/z`. They compare requests at one instant with evidence already on the server. The checks add no storage reads, client requests or transferred bytes.

```ts
import { defineCatalog, read } from "unauth/z";

const catalog = defineCatalog({
  permissions: ["ticket:admit", "ticket:read"],
  roles: { attendant: ["ticket:admit", "ticket:read"] },
});
const auth = read(catalog);
const admit = auth.related("ticket:admit");

const night = "/org=acme/event=night";
const service = "turnstile";
const at = Date.now() / 1000;
```

Prepare `admit` once for this catalog. Choose `at` once **per operation** and use it to select evidence and check every required permission. Otherwise, Alice's shift could end just as the delegation starts. Two checks at different instants could both pass even though the two never overlap.

## When the service acts for itself

To sync its list, Turnstile can read tickets but can't admit guests. The service is an ordinary subject. There's no need to check the administrator who originally gave it access.

```ts
const own = auth.with({
  subject: service,
  at,
  rules: [{ subject: service, kind: "assign", value: "ticket:read", place: night }],
});

own.can("ticket:read", night); // true
own.can(admit, night); // false
```

## When the service acts for Alice

In this example, Alice belongs directly to the Gate team for the night show. She authorized Turnstile twice for this show. The scanning delegation permits admission. The reporting delegation permits reading ticket details only.

```ts
const alice = auth.with({
  subject: "alice",
  at,
  rules: [{ subject: "gate", kind: "assign", value: "attendant", place: "/org=acme" }],
  links: [["alice", "gate"]],
});
const canAdmit = alice.can(admit, night); // true
```

Compare two requests. In each, the server selects **only the delegation bound to that request**. Acme represents each limit with a rule. The identifiers are Acme's choice and don't prove who made the request.

```ts
const scanning = auth.with({
  subject: "delegation:scanning",
  at,
  rules: [{ subject: "delegation:scanning", kind: "assign", value: "ticket:admit", place: night }],
});
const reporting = auth.with({
  subject: "delegation:reporting",
  at,
  rules: [{ subject: "delegation:reporting", kind: "assign", value: "ticket:read", place: night }],
});

const scanningAllowsAdmission = scanning.can(admit, night); // true
const reportingAllowsAdmission = reporting.can(admit, night); // false
const viaScanning = canAdmit && scanningAllowsAdmission; // true
const viaReporting = canAdmit && reportingAllowsAdmission; // false
```

The same service acting for the same person at the same show gets different answers. Don't search for a different delegation if the one presented doesn't allow the operation. Don't add the limit to Alice's rules or put it in a sibling branch. With direct sources, either could supply an assignment after Alice loses her own access. **A limit must never supply missing authority.**

## When Acme must also approve the service

Now suppose Acme decides which services may scan tickets on behalf of staff. This policy concerns Turnstile's installation at Acme. Keep its rules separate from the service's own job, even though both name the same subject.

```ts
const installation = auth.with({
  subject: service,
  at,
  rules: [{ subject: service, kind: "assign", value: "ticket:admit", place: night }],
});
const approved = installation.can(admit, night); // true
const allowed = viaScanning && approved; // true
```

Turnstile can admit guests **for Alice but not on its own**. If Acme withdraws approval, Alice can still admit guests herself. Turnstile can't do it for her:

```ts
const withdrawn = auth.with({ subject: service, at, rules: [] });
const stillApproved = withdrawn.can(admit, night); // false
const afterWithdrawal = viaScanning && stillApproved; // false
```

Here Acme knows the installation has no remaining assignments. A failed lookup isn't an empty rule list. If any required check fails to complete or the reader refuses a question, don't perform the operation.

## When the credential already carries a limit

If you can check the limit directly, you don't need to invent a subject or translate the limit into rules. For example, check the operation against the scopes the issuer actually granted, not the ones the client requested. Don't copy scope strings into `rule.value` unless the meanings match. `*` selects every permission in the catalog, and even a concrete permission can imply others. Keep client and user identities distinct even if their identifiers look alike.

## Reuse work across checks

If you need statements, `admit.values` gives the candidate values for assignments, exclusions and denies. You can retrieve them together if you preserve which rules, links and branches belong to each check. Grouping by subject alone would mix Turnstile's two policies.

The client needs one result for the operation, not a copy of each policy. The [Forge walkthrough](../../playgrounds/h3/README.md#forge-can-this-job-deploy-here) checks a developer and a deployment installation independently in one conditional write. For selecting Alice's team links by show, see [context-dependent memberships](./context-dependent-memberships.md).
