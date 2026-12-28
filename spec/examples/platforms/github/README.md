# GitHub-style repository access

Run the [HTTP walkthrough](./walkthrough.ts) from the repository root after `pnpm dev:prepare`:

```sh
pnpm exec vitest run --config spec/examples/vitest.config.ts platforms/github
```

This H3 app models selected repository operations, not the full GitHub API. Sign-in uses one-use codes. SQLite holds the fixtures, labels and push records in memory. No code reaches a Git server.

## Where access comes from

`enterprise → organization → repository → ruleset`

The app builds places from stored ancestry. Organization membership adds both the organization and enterprise groups. An outside collaborator gets neither. Joining a team adds that team and its ancestors in the same organization. These flat contributions work because there are no route-specific exclusions. The example only adds memberships. Removing one would require keeping any contributions still reachable through another membership.

Each account or group gets one assignment per place. Removing a collaborator deletes only the account's repository assignment. A push needs write access, clearance under branch protection and a bypass for **each** applicable ruleset. Managing the ruleset doesn't bypass it.

## What stays current

The server checks current evidence before returning protected repository details or controls. Each write checks current evidence inside the SQLite transaction. The two editor hints can lag changes until the session expires (30 minutes), the user opens another repository's controls or a label write refreshes them. They never authorize an operation.

The server keeps grants for `repo:triage` and `repo:write` at one exact repository. If the catalog changes, it selects evidence again. For example, the old selection omitted `read` because it didn't grant triage. Reinterpreting that selection after the deployment would still leave Carl without a label button.

## Cost

Each operation takes one HTTP request and no storage network trips. SQLite looks up the session and target, then runs one evidence query per current permission check. The query matches the caller and their groups against the place chain and related values. Push checks grow with the rulesets for the branch. Joining a team writes up to one membership per ancestor plus the team itself.

The controls route checks one session snapshot. A miss or successful label write adds one evidence query and a session update. Stored bytes grow with the catalog declarations and matching rules for those two permissions, not unrelated repositories. Clients receive two booleans or the operation result, never the grants. Only the walkthrough also checks current answers independently in SQL.
