# Answer one question two ways

Can Alice write this post at `/org=a/doc=b` now? Run `pnpm vitest run spec/examples/storage` from the repository root after `pnpm dev:prepare`. The [comparison](./question.test.ts) uses `node:sqlite` in memory. It checks hand-written answers and all 128 subsets of seven rules at two instants for five permissions.

[Prepare the question](./statements.ts) with a trusted subject, the resource's actual place and one time in seconds. Both paths use the same validated catalog, place chain, direct group memberships and rules.

- **Select evidence.** `readForQuestion(db, query)` looks up the subject and groups, exact covering keys and `query.question.values` in the rules index. It returns only live candidate rules, including restrictions. Pass them to `read(catalog).with(evidence).can(query.question, query.target)`.
- **Decide in SQLite.** [askInSql(db, query)](./ask.ts) looks for any assigned path to the permission with no blocked step. A deny reaches every source. An exclusion on Alice reaches all her routes. An exclusion on one group reaches only that group's assignments. Only exclusions compare places. They reach assignments at the same or a wider place. A deny can block a narrower assignment too. Blocking one intermediate permission leaves any other path intact.

The application owns editable role definitions. After an edit, prepare a new catalog and keep every referenced role defined. [rebuildPaths(db, catalog)](./paths.ts) replaces the derived paths and catalog JSON together, including dependent roles. Until the JSON matches, `askInSql` returns `undefined`. Fall back to the reader with a fresh selection under the current catalog. A `false` result is a denial, not a reason to retry.

## Cost and limits

Each path runs one local query. There are no network requests or client bytes. Both bind the subject, time and chain. The reader path also binds candidate values and returns bytes proportional to the matching rows. The SQL path binds the permission and full catalog JSON. It derives candidate values from the indexed paths independently of `question.values` and returns one flag or no row. Fallback adds one evidence query.

This comparison covers one policy, flat groups, exact and wildcard values, nested catalog roles with subtraction, implication paths and inclusive starts and exclusive ends. It assumes validated writes and distinct text IDs. It compares booleans only, not witnesses, refusals, linked routes, policy branches or grants.

The index enumerates paths, which can grow exponentially. It stores one row per spelling or role and surviving path, including every step. Rebuilding refuses more than 32 permissions, 32 roles or 2048 paths before expansion into spellings and roles. Use the reader for larger catalogs.
