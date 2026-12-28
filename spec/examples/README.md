# Authorization walkthroughs

What happens when someone changes access while a user is signed in? Run three small H3 applications against in-memory SQLite. Each uses the public `unauth/z` API. No server listens on a port and no request goes to GitHub or WordPress.

From the repository root, after `pnpm install` and `pnpm dev:prepare`:

```sh
pnpm test:examples
```

This typechecks the examples, runs the HTTP walkthroughs and checks the SQLite comparison. To run just the first walkthrough:

```sh
pnpm exec vitest run --config spec/examples/vitest.config.ts platforms/appendix-a1
```

## Choose a scenario

- [Appendix A.1](platforms/appendix-a1/walkthrough.ts). The assistant can draft but not publish. Ed grants permission. The same session can now publish even though its sign-in flags haven’t changed. [The app](platforms/appendix-a1/app.ts) accepts the snapshot for reads and checks current evidence for every write. It only adds permissions. Don’t use that read policy where revocations must take effect immediately.
- [GitHub](platforms/github/README.md). Follow team membership into a repository, remove a collaborator or try pushing to a protected branch. Managing a ruleset doesn’t let you bypass it. A catalog change can also invalidate the selection behind a cached editor hint.
- [WordPress](platforms/wordpress/README.md). Publish a contributor’s draft, then try editing it as the contributor. Edit a site role and check the new capability without signing in again.

These examples model selected operations. Each application chooses the permissions to check, which answers can lag and what to return on refusal.

## Follow one request

The [test client](platforms/client.ts) gets a single-use login code from the fixture and exchanges it for an opaque session through `POST /session`. The [H3 app](application/app.ts) stores token hashes. A username alone isn’t a credential.

Each subsequent action takes one in-process HTTP request. For a protected write, [withSession](application/session.ts) reads the live session inside the same SQLite transaction as the decision and mutation. [canNow](application/access.ts) selects evidence for one question and calls the reader. Each current check adds one local query. No assignments or session grants travel to the client. The size of the JSON response depends on the operation, such as the number of post titles returned.

Only the walkthroughs [compare current decisions](platforms/check.ts) with a second answer computed in SQLite. The [SQL comparison](storage/README.md) covers one policy with direct sources. It doesn’t test equivalence for arbitrary relationships, grants or policy boundaries. General reader tests belong in [test/z](../../test/z).
