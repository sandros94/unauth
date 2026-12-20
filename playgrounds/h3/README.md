# h3 playground

> [!WARNING]
> Under development. The code is the reference; this README is not maintained yet.

```sh
pnpm install
pnpm dev:prepare
pnpm dev
```

Run from the repository root.

## Newsroom: who can publish a draft?

[`newsroom.ts`](./newsroom.ts) runs a separate local publishing API. Like WordPress, the site checks who wrote the post before deciding which permissions to require. This example uses its own policy, not WordPress's complete capability rules.

```text
publish a draft → check the session → load the draft
                                     ├─ mine   → post:publish
                                     └─ theirs → post:publish AND post:edit-others
                                                       ↓
                                          update only if allowed
```

Run `node playgrounds/h3/newsroom.ts` after the setup above. Copy the two one-use codes from the server terminal. They expire after five minutes. Run this in another terminal:

```sh
site=http://127.0.0.1:3100
login() { curl -fsS -X POST -H "Authorization: Bearer $1" "$site/sessions"; }
author=$(login 'PASTE_AUTHOR_CODE')
editor=$(login 'PASTE_EDITOR_CODE')
post() { curl -sS -o /dev/null -w '%{http_code}\n' -X POST -H "Authorization: Bearer $1" "$site/$2"; }

post "$author" posts/first/publish    # 200, own draft
post "$author" posts/other/publish    # 403, another author's draft
post "$editor" authors/author/suspend # 200, adds a deny
post "$author" posts/next/publish     # 403, same session as before
post "$editor" posts/next/publish     # 200, still a draft
```

The 30-minute session identifies the caller. It carries no permissions. The server checks the current statements in the same SQLite transaction as the write. It reads the session, the draft and the matching statement rows, then updates one post on success. A single indexed query covers both permissions when needed. Each action takes one HTTP request. The client sends a 43-character token and receives only the result.

This demo replaces private code delivery with a local terminal and keeps SQLite in memory. Restart to reset it. Don't expose this launcher or log sign-in codes in a deployment. Deliver codes privately and use HTTPS. The [HTTP test](./newsroom.test.ts) checks refused writes against the database. Run `pnpm vitest run playgrounds/h3/newsroom.test.ts`.
