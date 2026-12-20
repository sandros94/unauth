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

## Forge: can this job deploy here?

[`forge.ts`](./forge.ts) takes two ideas from code hosting platforms: GitHub's team and direct access paths, and GitLab's checks on both sides of a composite identity. This site defines its own rules for deployment, including personal exceptions and shared restrictions.

```text
job token → developer + team statements → can deploy here? ─┐
          → CI installation on project  → can deploy here? ─┴─ both yes → queue a deployment
```

The job token binds the developer and installation. The request names only the project and environment. The server looks up their place, not a path chosen by the caller.

```text
/org=acme
  /project=api      Web team excluded. Operations still contributes.
  /project=docs     CI has read access only.
  /project=web      Lea personally excluded across all sources.
    /env=stage      A narrower Operations assignment restores access.
    /env=prod       No narrower assignment.
  /project=web-old  No installation.
```

Run `node playgrounds/h3/forge.ts`. The local launcher prints two ten-minute job tokens. A deployment would deliver each token privately to its job over a trusted channel, not print it. Use a second terminal:

```sh
lea='PASTE_LEA_TOKEN'
kai='PASTE_KAI_TOKEN'
deploy() {
  curl -sS -w '\n%{http_code}\n' -X POST -H "Authorization: Bearer $1" \
    "http://127.0.0.1:3101/projects/$2/deployments/$3"
}

deploy "$kai" api prod  # 403, Web team only
deploy "$lea" api prod  # 201, also in Operations
deploy "$lea" docs prod # 403, CI cannot deploy
deploy "$lea" web prod  # 403, personal exclusion
deploy "$lea" web stage # 201, narrower assignment
deploy "$kai" web prod  # 201, no personal exclusion
```

`maintainer` gives `repo:maintain`, which implies `release:deploy`. CI holds `release:deploy` directly. Requiring identical assignments would incorrectly refuse Kai's last deployment. Combining CI and developer statements would incorrectly let CI supply a permission the developer lacks.

One HTTP request runs one conditional SQLite `INSERT … SELECT`. The application registers two SQLite functions that call `can` at the same instant. The `by_target` index selects rules by subject, covering place and candidate value. Work grows with memberships, chain depth, candidate values and matching rows. The internal JSON contains matching rules only. The client sends a 43-character token and receives a queue ID or a refusal. A worker processing the queue later would need its own check if the site requires authorization at execution time.

The [HTTP test](./forge.test.ts) changes membership, adds a deny, removes an installation and checks the actual queue. Run both examples' tests with `pnpm vitest run playgrounds/h3`.
