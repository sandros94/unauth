# WordPress: who can publish a post?

Run the [walkthrough](walkthrough.ts) with `pnpm exec vitest run --config spec/examples/vitest.config.ts platforms/wordpress` from the repository root after `pnpm dev:prepare`.

Connie can edit her own pitch but cannot publish it. Edgar publishes it. Connie’s next edit now requires `edit_published_posts`, even in the same session. [The post handlers](posts.ts) choose capabilities from the stored author and status. They never accept an author from the form. `future` models a scheduled post’s permissions, not a scheduler.

[The site](app.ts) gives each user one role plus any personal capabilities and exclusions. Changing a role preserves the personal rules. Promoters may give another user capabilities they lack. To change their own role, the proposed role itself must include `promote_users`. These are site rules, not special treatment of administrators by `unauth/z`.

[Role edits](roles.ts) read the small site vocabulary from SQLite, validate a new catalog and publish it in this process only after commit. No session contains grants. Existing sessions see the change on the next request. Multiple processes would need their own propagation policy.

Each action takes one in-process H3 request with no network storage calls. Updating a post reads one session, one post and one indexed selection per required capability, then writes once if allowed. The list returns at most 50 posts and checks two capabilities for signed-in users. Response bytes grow with the selected titles, not the user’s assignments. The walkthrough also compares current decisions with SQLite. The app itself doesn’t pay for this comparison.

This single-site example models selected operations, not WordPress plugins, multisite or ordered merging of multiple roles.
