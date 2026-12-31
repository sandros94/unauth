---
navigation: false
---

# unauth

An assistant signs in to a publishing app. Can it draft a post? Can it publish one? Signing in tells the app **who is asking**. Checking a permission tells it **what to allow**.

Use either part on its own. If your app already signs people in, keep your sessions and start with AuthZ.

::card-group
::card{title="AuthN · Sign in" icon="i-lucide-user-round-check" to="/authn"}
Match a provider account to a local user and recognize them on the next request.
::
::card{title="AuthZ · Check access" icon="i-lucide-list-checks" to="/authz"}
Let the assistant draft but not publish. Change one rule and check again.
::
::card{title="Frameworks" icon="i-lucide-layers" to="/frameworks"}
Protect a server route in H3, Nitro or Nuxt. Choose what Vue can show.
::
::card{title="Reference" icon="i-lucide-book-open" to="/reference"}
Find an import, handle an error or choose a tool for tokens and keys.
::
::

## Install the preview

These guides describe the **0.2.0 preview**. The published `0.1.1` release doesn't include `unauth/z`, `unauth/nitro` or `unauth/nuxt`. Expect breaking changes. We don't recommend this preview for production.

The examples use Node.js 24.22.1 and pnpm 12.11.2. In your project, install the preview:

```sh
pnpm add https://pkg.pr.new/sandros94/unauth@45f8465
```

The preview still reports `0.1.1`. Check the URL in `package.json` to tell it apart. Import the part you use, such as `unauth/z`, rather than the package root.
