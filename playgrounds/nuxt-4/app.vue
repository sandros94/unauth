<script setup lang="ts">
const log = ref<string[]>([]);
const login = ref("");
const user = ref("");
const password = ref("");
const say = (line: string) => log.value.unshift(line);
if (import.meta.server) useResponseHeader("cache-control").value = "no-store";

// An internal SSR fetch receives a rolled cookie, but the browser only sees the page response.
const cookies = import.meta.server ? useResponseHeader("set-cookie") : undefined;
const { data: session, refresh } = await useFetch("/me", {
  default: () => null,
  onResponse({ response }) {
    if (!cookies) return;
    const rolled = response.headers
      .getSetCookie()
      .filter((cookie) => cookie.startsWith("__Host-unauth="));
    if (!rolled.length) return;
    const previous = cookies.value;
    cookies.value = [
      ...(Array.isArray(previous) ? previous : previous ? [String(previous)] : []),
      ...rolled,
    ];
  },
});

async function call(path: string, method: "GET" | "POST" = "GET", body?: Record<string, unknown>) {
  try {
    const result = await $fetch(path, { method, body });
    say(`${method} ${path} → ${JSON.stringify(result)}`);
  } catch (error) {
    const failure = error as { statusCode?: number; data?: { message?: string }; message?: string };
    say(
      `${method} ${path} → ${failure.statusCode ?? "?"} ${failure.data?.message ?? failure.message}`,
    );
  }
  await refresh();
}

function confirmDeletion() {
  if (window.confirm("Delete your account and all your drafts? This cannot be undone.")) {
    void call("/delete", "POST");
  }
}

function openSocket() {
  const ws = new WebSocket(`${location.origin.replace("http", "ws")}/ws`);
  ws.addEventListener("open", () => ws.send("ping"));
  ws.addEventListener("message", (event) => say(`ws ← ${event.data}`));
  ws.addEventListener("error", () => say("ws → refused"));
  ws.addEventListener("close", (event) => say(`ws closed (${event.code})`));
}
</script>

<template>
  <main style="font-family: system-ui; max-width: 40rem; margin: 2rem auto">
    <h1>unauth on Nuxt 4</h1>
    <template v-if="session">
      <p>
        Signed in as <strong>{{ session.name ?? session.userId }}</strong
        >.
      </p>
      <p>Connected accounts:</p>
      <ul>
        <li v-for="entry in session.identities" :key="`${entry.provider}:${entry.subject}`">
          {{ entry.provider }}: {{ entry.name ?? entry.subject }}
          <button
            v-if="session.identities.length > 1"
            @click="call('/unlink', 'POST', { provider: entry.provider, subject: entry.subject })"
          >
            unlink
          </button>
          <button v-else @click="confirmDeletion">delete account</button>
        </li>
      </ul>
      <form action="/auth/github?intent=link" method="post">
        <button type="submit">connect GitHub</button>
      </form>
      <form action="/auth/atproto?intent=link" method="post">
        <input
          v-model="login"
          name="login"
          placeholder="alice.bsky.social"
          autocomplete="username"
          required
        />
        <button type="submit">connect AT Protocol</button>
      </form>
      <p>
        <button @click="call('/me')">me</button>
        <button @click="call('/logout', 'POST')">logout</button>
        <button @click="openSocket()">websocket</button>
        <button @click="call('/throw-after-clear')">throw after clear</button>
      </p>
      <DraftReview :key="session.userId" :user-id="session.userId" />
    </template>
    <template v-else>
      <form>
        <input v-model="user" name="user" placeholder="alice" autocomplete="username" />
        <input v-model="password" name="password" type="password" autocomplete="current-password" />
        <button type="button" @click="call('/register', 'POST', { user, password })">
          register
        </button>
        <button type="button" @click="call('/login', 'POST', { user, password })">login</button>
      </form>
      <p><a href="/auth/github">sign in with GitHub</a></p>
      <form action="/auth/atproto" method="post">
        <input
          v-model="login"
          name="login"
          placeholder="alice.bsky.social"
          autocomplete="username"
          required
        />
        <button type="submit">sign in with AT Protocol</button>
      </form>
    </template>
    <pre v-for="(line, i) in log" :key="i">{{ line }}</pre>
  </main>
</template>
