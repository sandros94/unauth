<script setup lang="ts">
const { user, loggedIn, clear } = useUserSession();

const { data: servers } = await useAuthFetch("/api/servers", { default: () => [] });

async function signOut() {
  await clear();
  await navigateTo("/");
}
</script>

<template>
  <main style="font-family: system-ui; max-width: 64rem; margin: 1rem auto; padding: 0 1rem">
    <header style="display: flex; gap: 1rem; align-items: baseline">
      <h1 style="font-size: 1.4rem; margin-right: auto">
        <NuxtLink to="/">unauth chat</NuxtLink>
      </h1>
      <template v-if="loggedIn && user">
        <span>Signed in as <strong>{{ user.name }}</strong></span>
        <button type="button" @click="signOut">Sign out</button>
      </template>
    </header>

    <nav v-if="loggedIn" aria-label="Servers" style="display: flex; gap: 1rem; flex-wrap: wrap">
      <NuxtLink v-for="server in servers" :key="server.id" :to="`/servers/${server.id}`">
        {{ server.name }}
      </NuxtLink>
      <span v-if="servers.length === 0">You aren't in any server yet.</span>
    </nav>

    <NuxtPage />
  </main>
</template>
