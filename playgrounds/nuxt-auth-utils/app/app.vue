<script setup lang="ts">
const { user, session, loggedIn, clear } = useUserSession();
const { can, refresh: refreshPermissions } = await usePermissions([{ permission: "user:list" }]);

async function signOut() {
  await clear();
  await refreshPermissions();
  await navigateTo("/");
}
</script>

<template>
  <div style="font-family: system-ui; max-width: 40rem; margin: 2rem auto">
    <header>
      <nav style="display: flex; gap: 1rem; align-items: center">
        <NuxtLink to="/">Posts</NuxtLink>
        <template v-if="loggedIn && user">
          <NuxtLink v-if="can({ permission: 'user:list' })" to="/users">Users</NuxtLink>
          <span>{{ user.name }} ({{ session?.roles?.join(", ") || "no role" }})</span>
          <button type="button" @click="signOut()">Sign out</button>
        </template>
        <NuxtLink v-else to="/login">Sign in</NuxtLink>
      </nav>
    </header>
    <main>
      <NuxtPage />
    </main>
  </div>
</template>
