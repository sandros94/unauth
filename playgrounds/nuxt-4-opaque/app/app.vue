<script setup lang="ts">
const { user, loggedIn, clear } = useUserSession();
const { can } = await usePermissions([{ permission: "user:list" }]);

async function signOut() {
  await clear();
  await navigateTo("/");
}
</script>

<template>
  <div style="font-family: system-ui; max-width: 40rem; margin: 2rem auto">
    <header>
      <nav style="display: flex; gap: 1rem; align-items: center">
        <NuxtLink to="/">Posts</NuxtLink>
        <template v-if="loggedIn && user">
          <template v-if="can({ permission: 'user:list' })">
            <NuxtLink to="/users">Users</NuxtLink>
            <NuxtLink to="/roles">Roles</NuxtLink>
          </template>
          <NuxtLink to="/account">{{ user.name ?? user.id }}</NuxtLink>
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
