<script setup lang="ts">
const { user, clear } = useUserSession();

async function signOut() {
  await clear();
  await navigateTo("/login");
}
</script>

<template>
  <div class="console">
    <header>
      <NuxtLink to="/">Cloud console</NuxtLink>
      <p v-if="user">
        Signed in as <strong>{{ user.name }}</strong>
        <button type="button" @click="signOut()">Sign out</button>
      </p>
    </header>
    <main>
      <NuxtPage />
    </main>
  </div>
</template>

<style>
.console {
  font-family: system-ui, sans-serif;
  max-width: 60rem;
  margin: 1.5rem auto;
  padding: 0 1rem;
}

.console header {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  border-bottom: 1px solid #ccc;
}

.console section {
  border-top: 1px solid #ccc;
  margin-top: 1rem;
}

.console .choice {
  display: block;
}

.console .muted {
  color: #666;
}
</style>
