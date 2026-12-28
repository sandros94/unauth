<script setup lang="ts">
useHead({ title: "The blog", htmlAttrs: { lang: "en" } });
const { user, clear } = useUserSession();
const name = ref("");
const password = ref("");
const pending = ref(false);
const error = ref("");

async function signIn() {
  pending.value = true;
  error.value = "";

  try {
    await $fetch("/auth/login", {
      method: "POST",
      body: { name: name.value, password: password.value },
    });
    await navigateTo("/", { external: true });
  } catch {
    error.value = "Couldn't sign in. Check your name and password and try again.";
    pending.value = false;
  } finally {
    password.value = "";
  }
}

async function signOut() {
  pending.value = true;
  error.value = "";

  try {
    await clear();
    clearNuxtData();
  } catch {
    error.value = "Couldn't confirm sign-out. Reload and try again.";
  } finally {
    pending.value = false;
  }
}
</script>

<template>
  <main>
    <h1>The blog</h1>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="user">
      <button type="button" :disabled="pending" @click="signOut">
        {{ pending ? "Signing out…" : "Sign out" }}
      </button>
      <BlogBoard :name="user.name" />
    </template>
    <form v-else @submit.prevent="signIn">
      <p>Sign in as admin, erin, alex or rose. The demo password is <code>pw</code>.</p>
      <label
        >Name <input v-model="name" name="name" autocomplete="username" spellcheck="false" required
      /></label>
      <label
        >Password
        <input
          v-model="password"
          name="password"
          type="password"
          autocomplete="current-password"
          required
      /></label>
      <button type="submit" :disabled="pending">{{ pending ? "Signing in…" : "Sign in" }}</button>
    </form>
  </main>
</template>

<style>
main {
  max-width: 42rem;
  margin: 2rem auto;
  padding: 0 1rem;
  font:
    1rem/1.6 system-ui,
    sans-serif;
  overflow-wrap: anywhere;
}
form,
li {
  margin-block: 1rem;
}
input,
button,
select {
  font: inherit;
  margin: 0.25rem;
  max-width: 100%;
}
label {
  display: block;
}
</style>
