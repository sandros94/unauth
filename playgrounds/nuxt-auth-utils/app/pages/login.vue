<script setup lang="ts">
const { fetch: fetchSession } = useUserSession();
const { refresh: refreshPermissions } = usePermissions();

const name = ref("");
const password = ref("");
const pending = ref(false);
const error = ref<string>();
async function signIn() {
  pending.value = true;
  error.value = undefined;

  try {
    await $fetch("/auth/login", {
      method: "POST",
      body: { name: name.value, password: password.value },
    });
    await refreshPermissions();
    await fetchSession();
    await navigateTo("/");
  } catch (failure) {
    error.value = toErrorMessage(failure);
  } finally {
    pending.value = false;
  }
}
</script>

<template>
  <div>
    <h1>Sign in</h1>
    <p>
      Sign in as one of the seeded people:
      {{ people.map((person) => `${person.name} (${person.role})`).join(", ") }}. Every password is
      <code>pw</code>.
    </p>
    <form @submit.prevent="signIn()">
      <p>
        <label>
          Name
          <input v-model="name" name="name" autocomplete="username" spellcheck="false" required />
        </label>
      </p>
      <p>
        <label>
          Password
          <input
            v-model="password"
            name="password"
            type="password"
            autocomplete="current-password"
            required
          />
        </label>
      </p>
      <p v-if="error" role="alert">{{ error }}</p>
      <button type="submit" :disabled="pending">Sign in</button>
    </form>
  </div>
</template>
