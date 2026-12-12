<script setup lang="ts">
const { loggedIn } = useUserSession();

const name = ref("");
const password = ref("");
const signingIn = ref(false);
const failure = ref<string>();
async function signIn() {
  failure.value = undefined;
  signingIn.value = true;
  try {
    await $fetch("/auth/login", {
      method: "POST",
      body: { name: name.value, password: password.value },
    });
  } catch (error) {
    failure.value = toFailureMessage(error);
    signingIn.value = false;
    return;
  }

  await navigateTo("/", { external: true });
}
</script>

<template>
  <p v-if="loggedIn">Pick a server to start chatting.</p>

  <section v-else>
    <h2>Sign in</h2>
    <form style="display: flex; gap: 0.5rem; flex-wrap: wrap" @submit.prevent="signIn">
      <label>
        Name
        <input
          v-model="name"
          name="name"
          autocomplete="username"
          spellcheck="false"
          placeholder="alice…"
          required
        />
      </label>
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
      <button type="submit" :disabled="signingIn">
        {{ signingIn ? "Signing in…" : "Sign in" }}
      </button>
    </form>
    <p v-if="failure" role="alert">{{ failure }}</p>

    <h3>People in this demo</h3>
    <p>Every password is <code>pw</code>.</p>
    <table>
      <tbody>
        <tr v-for="person in people" :key="person.id">
          <td>
            <button type="button" @click="name = person.id">{{ person.name }}</button>
          </td>
          <td>{{ person.about }}</td>
        </tr>
      </tbody>
    </table>
  </section>
</template>
