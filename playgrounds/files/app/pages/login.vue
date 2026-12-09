<script setup lang="ts">
const { refresh } = useUserSession();

const name = ref(people[0]?.name ?? "");
const password = ref("pw");
const error = ref<string>();

async function signIn() {
  error.value = undefined;
  try {
    await $fetch("/auth/login", {
      method: "POST",
      body: { name: name.value, password: password.value },
    });
  } catch (failure) {
    error.value = toErrorMessage(failure);
    return;
  }

  await refresh();
  await navigateTo("/");
}
</script>

<template>
  <form @submit.prevent="signIn()">
    <h1>Sign in</h1>
    <fieldset>
      <legend>Sign in as one of the seeded people</legend>
      <label v-for="person in people" :key="person.name" class="choice">
        <input v-model="name" type="radio" name="name" :value="person.name" />
        <strong>{{ person.name }}</strong>, {{ person.about }}
      </label>
    </fieldset>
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
      Every password is <code>pw</code>.
    </p>
    <button type="submit">Sign in</button>
    <p v-if="error" role="alert">{{ error }}</p>
  </form>
</template>
