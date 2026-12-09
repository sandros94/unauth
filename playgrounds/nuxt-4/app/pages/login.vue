<script setup lang="ts">
const { refresh } = useUserSession();

const username = ref("");
const password = ref("");
const pending = ref(false);
const error = ref<string>();
async function submit(event: Event) {
  const isRegister = event instanceof SubmitEvent && event.submitter?.id === "register";
  pending.value = true;
  error.value = undefined;

  try {
    await $fetch(isRegister ? "/auth/register" : "/auth/login", {
      method: "POST",
      body: { user: username.value, password: password.value },
    });
    await refresh();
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
    <form @submit.prevent="submit">
      <p>
        <label>
          Username
          <input
            v-model="username"
            name="user"
            autocomplete="username"
            spellcheck="false"
            required
          />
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
      <button id="register" type="submit" :disabled="pending">Create account</button>
    </form>
    <h2>Or sign in with</h2>
    <p><a href="/auth/github">GitHub</a></p>
    <form action="/auth/atproto" method="post">
      <label>
        Bluesky handle
        <input name="login" placeholder="alice.bsky.social…" autocomplete="username" required />
      </label>
      <button type="submit">Sign in with Bluesky</button>
    </form>
  </div>
</template>
