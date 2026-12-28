<script setup lang="ts">
useHead({ title: "Switchboard · Chat playground", htmlAttrs: { lang: "en" } });
const { user, signedIn, error, clear } = await useAuthSession();
const name = ref("bob");
const password = ref("");
const busy = ref(false);
const failure = ref("");

async function changeAccount() {
  busy.value = true;
  failure.value = "";

  try {
    if (signedIn.value) await $fetch("/api/_unauth/logout", { method: "POST" });
    else
      await $fetch("/api/login", {
        method: "POST",
        body: { name: name.value, password: password.value },
      });
    clear();
    window.location.replace("/");
  } catch {
    busy.value = false;
    failure.value = signedIn.value
      ? "Couldn't confirm sign-out. Reload and try again."
      : "Couldn't sign in. Use the demo password or reload to check your session.";
  }
}
</script>

<template>
  <a class="skip" href="#content">Skip to chat</a>
  <header>
    <h1><a href="/">Switchboard</a></h1>
    <template v-if="signedIn">
      <strong>@{{ user?.id }}</strong>
      <button :disabled="busy" @click="changeAccount">
        {{ busy ? "Signing out…" : "Sign out" }}
      </button>
    </template>
  </header>
  <p v-if="failure" role="alert">{{ failure }}</p>
  <p v-if="error" role="alert">Couldn't check your session. <a href="/">Retry</a></p>
  <ChatDesk v-else-if="user" :account="user.id" />
  <main v-else-if="signedIn === false" id="content" class="login">
    <p class="eyebrow">Chat playground</p>
    <h2>Choose an account</h2>
    <p>Try bob for a member’s view, alice for moderation or dave for a moderator who can’t post.</p>
    <form method="post" @submit.prevent="changeAccount">
      <label
        >Account
        <select v-model="name" name="name" autocomplete="username">
          <option v-for="person in PEOPLE" :key="person">{{ person }}</option>
        </select></label
      >
      <label
        >Demo password: <code>pw</code>
        <input
          v-model="password"
          type="password"
          name="password"
          autocomplete="current-password"
          required
          maxlength="128"
      /></label>
      <button :disabled="busy">{{ busy ? "Signing in…" : "Sign in" }}</button>
    </form>
  </main>
  <p v-else role="status">Checking session…</p>
</template>

<style src="./chat.css"></style>
