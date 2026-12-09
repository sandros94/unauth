<script setup lang="ts">
definePageMeta({ middleware: "signed-in" });

const { refresh: refreshSession } = useUserSession();
const [{ data: me, refresh }, { data: sessions }] = await Promise.all([
  useApiFetch("/me"),
  useApiFetch("/me/sessions"),
]);

const error = ref<string>();
async function unlink(provider: string, subject: string) {
  error.value = undefined;

  try {
    await $fetch(
      `/api/me/identities/${encodeURIComponent(provider)}/${encodeURIComponent(subject)}`,
      { method: "DELETE" },
    );
    await refresh();
  } catch (failure) {
    error.value = toErrorMessage(failure);
  }
}

async function deleteAccount() {
  if (!confirm("Delete your account? Your posts stay, and this can't be undone.")) return;

  error.value = undefined;

  try {
    await $fetch("/api/me", { method: "DELETE" });
    await refreshSession();
    await navigateTo("/");
  } catch (failure) {
    error.value = toErrorMessage(failure);
  }
}
</script>

<template>
  <div v-if="me">
    <h1>{{ me.name ?? me.id }}</h1>
    <p>
      Role: {{ me.roles.join(", ") || "none" }}. Member since
      <NuxtTime :datetime="me.memberSince" date-style="medium" />.
    </p>
    <p v-if="error" role="alert">{{ error }}</p>
    <h2>Sign-in methods</h2>
    <ul>
      <li v-for="identity in me.identities" :key="`${identity.provider}:${identity.subject}`">
        {{ identity.provider }}: {{ identity.name ?? identity.subject }}
        <button
          v-if="me.identities.length > 1"
          type="button"
          @click="unlink(identity.provider, identity.subject)"
        >
          Unlink
        </button>
      </li>
    </ul>
    <form action="/auth/github" method="post">
      <button type="submit">Link GitHub</button>
    </form>
    <h2>Signed-in devices</h2>
    <ul v-if="sessions">
      <li v-for="session in sessions.sessions" :key="session.id">
        Signed in <NuxtTime :datetime="session.createdAt" date-style="medium" time-style="short" />,
        last active <NuxtTime :datetime="session.updatedAt" relative />
        <strong v-if="session.id === sessions.current">(this device)</strong>
      </li>
    </ul>
    <h2>Delete account</h2>
    <button type="button" @click="deleteAccount()">Delete my account</button>
  </div>
</template>
