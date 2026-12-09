<script setup lang="ts">
definePageMeta({ middleware: "permission", permission: "role:manage" });

const { can, refresh: refreshPermissions } = await usePermissions([{ permission: "role:manage" }]);
const { data: roles, refresh } = await useAuthFetch("/api/roles", {
  enabled: () => can({ permission: "role:manage" }),
  default: () => [],
});

const editing = reactive({ name: "", entries: "" });
const error = ref<string>();
async function save() {
  const entries = editing.entries
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  error.value = undefined;
  try {
    await $fetch(`/api/roles/${encodeURIComponent(editing.name)}`, {
      method: "PUT",
      body: { entries },
    });
  } catch (failure) {
    error.value = toErrorMessage(failure);
    return;
  }

  await refresh();
  await refreshPermissions();
}
</script>

<template>
  <div>
    <p><NuxtLink to="/">All resources</NuxtLink></p>
    <h1>Custom roles</h1>
    <p>
      A custom role holds for everyone it is assigned to, at every place, from their next request.
    </p>
    <p v-if="roles.length === 0">No custom role yet. Create one below.</p>
    <ul v-else>
      <li v-for="role in roles" :key="role.name">
        <code>{{ role.name }}</code>: {{ role.entries.join(", ") }}
        <button
          type="button"
          @click="Object.assign(editing, { name: role.name, entries: role.entries.join(', ') })"
        >
          Edit
        </button>
      </li>
    </ul>
    <form @submit.prevent="save()">
      <h2>Create or edit a role</h2>
      <label>
        Name
        <input
          v-model="editing.name"
          name="name"
          placeholder="release-manager…"
          autocomplete="off"
          required
        />
      </label>
      <label>
        Entries
        <input
          v-model="editing.entries"
          name="entries"
          placeholder="deployer, bucket:read…"
          autocomplete="off"
          size="40"
        />
      </label>
      <button type="submit">Save role</button>
    </form>
    <p v-if="error" role="alert">{{ error }}</p>
  </div>
</template>
