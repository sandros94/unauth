<script setup lang="ts">
definePageMeta({ middleware: "permission", permission: "user:list" });

const { can } = await usePermissions([{ permission: "user:list" }, { permission: "user:manage" }]);

const { data: roles, refresh } = await useApiFetch("/roles", {
  enabled: () => can({ permission: "user:list" }),
  transform: (listed) => listed.roles,
  default: () => [],
});

const name = ref("");
const entries = ref("");
const saving = ref(false);
const error = ref<string>();
function edit(role: { name: string; entries: readonly string[] }) {
  name.value = role.name;
  entries.value = role.entries.join(", ");
}

async function save() {
  saving.value = true;
  error.value = undefined;

  try {
    await $fetch(`/api/roles/${encodeURIComponent(name.value)}`, {
      method: "PUT",
      body: {
        entries: entries.value
          .split(",")
          .map((entry) => entry.trim())
          .filter(Boolean),
      },
    });
    name.value = "";
    entries.value = "";
    await refresh();
  } catch (failure) {
    error.value = toErrorMessage(failure);
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <div>
    <h1>Roles</h1>
    <p>Beside the preset roles reader, author, editor and admin.</p>
    <ul v-if="roles.length">
      <li v-for="role in roles" :key="role.name">
        <strong>{{ role.name }}</strong>: {{ role.entries.join(", ") }}
        <button v-if="can({ permission: 'user:manage' })" type="button" @click="edit(role)">
          Edit
        </button>
      </li>
    </ul>
    <p v-else>No roles of your own yet.</p>
    <form v-if="can({ permission: 'user:manage' })" @submit.prevent="save()">
      <h2>Save a role</h2>
      <p>
        <label>
          Name
          <input
            v-model="name"
            name="name"
            placeholder="moderator…"
            autocomplete="off"
            spellcheck="false"
            required
          />
        </label>
      </p>
      <p>
        <label>
          Permissions and roles it includes
          <input
            v-model="entries"
            name="entries"
            placeholder="author, post:publish…"
            autocomplete="off"
            spellcheck="false"
          />
        </label>
      </p>
      <p v-if="error" role="alert">{{ error }}</p>
      <button type="submit" :disabled="saving">{{ saving ? "Saving…" : "Save role" }}</button>
    </form>
  </div>
</template>
