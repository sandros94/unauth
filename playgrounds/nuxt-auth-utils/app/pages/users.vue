<script setup lang="ts">
definePageMeta({ middleware: "permission", permission: "user:list" });

const { user, fetch: fetchSession } = useUserSession();
const { can, refresh: refreshPermissions } = await usePermissions([
  { permission: "user:list" },
  { permission: "user:manage" },
]);

const { data, refresh } = await useAuthFetch("/api/users", {
  enabled: () => can({ permission: "user:list" }),
  default: () => ({ users: [], roles: [] }),
});

const error = ref<string>();
async function setRole(id: string, role: string) {
  error.value = undefined;

  try {
    await $fetch(`/api/users/${id}/role`, { method: "PUT", body: { role } });

    if (id === user.value?.id) {
      await Promise.all([refreshPermissions(), fetchSession()]);

      if (!can({ permission: "user:list" })) {
        await navigateTo("/");
        return;
      }
    }

    await refresh();
  } catch (failure) {
    error.value = toErrorMessage(failure);
  }
}
</script>

<template>
  <div>
    <h1>Users</h1>
    <p v-if="error" role="alert">{{ error }}</p>
    <ul>
      <li v-for="member in data.users" :key="member.id">
        {{ member.name }}
        <select
          v-if="can({ permission: 'user:manage' })"
          :value="member.roles[0] ?? ''"
          :aria-label="`Role of ${member.name}`"
          @change="setRole(member.id, ($event.target as HTMLSelectElement).value)"
        >
          <option value="" disabled>No role</option>
          <option v-for="role in data.roles" :key="role" :value="role">{{ role }}</option>
        </select>
        <template v-else>: {{ member.roles.join(", ") || "no role" }}</template>
      </li>
    </ul>
  </div>
</template>
