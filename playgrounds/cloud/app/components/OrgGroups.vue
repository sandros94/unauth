<script setup lang="ts">
import type { Resource } from "#shared/types/cloud";

const { org } = defineProps<{ org: Resource }>();

const { can } = usePermissions();
const { data: groups, refresh } = useAuthFetch(() => `/api/orgs/${org.id}/groups`, {
  enabled: () => can({ permission: "access:manage", place: org.place }),
  default: () => [],
});

const membership = reactive({ group: "", member: "" });
const error = ref<string>();
async function changeMember(method: "POST" | "DELETE", group: string, member: string) {
  const path = `/api/groups/${encodeURIComponent(group)}/members`;
  error.value = undefined;
  try {
    await (method === "POST"
      ? $fetch(path, { method, body: { member } })
      : $fetch(`${path}/${encodeURIComponent(member)}`, { method }));
  } catch (failure) {
    error.value = toErrorMessage(failure);
    return;
  }

  membership.member = "";
  await refresh();
}
</script>

<template>
  <section>
    <h2>Groups</h2>
    <ul>
      <li v-for="group in groups" :key="group.id">
        <strong>{{ group.name }}</strong> <code>{{ group.id }}</code>
        <ul>
          <li v-for="member in group.members" :key="member">
            <code>{{ member }}</code>
            <button type="button" @click="changeMember('DELETE', group.id, member)">Remove</button>
          </li>
        </ul>
      </li>
    </ul>
    <form @submit.prevent="changeMember('POST', membership.group, membership.member)">
      <label>
        Group
        <select v-model="membership.group" name="group" required>
          <option v-for="group in groups" :key="group.id" :value="group.id">
            {{ group.name }}
          </option>
        </select>
      </label>
      <label>
        Person
        <input
          v-model="membership.member"
          name="member"
          placeholder="user:carl…"
          autocomplete="off"
          required
        />
      </label>
      <button type="submit">Add to group</button>
    </form>
    <p v-if="error" role="alert">{{ error }}</p>
  </section>
</template>
