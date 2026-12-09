<script setup lang="ts">
import type { ServerView } from "#shared/types/chat";
import type { Permission } from "#unauth/types";

definePageMeta({ middleware: "permission", permission: MODERATION_PERMISSIONS });

const props = defineProps<{ server: ServerView }>();

const { user, refresh: refreshSession } = useUserSession();
const { can } = await usePermissions(() =>
  MODERATION_PERMISSIONS.map((permission) => ({ permission, place: props.server.place })),
);
function allows(permission: Permission) {
  return can({ permission, place: props.server.place });
}

const { data: panel, refresh } = await useAuthFetch(
  () => `/api/servers/${props.server.id}/members`,
  { enabled: () => MODERATION_PERMISSIONS.some(allows) },
);
type Member = NonNullable<typeof panel.value>["members"][number];
type Role = NonNullable<typeof panel.value>["roles"][number];
const assignable = computed(() => panel.value?.roles.filter(({ id }) => id !== "everyone") ?? []);

const status = ref<string>();
async function attempt(action: () => Promise<string>) {
  status.value = undefined;
  try {
    status.value = await action();
  } catch (error) {
    status.value = toFailureMessage(error);
  }
}

async function refreshOwnView(refreshed: boolean) {
  if (refreshed)
    await Promise.all([refreshSession(), refreshNuxtData(`server:${props.server.id}`)]);
}

async function kick(member: Member) {
  if (!confirm(`Kick ${member.name} from ${props.server.name}? Their roles here are lost.`)) return;
  await attempt(async () => {
    await $fetch(`/api/servers/${props.server.id}/members/${member.id}`, { method: "DELETE" });
    await refresh();
    return `${member.name} was kicked.`;
  });
}

const durations = [
  { seconds: 60, label: "60 seconds" },
  { seconds: 300, label: "5 minutes" },
  { seconds: 3600, label: "1 hour" },
  { seconds: 86_400, label: "1 day" },
  { seconds: 604_800, label: "1 week" },
];
const duration = ref(60);
async function timeOut(member: Member) {
  await attempt(async () => {
    const { expiresAt } = await $fetch(
      `/api/servers/${props.server.id}/members/${member.id}/timeout`,
      { method: "PUT", body: { seconds: duration.value } },
    );
    return `${member.name} is timed out until ${new Date(expiresAt * 1000).toLocaleTimeString()}.`;
  });
}

async function setRole(member: Member, role: Role, held: boolean) {
  await attempt(async () => {
    await $fetch(`/api/servers/${props.server.id}/members/${member.id}/roles/${role.id}`, {
      method: held ? "PUT" : "DELETE",
    });
    await refresh();
    return held ? `${member.name} now holds ${role.name}.` : `${member.name} left ${role.name}.`;
  });
}

const roleForm = reactive({ id: "", name: "", entries: "" });
function editRole(role: Role) {
  roleForm.id = role.id;
  roleForm.name = role.name;
  roleForm.entries = role.entries?.join(", ") ?? "";
}
async function saveRole() {
  await attempt(async () => {
    const { refreshed } = await $fetch(`/api/servers/${props.server.id}/roles/${roleForm.id}`, {
      method: "PUT",
      body: {
        name: roleForm.name,
        entries: roleForm.entries
          .split(",")
          .map((entry) => entry.trim())
          .filter(Boolean),
      },
    });
    await Promise.all([refresh(), refreshOwnView(refreshed)]);
    return `${roleForm.name || roleForm.id} was saved.`;
  });
}

const overwrite = reactive<{
  target: { channel: string } | { category: string } | undefined;
  subject: { role: string } | { member: string } | undefined;
  kind: (typeof OVERWRITE_KINDS)[number];
  permission: (typeof OVERWRITE_PERMISSIONS)[number];
}>({ target: undefined, subject: undefined, kind: "deny", permission: "message:send" });
async function changeOverwrite(method: "PUT" | "DELETE") {
  await attempt(async () => {
    const { refreshed } = await $fetch(`/api/servers/${props.server.id}/overwrites`, {
      method,
      body: {
        ...overwrite.target,
        ...overwrite.subject,
        kind: overwrite.kind,
        permission: overwrite.permission,
      },
    });
    await refreshOwnView(refreshed);
    return method === "PUT" ? "The overwrite was added." : "The overwrite was removed.";
  });
}
</script>

<template>
  <h2 style="font-size: 1.1rem">Moderation</h2>
  <p role="status" aria-live="polite">{{ status }}</p>

  <template v-if="panel">
    <p v-if="allows('member:timeout')">
      <label>
        Time-out length
        <select v-model="duration" name="duration">
          <option v-for="option in durations" :key="option.seconds" :value="option.seconds">
            {{ option.label }}
          </option>
        </select>
      </label>
    </p>

    <table style="border-collapse: collapse">
      <tbody>
        <tr v-for="member in panel.members" :key="member.id">
          <td style="padding-right: 1rem">{{ member.name }}</td>
          <td v-if="member.id === user?.id" style="padding-right: 1rem">
            {{ member.roles.join(", ") || "everyone" }} (you)
          </td>
          <td v-else-if="allows('role:manage')" style="padding-right: 1rem">
            <label v-for="role in assignable" :key="role.id" style="margin-right: 0.5rem">
              <input
                type="checkbox"
                :checked="member.roles.includes(role.id)"
                @change="setRole(member, role, ($event.target as HTMLInputElement).checked)"
              />
              {{ role.name }}
            </label>
          </td>
          <td v-else style="padding-right: 1rem">{{ member.roles.join(", ") || "everyone" }}</td>
          <td v-if="member.id !== user?.id">
            <button v-if="allows('member:timeout')" type="button" @click="timeOut(member)">
              Time out
            </button>
            <button v-if="allows('member:kick')" type="button" @click="kick(member)">Kick</button>
          </td>
        </tr>
      </tbody>
    </table>

    <template v-if="allows('role:manage')">
      <h3 style="font-size: 1rem">Roles</h3>
      <ul>
        <li v-for="role in panel.roles" :key="role.id">
          {{ role.name }}:
          <template v-if="role.entries">
            {{ role.entries.join(", ") }}
            <button type="button" @click="editRole(role)">Edit</button>
          </template>
          <template v-else>{{ role.assigns ?? "nothing" }}</template>
        </li>
      </ul>
      <form style="display: flex; gap: 0.5rem; flex-wrap: wrap" @submit.prevent="saveRole">
        <label>
          Id
          <input
            v-model="roleForm.id"
            name="role"
            autocomplete="off"
            spellcheck="false"
            placeholder="helpers…"
            required
          />
        </label>
        <label>
          Name
          <input v-model="roleForm.name" name="name" autocomplete="off" placeholder="Helpers…" />
        </label>
        <label style="flex: 1">
          Permissions
          <input
            v-model="roleForm.entries"
            name="entries"
            autocomplete="off"
            spellcheck="false"
            placeholder="member:timeout, member:kick…"
          />
        </label>
        <button type="submit">Save role</button>
      </form>
    </template>

    <template v-if="allows('channel:manage')">
      <h3 style="font-size: 1rem">Overwrites</h3>
      <form
        style="display: flex; gap: 0.5rem; flex-wrap: wrap"
        @submit.prevent="changeOverwrite('PUT')"
      >
        <select v-model="overwrite.target" aria-label="Where" required>
          <option
            v-for="category in server.categories"
            :key="category.id"
            :value="{ category: category.id }"
          >
            {{ category.name }}
          </option>
          <option
            v-for="channel in server.channels"
            :key="channel.id"
            :value="{ channel: channel.id }"
          >
            #{{ channel.name }}
          </option>
        </select>
        <select v-model="overwrite.subject" aria-label="About" required>
          <option v-for="role in panel.roles" :key="role.id" :value="{ role: role.id }">
            {{ role.name }}
          </option>
          <option v-for="member in panel.members" :key="member.id" :value="{ member: member.id }">
            {{ member.name }}
          </option>
        </select>
        <select v-model="overwrite.kind" aria-label="Kind">
          <option v-for="kind in OVERWRITE_KINDS" :key="kind">{{ kind }}</option>
        </select>
        <select v-model="overwrite.permission" aria-label="Permission">
          <option v-for="permission in OVERWRITE_PERMISSIONS" :key="permission">
            {{ permission }}
          </option>
        </select>
        <button type="submit">Add overwrite</button>
        <button type="button" @click="changeOverwrite('DELETE')">Remove overwrite</button>
      </form>
    </template>
  </template>
</template>
