<script setup lang="ts">
const props = defineProps<{ userId: string }>();
const emit = defineEmits<{ changed: [] }>();
const directory = ref<Awaited<ReturnType<typeof loadDirectory>>>();
const busy = ref(false);
const notice = ref("");
const name = ref("");
const entries = ref("");

async function loadDirectory(after?: string) {
  const [accounts, roles] = await Promise.all([
    $fetch("/api/users", { query: { after }, retry: false }),
    $fetch("/api/roles", { retry: false }),
  ]);
  return { ...accounts, ...roles };
}

async function openDirectory(after?: string) {
  busy.value = true;
  notice.value = "Loading users and roles…";
  try {
    directory.value = await loadDirectory(after);
    notice.value = "";
  } catch {
    directory.value = undefined;
    notice.value = "Couldn't list users and roles. Refresh the blog to check your access.";
  } finally {
    busy.value = false;
  }
}

async function assign(id: string, event: Event) {
  const role = (event.target as HTMLSelectElement).value;
  const member = directory.value?.users.find((user) => user.id === id);
  if (!member) return;

  busy.value = true;
  notice.value = "Changing role…";
  try {
    await $fetch(`/api/users/${id}/role`, { method: "PUT", body: { role } });
    member.role = role;
    notice.value = `Changed ${member.name}'s role to ${role}.`;
    if (id === props.userId) emit("changed");
  } catch {
    directory.value = undefined;
    notice.value = "Couldn't confirm the role change. Reload users and roles before retrying.";
  } finally {
    busy.value = false;
  }
}

function editRole(role: NonNullable<typeof directory.value>["roles"][number]) {
  name.value = role.name;
  entries.value = role.entries.join(", ");
}

async function saveRole() {
  busy.value = true;
  notice.value = "Saving role…";
  try {
    await $fetch(`/api/roles/${encodeURIComponent(name.value)}`, {
      method: "PUT",
      body: {
        entries: entries.value.trim() ? entries.value.split(",").map((entry) => entry.trim()) : [],
      },
    });
    emit("changed");
  } catch {
    notice.value =
      "Couldn't save this role. Check the name, entries and role limits. A role can't refer back to itself.";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <section>
    <h3>Users and roles</h3>
    <button type="button" :disabled="busy" @click="openDirectory()">
      {{ directory ? "Reload users and roles" : "List users and roles" }}
    </button>
    <p role="status">{{ notice }}</p>
    <template v-if="directory">
      <p v-if="directory.canManage">
        Changing a role takes effect on the next request. Keep at least one administrator.
      </p>
      <ul>
        <li v-for="user in directory.users" :key="user.id">
          {{ user.name }} ({{ user.id === userId ? "you" : user.id }})
          <label v-if="directory.canManage && directory.options">
            Role
            <select
              :value="user.role"
              :name="`role-${user.id}`"
              :aria-label="`Role for ${user.name}`"
              :disabled="busy"
              @change="assign(user.id, $event)"
            >
              <option v-for="preset in directory.options.presets" :key="preset">
                {{ preset }}
              </option>
              <option v-for="role in directory.roles" :key="role.name">{{ role.name }}</option>
            </select>
          </label>
          <span v-else>{{ user.role }}</span>
        </li>
      </ul>
      <p v-if="!directory.users.length">No more users. Reload to return to the first page.</p>
      <button
        v-if="directory.users.length === 20"
        type="button"
        :disabled="busy"
        @click="openDirectory(directory.users.at(-1)?.id)"
      >
        Next users
      </button>
      <h4>Custom roles</h4>
      <p v-if="!directory.roles.length">No custom roles yet.</p>
      <ul v-else>
        <li v-for="role in directory.roles" :key="role.name">
          {{ role.name }}: {{ role.entries.join(", ") || "no permissions" }}
          <button
            v-if="directory.canManage && directory.options"
            type="button"
            :disabled="busy"
            @click="editRole(role)"
          >
            Edit
          </button>
        </li>
      </ul>
      <form v-if="directory.canManage && directory.options" @submit.prevent="saveRole">
        <fieldset :disabled="busy">
          <legend>Create or replace a custom role</legend>
          <label
            >Name
            <input
              v-model="name"
              name="name"
              required
              maxlength="32"
              pattern="[a-z][a-z0-9\-]{0,31}"
              autocomplete="off"
          /></label>
          <p>
            Start with a lowercase letter. Use lowercase letters, digits and hyphens. Preset names
            are reserved.
          </p>
          <p>
            {{ directory.roles.length }} of {{ directory.options.maxRoles }} custom roles. Editing a
            role changes access for everyone who uses it, including through other roles.
          </p>
          <label>
            Entries, separated by commas
            <input
              v-model="entries"
              name="entries"
              autocomplete="off"
              spellcheck="false"
              placeholder="post:*, -post:publish"
            />
          </label>
          <p>
            Use up to {{ directory.options.maxEntries }} distinct entries. Leave blank for no
            access.
          </p>
          <ul>
            <li>Permissions: {{ directory.options.permissions.join(", ") }}</li>
            <li>Roles: {{ directory.options.presets.join(", ") }} or a custom role listed above</li>
            <li>
              Wildcards: <code>post:*</code> includes all post actions. <code>*</code> includes
              every permission.
            </li>
            <li>
              Prefix an entry with <code>-</code> to subtract it. For example,
              <code>editor, -post:publish</code> lets someone read and draft but not publish.
            </li>
          </ul>
          <button>Save role</button>
        </fieldset>
      </form>
    </template>
  </section>
</template>

<style scoped>
fieldset label {
  display: block;
}
</style>
