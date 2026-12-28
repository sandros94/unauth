<script setup lang="ts">
import type { FetchResult } from "#app/composables/fetch";
import { catalog } from "#unauth/catalog";

const props = defineProps<{
  server: string;
  account: string;
  place: string;
  access: NonNullable<FetchResult<"/api/rooms", "get">["access"]>;
}>();
const { can } = useAuthz(() => props.access);
const target = { place: props.place };
const query = { server: props.server };
const { data, error } = await useChatFetch("/api/moderation", {
  key: JSON.stringify(["moderation", props.account, props.server]),
  query,
  access: () => MODERATION.some((permission) => can(permission, target) === true),
});
const busy = ref(false);
const failure = ref("");
const member = ref("");
const seconds = ref(30);
const role = ref("helpers");
const edit = ref("helpers");
const permissions = ref<string[]>([]);
const overwrite = reactive({ target: "", subject: "", value: "message:send", kind: "exclude" });
const rules = computed(
  () => data.value?.targets.find((entry) => entry.id === overwrite.target)?.rules,
);

watchEffect(() => {
  permissions.value = [
    ...(data.value?.groups.find((group) => group.role === edit.value)?.permissions ?? []),
  ];
});

async function change(action: string) {
  if (
    action === "kick" &&
    !window.confirm(
      `Remove ${member.value} from ${props.server}? They cannot rejoin until the playground restarts.`,
    )
  )
    return;
  busy.value = true;
  failure.value = "";

  try {
    const body =
      action === "overwrite"
        ? { action, ...overwrite }
        : action === "edit"
          ? { action, role: edit.value, permissions: permissions.value }
          : { action, member: member.value, role: role.value, seconds: seconds.value };
    await $fetch("/api/moderation", { method: "POST", query, body });
    window.location.reload();
  } catch {
    busy.value = false;
    failure.value =
      "Couldn't confirm the change. Check the fields and refresh access before trying again.";
  }
}
</script>

<template>
  <h2>Moderation</h2>
  <p v-if="error || !data" role="alert">Can't load moderation. Refresh access and data.</p>
  <fieldset v-else :disabled="busy">
    <p v-if="busy" role="status">Saving…</p>
    <p v-if="failure" role="alert">{{ failure }}</p>
    <section
      v-if="
        can('member:kick', target) || can('member:timeout', target) || can('role:manage', target)
      "
    >
      <h3>Members</h3>
      <p>You can’t change your own membership or the administrator’s.</p>
      <label
        >Member
        <select v-model="member" name="member">
          <option value="" disabled>Choose a member</option>
          <option
            v-for="person in data.members"
            :key="person.id"
            :disabled="person.id === account || person.protected"
            :value="person.id"
          >
            {{ person.id }} {{ person.roles?.join(", ") }}
            {{
              person.until ? `· timeout ends ${new Date(person.until * 1000).toISOString()}` : ""
            }}
          </option>
        </select></label
      >
      <form v-if="can('member:timeout', target)" class="row" @submit.prevent="change('timeout')">
        <label
          >Timeout in seconds (0 to clear)
          <input v-model.number="seconds" type="number" name="seconds" required min="0" max="3600"
        /></label>
        <button :disabled="!member">Set timeout</button>
      </form>
      <div v-if="can('role:manage', target)" class="row">
        <label
          >Role
          <select v-model="role" name="role">
            <option
              v-for="group in data.groups.filter(
                (entry) => !['admins', 'everyone'].includes(entry.role),
              )"
              :key="group.role"
            >
              {{ group.role }}
            </option>
          </select></label
        >
        <button :disabled="!member" @click="change('add')">Add role</button>
        <button :disabled="!member" @click="change('remove')">Remove role</button>
      </div>
      <button v-if="can('member:kick', target)" :disabled="!member" @click="change('kick')">
        Kick member
      </button>
    </section>
    <form v-if="can('role:manage', target)" @submit.prevent="change('edit')">
      <h3>Create or edit a role</h3>
      <label
        >Role name
        <input v-model="edit" name="edit" required pattern="[a-z][a-z0-9\-]{0,23}" list="roles"
      /></label>
      <datalist id="roles">
        <option
          v-for="group in data.groups.filter((entry) => entry.permissions)"
          :key="group.role"
          :value="group.role"
        />
      </datalist>
      <p>
        Choose an editable role or type a new lowercase name. Changes apply to everyone holding this
        role.
      </p>
      <div class="row">
        <label v-for="permission in catalog.permissions" :key="permission"
          ><input v-model="permissions" type="checkbox" name="permissions" :value="permission" />
          {{ permission }}</label
        >
      </div>
      <button>Save role</button>
    </form>
    <form v-if="can('channel:manage', target)" @submit.prevent="change('overwrite')">
      <h3>Room overwrites</h3>
      <label
        >Category, channel or thread
        <select v-model="overwrite.target" name="target" required>
          <option disabled value="">Choose a place</option>
          <option v-for="entry in data.targets" :key="entry.id">{{ entry.id }}</option>
        </select></label
      >
      <ul v-if="rules?.length">
        <li v-for="rule in rules" :key="`${rule.subject}:${rule.value}`">
          {{ rule.subject }} · {{ rule.kind }} {{ rule.value }}
        </li>
      </ul>
      <p v-else-if="overwrite.target">No overwrites here. Parent rules still apply.</p>
      <div class="row">
        <label
          >Who
          <select v-model="overwrite.subject" name="subject" required>
            <option value="" disabled>Choose a role or member</option>
            <option v-for="group in data.groups" :key="group.subject" :value="group.subject">
              Role: {{ group.role }}
            </option>
            <option v-for="person in data.members" :key="person.id">{{ person.id }}</option>
          </select></label
        >
        <label
          >Permission
          <select v-model="overwrite.value" name="permission">
            <option v-for="value in CHAT" :key="value">{{ value }}</option>
          </select></label
        >
        <label
          >Effect
          <select v-model="overwrite.kind" name="effect">
            <option v-for="kind in [...OVERWRITES, 'remove']" :key="kind">{{ kind }}</option>
          </select></label
        >
      </div>
      <p>
        Assign grants access. Exclude cuts off the selected source. Deny blocks all sources. Remove
        clears this overwrite.
      </p>
      <button>Apply overwrite</button>
    </form>
  </fieldset>
</template>
