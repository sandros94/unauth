<script setup lang="ts">
definePageMeta({ middleware: "permission", permission: "member:manage" });

const { admin } = useOrgPlaces();
const { can } = await usePermissions(() =>
  admin.value ? [{ permission: "member:manage", place: admin.value }] : [],
);
const { data: teams, refresh } = await useAuthFetch("/api/teams", {
  enabled: () =>
    admin.value !== undefined && can({ permission: "member:manage", place: admin.value }),
  default: () => [],
});

const membership = reactive({ team: "", person: "" });
const teamError = ref<string>();
async function changeMember(method: "POST" | "DELETE", team: string, person: string) {
  const path = `/api/teams/${encodeURIComponent(team)}/members`;
  teamError.value = undefined;
  try {
    await (method === "POST"
      ? $fetch(path, { method, body: { person } })
      : $fetch(`${path}/${encodeURIComponent(person)}`, { method }));
  } catch (failure) {
    teamError.value = toErrorMessage(failure);
    return;
  }

  membership.person = "";
  await refresh();
}

const assignment = reactive({ person: "", role: "org-admin" as PlatformRole });
const roleNotice = ref<string>();
const roleError = ref<string>();
async function changeRole(method: "POST" | "DELETE") {
  const { person, role } = assignment;
  const path = `/api/people/${encodeURIComponent(person)}/roles`;
  roleNotice.value = undefined;
  roleError.value = undefined;
  try {
    await (method === "POST"
      ? $fetch(path, { method, body: { role } })
      : $fetch(`${path}/${role}`, { method }));
  } catch (failure) {
    roleError.value = toErrorMessage(failure);
    return;
  }

  roleNotice.value =
    method === "POST" ? `${person} is now ${role}.` : `${person} is no longer ${role}.`;
}
</script>

<template>
  <div>
    <h1>Members</h1>

    <section>
      <h2>Teams</h2>
      <ul>
        <li v-for="team in teams" :key="team.id">
          <strong>{{ team.name }}</strong>
          <ul>
            <li v-for="member in team.members" :key="member">
              {{ member }}
              <button type="button" @click="changeMember('DELETE', team.id, member)">
                Remove from {{ team.name }}
              </button>
            </li>
          </ul>
        </li>
      </ul>
      <form @submit.prevent="changeMember('POST', membership.team, membership.person)">
        <label>
          Team
          <select v-model="membership.team" name="team" required>
            <option v-for="team in teams" :key="team.id" :value="team.id">{{ team.name }}</option>
          </select>
        </label>
        <label>
          Person
          <input
            v-model="membership.person"
            name="person"
            placeholder="frank…"
            autocomplete="off"
            required
          />
        </label>
        <button type="submit">Add to team</button>
      </form>
      <p v-if="teamError" role="alert">{{ teamError }}</p>
    </section>

    <section>
      <h2>Platform roles</h2>
      <form @submit.prevent="changeRole('POST')">
        <label>
          Person
          <input
            v-model="assignment.person"
            name="person"
            placeholder="grace…"
            autocomplete="off"
            required
          />
        </label>
        <label>
          Role
          <select v-model="assignment.role" name="role">
            <option v-for="role in platformRoles" :key="role">{{ role }}</option>
          </select>
        </label>
        <button type="submit">Give role</button>
        <button type="button" @click="changeRole('DELETE')">Take role</button>
      </form>
      <p v-if="roleNotice" role="status">{{ roleNotice }}</p>
      <p v-if="roleError" role="alert">{{ roleError }}</p>
    </section>
  </div>
</template>
