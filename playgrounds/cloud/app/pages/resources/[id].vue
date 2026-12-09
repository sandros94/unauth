<script setup lang="ts">
import type { Permission } from "#unauth/types";

const route = useRoute();

const { data: resources, refresh: refreshResources } = await useResources();
const resource = computed(() => resources.value.find(({ id }) => id === route.params.id));
const destinations = computed(() => {
  const moved = resource.value;
  if (moved === undefined || !movableKinds.includes(moved.kind)) return [];
  const parent = moved.place.slice(0, moved.place.lastIndexOf("/"));

  return resources.value.filter(
    ({ kind, place }) =>
      containerKinds.includes(kind) &&
      place !== parent &&
      place !== moved.place &&
      !place.startsWith(`${moved.place}/`),
  );
});

const { can } = await usePermissions(() => {
  const shown = resource.value;
  if (shown === undefined) return [];

  return [
    { permission: "resource:read", place: shown.place },
    ...toActionQuestions([shown]),
    ...destinations.value.map(({ place }) => ({ permission: "resource:move" as const, place })),
  ];
});
const may = (permission: Permission) =>
  resource.value !== undefined && can({ permission, place: resource.value.place });

const secret = ref<string>();
const secretError = ref<string>();
async function revealSecret(id: string) {
  secretError.value = undefined;
  try {
    secret.value = (await $fetch(`/api/secrets/${id}/value`)).value;
  } catch (error) {
    secretError.value = toErrorMessage(error);
  }
}

const deleteError = ref<string>();
async function deleteProject(id: string, name: string) {
  if (!confirm(`Delete ${name} and everything in it? This can't be undone.`)) return;
  deleteError.value = undefined;
  try {
    await $fetch(`/api/projects/${id}`, { method: "DELETE" });
  } catch (error) {
    deleteError.value = toErrorMessage(error);
    return;
  }

  await navigateTo("/");
  await refreshResources();
}

const target = ref("");
const moveError = ref<string>();
async function move(id: string) {
  moveError.value = undefined;
  try {
    await $fetch(`/api/resources/${id}/move`, { method: "POST", body: { to: target.value } });
  } catch (error) {
    moveError.value = toErrorMessage(error);
    return;
  }

  target.value = "";
  await refreshResources();
}

const statementKinds = ["assign", "allow", "deny", "exclude"] as const;
const statement = reactive({
  kind: "assign" as (typeof statementKinds)[number],
  subject: "",
  value: "",
  endsIn: "" as number | "",
});
const accessNotice = ref<string>();
const accessError = ref<string>();
async function changeAccess(id: string, method: "POST" | "DELETE") {
  const { kind, subject, value, endsIn } = statement;
  const ends = method === "POST" && typeof endsIn === "number" ? { endsIn } : {};
  accessNotice.value = undefined;
  accessError.value = undefined;
  try {
    await $fetch(`/api/resources/${id}/statements`, {
      method,
      body: { kind, subject, value, ...ends },
    });
  } catch (error) {
    accessError.value = toErrorMessage(error);
    return;
  }

  accessNotice.value = method === "POST" ? "Statement placed." : "Statement removed.";
}
</script>

<template>
  <div>
    <p><NuxtLink to="/">All resources</NuxtLink></p>

    <template v-if="resource">
      <h1>{{ resource.name }}</h1>
      <p class="muted">{{ resource.kind }} at <code>{{ resource.place }}</code></p>

      <ResourceOperations
        v-if="resource.kind === 'project' || resource.kind === 'service'"
        :resource="resource"
      />
      <BucketObjects v-if="resource.kind === 'bucket'" :bucket="resource" />
      <OrgGroups v-if="resource.kind === 'org' && may('access:manage')" :org="resource" />

      <section v-if="resource.kind === 'secret'">
        <h2>Value</h2>
        <p v-if="secret !== undefined">
          <code>{{ secret }}</code>
        </p>
        <button v-else-if="may('secret:access')" type="button" @click="revealSecret(resource.id)">
          Reveal value
        </button>
        <p v-else>You may not read this secret.</p>
        <p v-if="secretError" role="alert">{{ secretError }}</p>
      </section>

      <section v-if="may('access:manage')">
        <h2>Access</h2>
        <p>
          Place a statement here, or remove one by naming it. Statements are never sent to the
          browser, so they aren't listed.
        </p>
        <form @submit.prevent="changeAccess(resource.id, 'POST')">
          <label>
            Kind
            <select v-model="statement.kind" name="kind">
              <option v-for="kind in statementKinds" :key="kind">{{ kind }}</option>
            </select>
          </label>
          <label>
            Subject
            <input
              v-model="statement.subject"
              name="subject"
              placeholder="user:gina or group:web-team…"
              autocomplete="off"
              required
            />
          </label>
          <label>
            Role or permission
            <input
              v-model="statement.value"
              name="value"
              placeholder="viewer or bucket:read…"
              autocomplete="off"
              required
            />
          </label>
          <label>
            Ends in (seconds)
            <input
              v-model.number="statement.endsIn"
              name="endsIn"
              type="number"
              min="1"
              placeholder="3…"
            />
          </label>
          <button type="submit">Place statement</button>
          <button type="button" @click="changeAccess(resource.id, 'DELETE')">
            Remove statement
          </button>
        </form>
        <p v-if="accessNotice" role="status">{{ accessNotice }}</p>
        <p v-if="accessError" role="alert">{{ accessError }}</p>
      </section>

      <section v-if="movableKinds.includes(resource.kind) && may('resource:move')">
        <h2>Move</h2>
        <form @submit.prevent="move(resource.id)">
          <label>
            Into
            <select v-model="target" name="to" required>
              <template v-for="destination in destinations" :key="destination.id">
                <option
                  v-if="can({ permission: 'resource:move', place: destination.place })"
                  :value="destination.id"
                >
                  {{ destination.name }} ({{ destination.kind }})
                </option>
              </template>
            </select>
          </label>
          <button type="submit">Move {{ resource.name }}</button>
        </form>
        <p v-if="moveError" role="alert">{{ moveError }}</p>
      </section>

      <section v-if="resource.kind === 'project' && may('project:delete')">
        <h2>Delete</h2>
        <button type="button" @click="deleteProject(resource.id, resource.name)">
          Delete {{ resource.name }}
        </button>
        <p v-if="deleteError" role="alert">{{ deleteError }}</p>
      </section>
    </template>

    <p v-else>This resource doesn't exist, or it isn't open to you.</p>
  </div>
</template>
