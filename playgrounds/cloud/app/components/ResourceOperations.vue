<script setup lang="ts">
import type { Resource } from "#shared/types/cloud";

const { resource } = defineProps<{ resource: Resource }>();

const { can } = usePermissions();
const run = computed(() =>
  resource.kind === "project"
    ? {
        label: "Run a build",
        path: `/api/projects/${resource.id}/builds`,
        permission: "build:run" as const,
      }
    : {
        label: "Deploy",
        path: `/api/services/${resource.id}/deployments`,
        permission: "service:deploy" as const,
      },
);

const { data: operations, refresh } = useAuthFetch(
  () => `/api/resources/${resource.id}/operations`,
  {
    enabled: () => can({ permission: "resource:read", place: resource.place }),
    default: () => [],
  },
);

const error = ref<string>();
async function start() {
  error.value = undefined;
  try {
    await $fetch(run.value.path, { method: "POST" });
  } catch (failure) {
    error.value = toErrorMessage(failure);
    return;
  }

  await refresh();
}
</script>

<template>
  <section>
    <h2>Activity</h2>
    <button
      v-if="can({ permission: run.permission, place: resource.place })"
      type="button"
      @click="start()"
    >
      {{ run.label }}
    </button>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="operations.length === 0">No builds or deployments yet.</p>
    <ul v-else>
      <li v-for="operation in operations" :key="operation.id">
        {{ operation.kind === "build" ? "Build" : "Deployment" }} by {{ operation.actor }},
        <NuxtTime :datetime="operation.at" date-style="medium" time-style="short" />
      </li>
    </ul>
  </section>
</template>
