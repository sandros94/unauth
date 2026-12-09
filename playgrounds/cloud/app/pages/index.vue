<script setup lang="ts">
import type { Resource } from "#shared/types/cloud";

const { data: resources } = await useResources();
const { can } = await usePermissions([{ permission: "role:manage" }]);

const rows = computed(() => {
  const shown = new Set(resources.value.map(({ place }) => place));
  const children = new Map<string, Resource[]>();
  for (const resource of resources.value) {
    const parent = resource.place.slice(0, resource.place.lastIndexOf("/"));
    const under = shown.has(parent) ? parent : "";
    children.set(under, [...(children.get(under) ?? []), resource]);
  }

  const ordered: { resource: Resource; depth: number }[] = [];
  const walk = (place: string, depth: number) => {
    for (const resource of children.get(place) ?? []) {
      ordered.push({ resource, depth });
      walk(resource.place, depth + 1);
    }
  };

  walk("", 0);

  return ordered;
});
</script>

<template>
  <div>
    <h1>Resources</h1>
    <p v-if="can({ permission: 'role:manage' })"><NuxtLink to="/roles">Custom roles</NuxtLink></p>
    <p v-if="rows.length === 0">
      No resource is open to you yet. Ask someone who manages access to add you.
    </p>
    <ul v-else class="tree">
      <li
        v-for="{ resource, depth } in rows"
        :key="resource.id"
        :style="{ paddingLeft: `${depth * 1.5}rem` }"
      >
        <span class="muted">{{ resource.kind }}</span>
        <NuxtLink :to="`/resources/${resource.id}`">{{ resource.name }}</NuxtLink>
      </li>
    </ul>
  </div>
</template>

<style scoped>
.tree {
  list-style: none;
  padding: 0;
}
</style>
