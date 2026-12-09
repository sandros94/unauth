<script setup lang="ts">
const route = useRoute();
const id = computed(() => String(route.params.server));

const { loggedIn } = useUserSession();

const { data: server, error } = await useAuthFetch(() => `/api/servers/${id.value}`, {
  key: () => `server:${id.value}`,
});
const sections = computed(() => {
  if (!server.value) return [];
  const { categories, channels } = server.value;

  return [
    { id: "", name: "", channels: channels.filter(({ category }) => category === undefined) },
    ...categories.map((category) => ({
      ...category,
      channels: channels.filter((channel) => channel.category === category.id),
    })),
  ];
});

const moderation = computed(() => {
  const place = server.value?.place;
  return place === undefined
    ? []
    : MODERATION_PERMISSIONS.map((permission) => ({ permission, place }));
});
const { can } = await usePermissions(() => moderation.value);
</script>

<template>
  <p v-if="!loggedIn"><NuxtLink to="/">Sign in</NuxtLink> to open this server.</p>
  <p v-else-if="error?.statusCode === 404">This server doesn't exist, or you aren't in it.</p>
  <p v-else-if="error">Couldn't load this server. Reload the page to try again.</p>

  <div v-else-if="server" style="display: flex; gap: 1.5rem; margin-top: 1rem">
    <aside style="min-width: 12rem">
      <h2 style="font-size: 1.1rem">{{ server.name }}</h2>
      <nav :aria-label="`Channels of ${server.name}`">
        <div v-for="section in sections" :key="section.id">
          <h3 v-if="section.name" style="font-size: 0.9rem; margin-bottom: 0.2rem">
            {{ section.name }}
          </h3>
          <ul style="list-style: none; padding-left: 0.5rem; margin: 0">
            <li v-for="channel in section.channels" :key="channel.id">
              <NuxtLink :to="`/servers/${server.id}/channels/${channel.id}`">
                #{{ channel.name }}
              </NuxtLink>
              <ul style="list-style: none; padding-left: 1rem">
                <li v-for="thread in channel.threads" :key="thread.id">
                  <NuxtLink
                    :to="`/servers/${server.id}/channels/${channel.id}/threads/${thread.id}`"
                  >
                    ↳ {{ thread.name }}
                  </NuxtLink>
                </li>
              </ul>
            </li>
          </ul>
        </div>
      </nav>
      <p v-if="moderation.some((question) => can(question))">
        <NuxtLink :to="`/servers/${server.id}/moderation`">Moderation</NuxtLink>
      </p>
    </aside>

    <section style="flex: 1; min-width: 0">
      <NuxtPage :server="server" />
    </section>
  </div>
</template>
