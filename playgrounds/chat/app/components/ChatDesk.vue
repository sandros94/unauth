<script setup lang="ts">
const props = defineProps<{ account: string }>();
const { searchParams, search } = useRequestURL();
const server = searchParams.get("server") ?? undefined;
const moderate = searchParams.get("panel") === "moderation";
const room = moderate ? undefined : (searchParams.get("room") ?? undefined);
const { data, error } = await useFetch("/api/rooms", {
  key: JSON.stringify([props.account, server, room]),
  query: { server, room },
});
const { can } = useAuthz(() => data.value?.access);
const canModerate = computed(() =>
  MODERATION.some(
    (permission) => can(permission, { place: data.value?.place ?? undefined }) === true,
  ),
);
</script>

<template>
  <p v-if="error || !data" role="alert">
    This server or room is unavailable. <a href="/">Return to your servers</a>
  </p>
  <div v-else class="desk">
    <nav aria-label="Servers and rooms">
      <h2>Servers</h2>
      <div class="row">
        <a
          v-for="id in data.servers"
          :key="id"
          :href="`/?server=${id}`"
          :aria-current="id === server ? 'true' : undefined"
          >{{ id }}</a
        >
      </div>
      <template v-if="server">
        <h2>Rooms</h2>
        <template v-for="entry in data.rooms" :key="entry.id">
          <a
            :href="`/?server=${server}&room=${entry.id}`"
            :aria-current="entry.id === room ? 'page' : undefined"
          >
            <small v-if="entry.category">{{ entry.category }} / </small
            >{{ entry.parent ? `#${entry.parent} → ` : "#" }}{{ entry.id }}
          </a>
        </template>
        <a
          v-if="canModerate"
          :href="`/?server=${server}&panel=moderation`"
          :aria-current="moderate ? 'page' : undefined"
          >Moderation</a
        >
      </template>
      <a class="refresh" :href="`/${search}`">Refresh access and data</a>
    </nav>
    <main id="content">
      <p class="eyebrow">{{ server || "Your servers" }}</p>
      <ModerationPanel
        v-if="moderate && server && data.place && data.access"
        :server="server"
        :account="account"
        :place="data.place"
        :access="data.access"
      />
      <MessagePane
        v-else-if="server && data.selected"
        :server="server"
        :account="account"
        :room="data.selected"
      />
      <h2 v-else-if="!data.servers.length">You don’t belong to any servers.</h2>
      <h2 v-else-if="server">Choose a room to read its messages.</h2>
      <h2 v-else>Choose a server to see its rooms.</h2>
      <p class="note">
        Refresh after someone changes access. The server checks every change before saving it.
      </p>
    </main>
  </div>
</template>
