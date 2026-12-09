<script setup lang="ts">
import type { ServerView } from "#shared/types/chat";
import type { Permission } from "#unauth/types";

const props = defineProps<{ server: ServerView }>();
const route = useRoute();
const channelId = computed(() => String(route.params.channel));
const threadId = computed(() => String(route.params.thread));
const channel = computed(() => props.server.channels.find(({ id }) => id === channelId.value));
const thread = computed(() => channel.value?.threads.find(({ id }) => id === threadId.value));

const { can } = await usePermissions(() => {
  const place = thread.value?.place;
  return place === undefined
    ? []
    : (["message:read", "thread:send"] as const).map((permission) => ({ permission, place }));
});
function allows(permission: Permission) {
  const place = thread.value?.place;
  return place !== undefined && can({ permission, place });
}

const { data: messages } = await useAuthFetch(
  () =>
    `/api/servers/${props.server.id}/channels/${channelId.value}/threads/${threadId.value}/messages`,
  { enabled: () => allows("message:read"), default: () => [] },
);

async function send(text: string) {
  const message = await $fetch(
    `/api/servers/${props.server.id}/channels/${channelId.value}/threads/${threadId.value}/messages`,
    { method: "POST", body: { text } },
  );
  messages.value = [...messages.value, message];
}
</script>

<template>
  <MessagePane
    v-if="channel && thread"
    :title="`#${channel.name} ↳ ${thread.name}`"
    :messages="messages"
    :can-send="allows('thread:send')"
    :send="send"
  />
  <p v-else>This thread doesn't exist, or you may not see it.</p>
</template>
