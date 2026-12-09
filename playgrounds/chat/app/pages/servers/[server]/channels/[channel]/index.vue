<script setup lang="ts">
import type { Message, ServerView } from "#shared/types/chat";
import type { Permission } from "#unauth/types";

const props = defineProps<{ server: ServerView }>();
const route = useRoute();
const channelId = computed(() => String(route.params.channel));
const channel = computed(() => props.server.channels.find(({ id }) => id === channelId.value));

const { can } = await usePermissions(() => {
  const place = channel.value?.place;
  return place === undefined
    ? []
    : (["message:read", "message:send", "reaction:add"] as const).map((permission) => ({
        permission,
        place,
      }));
});
function allows(permission: Permission) {
  const place = channel.value?.place;
  return place !== undefined && can({ permission, place });
}

const { data: messages } = await useAuthFetch(
  () => `/api/servers/${props.server.id}/channels/${channelId.value}/messages`,
  { enabled: () => allows("message:read"), default: () => [] },
);

async function send(text: string) {
  const message = await $fetch(
    `/api/servers/${props.server.id}/channels/${channelId.value}/messages`,
    { method: "POST", body: { text } },
  );
  messages.value = [...messages.value, message];
}

async function react(message: Message, emoji: string) {
  const reacted = await $fetch(
    `/api/servers/${props.server.id}/channels/${channelId.value}/messages/${message.id}/reactions`,
    { method: "POST", body: { emoji } },
  );
  messages.value = messages.value.map((held) => (held.id === reacted.id ? reacted : held));
}
</script>

<template>
  <MessagePane
    v-if="channel"
    :title="`#${channel.name}`"
    :messages="messages"
    :can-send="allows('message:send')"
    :send="send"
    :react="allows('reaction:add') ? react : undefined"
  />
  <p v-else>This channel doesn't exist, or you may not see it.</p>
</template>
