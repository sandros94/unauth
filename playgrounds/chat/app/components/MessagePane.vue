<script setup lang="ts">
import type { FetchResult } from "#app/composables/fetch";

const props = defineProps<{
  server: string;
  account: string;
  room: NonNullable<FetchResult<"/api/rooms", "get">["selected"]>;
}>();
const { can } = useAuthz(() => props.room.access);
const query = { server: props.server, room: props.room.id };
const target = { place: props.room.place };
const { data, error, refresh } = await useChatFetch("/api/messages", {
  key: JSON.stringify(["messages", props.account, props.room.place]),
  query,
  access: () => can("channel:view", target) === true && can("message:read", target),
});
const text = ref("");
const busy = ref(false);
const failure = ref("");

async function submit(reaction?: string, id?: string) {
  busy.value = true;
  failure.value = "";

  try {
    const body = reaction
      ? { action: "react", reaction, id }
      : { action: "send", text: text.value };
    await $fetch("/api/messages", { method: "POST", query, body });
    if (!reaction) text.value = "";
    await refresh();
  } catch {
    failure.value = "Couldn't confirm that change. Refresh access and data before trying again.";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <h2>{{ room.parent ? `#${room.parent} → ` : "#" }}{{ room.id }}</h2>
  <p v-if="error || !data" role="alert">Can't load messages. Refresh access and data.</p>
  <template v-else>
    <p v-if="!data.length">No messages yet.</p>
    <ol aria-label="Latest messages" aria-live="polite">
      <li v-for="message in data" :key="message.id">
        <strong>@{{ message.author }}</strong>
        <p>{{ message.text }}</p>
        <div class="row">
          <template v-for="reaction in REACTIONS" :key="reaction">
            <button
              v-if="can('reaction:add', target)"
              :disabled="busy"
              @click="submit(reaction, message.id)"
            >
              {{ reaction }} · {{ message.reactions[reaction] ?? 0 }}
            </button>
            <span v-else-if="message.reactions[reaction]"
              >{{ reaction }} · {{ message.reactions[reaction] }}</span
            >
          </template>
        </div>
      </li>
    </ol>
    <form v-if="can(sendPermission(room.parent), target)" @submit.prevent="submit()">
      <label
        >Message
        <textarea
          v-model="text"
          name="message"
          required
          rows="3"
          maxlength="1000"
          :disabled="busy"
        ></textarea>
      </label>
      <button :disabled="busy">{{ busy ? "Saving…" : "Send message" }}</button>
    </form>
    <p v-else role="status">Posting is restricted here.</p>
    <p v-if="failure" role="alert">{{ failure }}</p>
  </template>
</template>
