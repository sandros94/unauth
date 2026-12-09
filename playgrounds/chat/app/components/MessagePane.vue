<script setup lang="ts">
import type { Message } from "#shared/types/chat";

const props = defineProps<{
  title: string;
  messages: Message[];
  canSend: boolean;
  send: (text: string) => Promise<void>;
  react?: (message: Message, emoji: string) => Promise<void>;
}>();

const failure = ref<string>();
async function attempt(action: () => Promise<void>) {
  failure.value = undefined;
  try {
    await action();
  } catch (error) {
    failure.value = toFailureMessage(error);
  }
}

async function reactWith(message: Message, emoji: string) {
  const { react } = props;
  if (react) await attempt(() => react(message, emoji));
}

const draft = ref("");
const sending = ref(false);
async function submit() {
  sending.value = true;
  await attempt(async () => {
    await props.send(draft.value);
    draft.value = "";
  });
  sending.value = false;
}
</script>

<template>
  <h2 style="font-size: 1.1rem">{{ title }}</h2>

  <ul style="list-style: none; padding: 0">
    <li v-for="message in messages" :key="message.id" style="margin-bottom: 0.4rem">
      <strong>{{ message.name }}</strong>: {{ message.text }}
      <span v-for="(by, emoji) in message.reactions" :key="emoji">
        [{{ emoji }} {{ by.length }}]
      </span>
      <template v-if="react">
        <button
          v-for="emoji in REACTIONS"
          :key="emoji"
          type="button"
          :aria-label="`React with ${emoji}`"
          @click="reactWith(message, emoji)"
        >
          {{ emoji }}
        </button>
      </template>
    </li>
    <li v-if="messages.length === 0"><em>No messages yet. Say hello.</em></li>
  </ul>

  <form style="display: flex; gap: 0.5rem" @submit.prevent="submit">
    <input
      v-model="draft"
      name="message"
      autocomplete="off"
      aria-label="Message"
      style="flex: 1"
      maxlength="2000"
      :disabled="!canSend"
      :placeholder="canSend ? 'Write a message…' : 'You may not send messages here.'"
      required
    />
    <button type="submit" :disabled="!canSend || sending">
      {{ sending ? "Sending…" : "Send" }}
    </button>
  </form>
  <p v-if="failure" role="alert">{{ failure }}</p>
</template>
