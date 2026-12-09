<script setup lang="ts">
import type { Item } from "#shared/types/files";

const { item } = defineProps<{ item: Item }>();

const isOpen = ref(false);
const share = reactive({
  subject: "user:carol",
  role: "viewer" as ShareRole,
  endsIn: "" as number | "",
});
const notice = ref<string>();
const error = ref<string>();

async function changeShare(method: "POST" | "DELETE") {
  const { subject, role, endsIn } = share;
  const ends = method === "POST" && typeof endsIn === "number" ? { endsIn } : {};
  notice.value = undefined;
  error.value = undefined;
  try {
    await $fetch(`/api/items/${item.id}/shares`, { method, body: { subject, role, ...ends } });
  } catch (failure) {
    error.value = toErrorMessage(failure);
    return;
  }

  notice.value = method === "POST" ? `Shared ${item.name}.` : "Share removed.";
}
</script>

<template>
  <button v-if="!isOpen" type="button" @click="isOpen = true">Share</button>
  <div v-else>
    <form @submit.prevent="changeShare('POST')">
      <label>
        With
        <select v-model="share.subject" name="subject">
          <option v-for="person in people" :key="person.name" :value="`user:${person.name}`">
            {{ person.name }}
          </option>
          <option v-for="team in teams" :key="team.id" :value="team.id">
            team {{ team.name }}
          </option>
        </select>
      </label>
      <label>
        As
        <select v-model="share.role" name="role">
          <option v-for="role in shareRoles" :key="role">{{ role }}</option>
        </select>
      </label>
      <label>
        Ends in (seconds)
        <input v-model.number="share.endsIn" name="endsIn" type="number" min="1" placeholder="3…" />
      </label>
      <button type="submit">Share {{ item.name }}</button>
      <button type="button" @click="changeShare('DELETE')">Remove share</button>
      <button type="button" @click="isOpen = false">Close</button>
    </form>
    <p v-if="notice" role="status">{{ notice }}</p>
    <p v-if="error" role="alert">{{ error }}</p>
  </div>
</template>
