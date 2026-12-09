<script setup lang="ts">
const { post, canPublish } = defineProps<{ post: Post; canPublish: boolean }>();
const emit = defineEmits<{ changed: [] }>();

const pending = ref(false);
const error = ref<string>();
async function publish() {
  pending.value = true;
  error.value = undefined;

  try {
    await $fetch(`/api/posts/${post.id}/publish`, { method: "POST" });
    emit("changed");
  } catch (failure) {
    error.value = toErrorMessage(failure);
  } finally {
    pending.value = false;
  }
}

async function remove() {
  if (!confirm(`Remove “${post.title}”? This can't be undone.`)) return;

  pending.value = true;
  error.value = undefined;

  try {
    await $fetch(`/api/posts/${post.id}`, { method: "DELETE" });
    emit("changed");
  } catch (failure) {
    error.value = toErrorMessage(failure);
  } finally {
    pending.value = false;
  }
}
</script>

<template>
  <li>
    <strong>{{ post.title }}</strong> by {{ post.author }}
    <template v-if="post.status === 'draft'"> (draft)</template>
    <template v-if="canPublish">
      <button v-if="post.status === 'draft'" type="button" :disabled="pending" @click="publish()">
        Publish
      </button>
      <button type="button" :disabled="pending" @click="remove()">Remove</button>
    </template>
    <p v-if="error" role="alert">{{ error }}</p>
  </li>
</template>
