<script setup lang="ts">
const { post, canPublish } = defineProps<{ post: Post; canPublish: boolean }>();
const emit = defineEmits<{ published: [] }>();

const publishing = ref(false);
const error = ref<string>();
async function publish() {
  publishing.value = true;
  error.value = undefined;

  try {
    await $fetch(`/api/posts/${post.id}/publish`, { method: "POST" });
    emit("published");
  } catch (failure) {
    error.value = toErrorMessage(failure);
  } finally {
    publishing.value = false;
  }
}
</script>

<template>
  <li>
    <strong>{{ post.title }}</strong> by {{ post.author }}
    <template v-if="post.status === 'draft'">
      (draft)
      <button v-if="canPublish" type="button" :disabled="publishing" @click="publish()">
        {{ publishing ? "Publishing…" : "Publish" }}
      </button>
    </template>
    <p v-if="error" role="alert">{{ error }}</p>
  </li>
</template>
