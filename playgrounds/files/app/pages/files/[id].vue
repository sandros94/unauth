<script setup lang="ts">
const route = useRoute();
const id = computed(() => String(route.params.id));

const { data: file, error, refresh } = await useAuthFetch(() => `/api/files/${id.value}`);
const { can } = await usePermissions(() => (file.value ? toActionQuestions([file.value]) : []));

const draft = ref(file.value?.content ?? "");
watch(
  () => file.value?.content,
  (content) => (draft.value = content ?? ""),
);
const saveError = ref<string>();
async function save() {
  saveError.value = undefined;
  try {
    await $fetch(`/api/files/${id.value}`, { method: "PUT", body: { content: draft.value } });
  } catch (failure) {
    saveError.value = toErrorMessage(failure);
    return;
  }

  await refresh();
}

const comment = ref("");
const commentError = ref<string>();
async function addComment() {
  commentError.value = undefined;
  try {
    await $fetch(`/api/files/${id.value}/comments`, {
      method: "POST",
      body: { text: comment.value },
    });
  } catch (failure) {
    commentError.value = toErrorMessage(failure);
    return;
  }

  comment.value = "";
  await refresh();
}
</script>

<template>
  <div v-if="file">
    <p>
      <NuxtLink :to="file.parent ? `/folders/${file.parent}` : '/'">Back to the folder</NuxtLink>
    </p>
    <h1>{{ file.name }}</h1>
    <ShareForm v-if="can({ permission: 'file:share', place: file.place })" :item="file" />

    <form v-if="can({ permission: 'file:write', place: file.place })" @submit.prevent="save()">
      <label>
        Content
        <textarea v-model="draft" name="content" rows="6" />
      </label>
      <button type="submit">Save</button>
      <p v-if="saveError" role="alert">{{ saveError }}</p>
    </form>
    <pre v-else>{{ file.content }}</pre>

    <section>
      <h2>Comments</h2>
      <p v-if="file.comments.length === 0">No comments yet.</p>
      <ul v-else>
        <li v-for="entry in file.comments" :key="entry.id">
          <strong>{{ entry.author }}</strong>: {{ entry.text }}
        </li>
      </ul>
      <form
        v-if="can({ permission: 'file:comment', place: file.place })"
        @submit.prevent="addComment()"
      >
        <label>
          Comment
          <input v-model="comment" name="comment" autocomplete="off" required />
        </label>
        <button type="submit">Add comment</button>
        <p v-if="commentError" role="alert">{{ commentError }}</p>
      </form>
    </section>
  </div>
  <p v-else-if="error" role="alert">
    {{ toErrorMessage(error) }} <NuxtLink to="/">Back to your files</NuxtLink>
  </p>
</template>
