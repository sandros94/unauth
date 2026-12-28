<script setup lang="ts">
defineProps<{ userId: string }>();

const blog = ref<Awaited<ReturnType<typeof loadBlog>>>();
const title = ref("");
const busy = ref(false);
const notice = ref("");

function loadBlog() {
  return $fetch("/api/blog", { retry: false });
}

async function openBlog() {
  busy.value = true;
  notice.value = "Loading posts…";
  blog.value = undefined;
  try {
    blog.value = await loadBlog();
    notice.value = "";
  } catch {
    notice.value = "Couldn't open the blog. Check your sign-in and try again.";
  } finally {
    busy.value = false;
  }
}

async function olderPosts() {
  const before = blog.value?.posts?.at(-1)?.id;
  if (!blog.value || !before) return;

  busy.value = true;
  notice.value = "Loading older posts…";
  try {
    const { posts } = await $fetch("/api/posts", { query: { before }, retry: false });
    blog.value.posts = posts;
    notice.value = posts.length ? "" : "No older posts. Refresh the blog to see the latest posts.";
  } catch {
    blog.value = undefined;
    notice.value = "Couldn't load posts. Reopen the blog to check your access.";
  } finally {
    busy.value = false;
  }
}

async function saveDraft() {
  busy.value = true;
  notice.value = "Saving draft…";
  try {
    await $fetch("/api/posts", { method: "POST", body: { title: title.value } });
    title.value = "";
    await openBlog();
    if (blog.value) notice.value = "Draft saved.";
  } catch {
    blog.value = undefined;
    notice.value =
      "Couldn't confirm the draft. Reopen the blog and check your posts before retrying.";
  } finally {
    busy.value = false;
  }
}

async function publish(id: number) {
  busy.value = true;
  notice.value = "Publishing…";
  try {
    await $fetch(`/api/posts/${id}/publish`, { method: "POST" });
    const post = blog.value?.posts?.find((item) => item.id === id);
    if (post) post.status = "published";
    notice.value = "Post published.";
  } catch {
    blog.value = undefined;
    notice.value =
      "Couldn't confirm publication. Reopen the blog to check the draft and your access.";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <section>
    <h2>Blog</h2>
    <button type="button" :disabled="busy" @click="openBlog">
      {{ blog ? "Refresh blog" : "Open blog" }}
    </button>
    <p role="status">{{ notice }}</p>
    <template v-if="blog">
      <form v-if="blog.canDraft" @submit.prevent="saveDraft">
        <label
          >Post title
          <input
            v-model.trim="title"
            name="title"
            autocomplete="off"
            required
            maxlength="200"
            :disabled="busy"
        /></label>
        <button :disabled="busy">Save draft</button>
      </form>
      <p v-if="!blog.posts">Your role doesn't include reading posts.</p>
      <p v-else-if="!blog.posts.length && !notice">No posts yet.</p>
      <ul v-else>
        <li v-for="post in blog.posts" :key="post.id">
          {{ post.title }} ({{ post.status }}) by {{ post.author ?? "a deleted account" }}
          <button
            v-if="post.status === 'draft' && blog.canPublish"
            type="button"
            :disabled="busy"
            @click="publish(post.id)"
          >
            Publish
          </button>
        </li>
      </ul>
      <button v-if="blog.posts?.length === 20" type="button" :disabled="busy" @click="olderPosts">
        Older posts
      </button>
      <BlogDirectory v-if="blog.canList" :user-id="userId" @changed="openBlog" />
    </template>
  </section>
</template>

<style scoped>
section {
  overflow-wrap: anywhere;
}
</style>
