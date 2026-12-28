<script setup lang="ts">
import { catalog } from "#unauth/catalog";

const { name } = defineProps<{ name: string }>();

const { data: blog, error, refresh } = await useFetch("/api/posts");
const { can } = useAuthz(() => blog.value?.access);
const {
  data: directory,
  error: directoryError,
  refresh: refreshUsers,
} = await useCheckedFetch("/api/users", {
  access: () => can("user:list"),
});
const { can: canForUsers } = useAuthz(() => directory.value?.access);

const draftTitle = ref("");
const pending = ref(false);
const message = ref("");

async function change(action: () => Promise<unknown>, { users = false } = {}) {
  if (pending.value) return;
  pending.value = true;
  message.value = "";

  try {
    await action();
  } catch {
    message.value = "Couldn't save that change. Check your role and try again.";
  } finally {
    await refresh();
    if (users && can("user:list")) await refreshUsers();
    pending.value = false;
  }
}

function saveDraft() {
  return change(async () => {
    await $fetch("/api/posts", { method: "POST", body: { title: draftTitle.value } });
    draftTitle.value = "";
  });
}

function publish(id: string) {
  return change(() => $fetch(`/api/posts/${id}/publish`, { method: "POST" }));
}

function remove(id: string, title: string) {
  if (!confirm(`Delete “${title}”? This can't be undone.`)) return;
  return change(() => $fetch(`/api/posts/${id}`, { method: "DELETE" }));
}

type Member = NonNullable<typeof directory.value>["users"][number];

function setRole(member: Member, event: Event) {
  const select = event.target as HTMLSelectElement;
  const role = select.value;
  select.value = member.role;
  if (
    member.name === name &&
    !confirm("Give up your admin role? Only another admin can restore it.")
  )
    return;

  return change(() => $fetch(`/api/users/${member.id}/role`, { method: "PUT", body: { role } }), {
    users: true,
  });
}
</script>

<template>
  <p v-if="error" role="alert">Couldn't load posts. <a href="/">Reload the blog</a>.</p>
  <template v-else-if="blog">
    <p>Signed in as {{ name }} ({{ blog.role }})</p>
    <p v-if="message" role="alert">{{ message }}</p>
    <p v-if="pending" role="status">Saving changes…</p>
    <h2>Posts</h2>
    <ul v-if="blog.posts.length">
      <li v-for="post in blog.posts" :key="post.id">
        <strong>{{ post.title }}</strong> by {{ post.author }} ({{ post.status }})
        <template v-if="can('post:publish')">
          <button
            v-if="post.status === 'draft'"
            type="button"
            :disabled="pending"
            @click="publish(post.id)"
          >
            Publish
          </button>
          <button type="button" :disabled="pending" @click="remove(post.id, post.title)">
            Delete
          </button>
        </template>
      </li>
    </ul>
    <p v-else>No posts yet.</p>
    <form v-if="can('post:draft')" @submit.prevent="saveDraft">
      <h2>New draft</h2>
      <label
        >Title
        <input
          v-model="draftTitle"
          name="title"
          required
          maxlength="200"
          pattern=".*\S.*"
          autocomplete="off"
          :disabled="pending"
      /></label>
      <button type="submit" :disabled="pending">Save draft</button>
    </form>
    <section v-if="can('user:list')">
      <h2>Users</h2>
      <p v-if="directoryError" role="alert">
        Couldn't load users. <a href="/">Reload the blog</a>.
      </p>
      <ul v-else-if="directory">
        <li v-for="member in directory.users" :key="member.id">
          <label v-if="canForUsers('user:manage')">
            Role of {{ member.name }}
            <select :value="member.role" :disabled="pending" @change="setRole(member, $event)">
              <option v-for="role in Object.keys(catalog.roles)" :key="role">{{ role }}</option>
            </select>
          </label>
          <template v-else>{{ member.name }} ({{ member.role }})</template>
        </li>
      </ul>
    </section>
  </template>
</template>
