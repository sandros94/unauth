<script setup lang="ts">
import { catalog } from "#unauth/catalog";

const props = defineProps<{ userId: string; refreshSession: () => Promise<void> }>();
const { can } = useAuthz();
const notice = ref("");
const busy = ref(false);

const postPage = ref(1);
const posts = useBlogFetch("/api/posts", {
  key: `posts:${props.userId}`,
  access: () => can("post:read"),
  immediate: false,
  watch: false,
  query: { page: postPage },
  retry: false,
});

async function showPosts(page: number) {
  postPage.value = page;
  await posts.execute();
}

const title = ref("");
async function saveDraft() {
  busy.value = true;
  notice.value = "Saving blog draft…";

  try {
    await $fetch("/api/posts", { method: "POST", body: { title: title.value } });
    title.value = "";
    notice.value = "Blog draft saved.";
    if (posts.data.value) await showPosts(1);
  } catch {
    notice.value = "Couldn't save the draft. Check your title and refresh your blog access.";
  } finally {
    busy.value = false;
  }
}

async function publish(id: string) {
  if (!window.confirm("Publish this post for every signed-in reader? You can't unpublish it."))
    return;
  busy.value = true;
  notice.value = "Publishing…";

  try {
    const { post } = await $fetch(`/api/posts/${id}/publish`, { method: "POST" });
    const page = posts.data.value;
    if (page) {
      posts.data.value = {
        ...page,
        posts: page.posts.map((entry) => (entry.id === id ? post : entry)),
      };
    }

    notice.value = "Post published.";
  } catch {
    notice.value = "Couldn't publish. Refresh your blog access and check the post list.";
  } finally {
    busy.value = false;
  }
}

const roles = Object.keys(catalog.roles);
const userPage = ref(1);
const users = useBlogFetch("/api/users", {
  key: `users:${props.userId}`,
  access: () => can("user:list"),
  immediate: false,
  watch: false,
  query: { page: userPage },
  retry: false,
});

async function showUsers(page: number) {
  userPage.value = page;
  await users.execute();
}

async function setRole(id: string, previous: string, event: Event) {
  const select = event.target as HTMLSelectElement;
  const role = select.value;
  busy.value = true;
  notice.value = "Changing role…";

  try {
    const saved = await $fetch(`/api/users/${id}/role`, { method: "PUT", body: { role } });
    const page = users.data.value;
    if (page) {
      users.data.value = {
        ...page,
        users: page.users.map((user) => (user.id === id ? { ...user, role: saved.role } : user)),
      };
    }

    notice.value = "Role changed. Ask the account holder to refresh their blog access.";
  } catch {
    select.value = previous;
    notice.value = "Couldn't change the role. Refresh your blog access and check the account list.";
  } finally {
    busy.value = false;
  }
}

const pending = computed(
  () => busy.value || posts.status.value === "pending" || users.status.value === "pending",
);

async function refreshAccess() {
  busy.value = true;
  notice.value = "Refreshing blog access…";
  posts.clear();
  users.clear();

  try {
    await $fetch("/api/blog/refresh", { method: "POST" });
    await props.refreshSession();
    notice.value = "Blog access refreshed.";
  } catch {
    notice.value = "Couldn't refresh blog access. Sign in again.";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <section>
    <h2>Blog</h2>
    <p>After a role change, refresh your access to update these controls.</p>
    <button :disabled="pending" @click="refreshAccess">Refresh blog access</button>
    <button v-if="can('post:read')" :disabled="pending" @click="showPosts(1)">Show posts</button>
    <button v-if="can('user:list')" :disabled="pending" @click="showUsers(1)">Manage roles</button>
    <p role="status">{{ notice }}</p>
    <form v-if="can('post:draft')" @submit.prevent="saveDraft">
      <label>
        Post title
        <input
          v-model.trim="title"
          name="title"
          maxlength="160"
          required
          autocomplete="off"
          :disabled="pending"
        />
      </label>
      <button :disabled="pending">Save blog draft</button>
    </form>
    <p v-if="posts.status.value === 'pending'" role="status">Loading posts…</p>
    <p v-else-if="posts.error.value" role="alert">
      Couldn't load posts. Refresh your blog access and try again.
    </p>
    <template v-else-if="posts.data.value && can('post:read')">
      <h3>Posts</h3>
      <p v-if="!posts.data.value.posts.length">No posts on this page.</p>
      <ul>
        <li v-for="post in posts.data.value.posts" :key="post.id">
          <strong>{{ post.title }}</strong> by
          {{ post.author === userId ? "you" : post.author }} ({{ post.status }})
          <button
            v-if="post.status === 'draft' && can('post:publish')"
            :disabled="pending"
            @click="publish(post.id)"
          >
            Publish
          </button>
        </li>
      </ul>
      <button v-if="postPage > 1" :disabled="pending" @click="showPosts(postPage - 1)">
        Previous posts
      </button>
      <button v-if="posts.data.value.more" :disabled="pending" @click="showPosts(postPage + 1)">
        Next posts
      </button>
    </template>
    <p v-if="users.status.value === 'pending'" role="status">Loading accounts…</p>
    <p v-else-if="users.error.value" role="alert">
      Couldn't load accounts. Refresh your blog access and try again.
    </p>
    <template v-else-if="users.data.value && can('user:list')">
      <h3>Blog roles</h3>
      <p>Choosing a role changes that account's access immediately.</p>
      <ul>
        <li v-for="member in users.data.value.users" :key="member.id">
          <label v-if="member.id !== userId && can('user:manage')">
            {{ member.name }} ({{ member.id }})
            <select
              name="role"
              :value="member.role"
              :disabled="pending"
              @change="setRole(member.id, member.role, $event)"
            >
              <option v-for="role in roles" :key="role" :value="role">{{ role }}</option>
            </select>
          </label>
          <template v-else>{{ member.name }} ({{ member.id }}): {{ member.role }}</template>
        </li>
      </ul>
      <button v-if="userPage > 1" :disabled="pending" @click="showUsers(userPage - 1)">
        Previous accounts
      </button>
      <button v-if="users.data.value.more" :disabled="pending" @click="showUsers(userPage + 1)">
        Next accounts
      </button>
    </template>
  </section>
</template>

<style scoped>
section {
  overflow-wrap: anywhere;
}
li {
  margin-block: 0.5rem;
}
</style>
