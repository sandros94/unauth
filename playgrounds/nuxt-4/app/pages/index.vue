<script setup lang="ts">
const route = useRoute();
const { loggedIn } = useUserSession();
const { can } = await usePermissions([
  { permission: "post:read" },
  { permission: "post:draft" },
  { permission: "post:publish" },
]);

const { data: posts, refresh } = await useAuthFetch("/api/posts", {
  enabled: () => can({ permission: "post:read" }),
  transform: (listed) => listed.posts,
  default: () => [],
});

const notice = ref<string>();
if (import.meta.client) {
  let socket: WebSocket | undefined;
  watch(
    () => can({ permission: "post:read" }),
    (canRead) => {
      socket?.close();
      socket = undefined;
      if (!canRead) return;

      socket = new WebSocket(`${location.origin.replace(/^http/, "ws")}/ws`);
      socket.addEventListener("message", (event: MessageEvent<string>) => {
        const { published }: PostNotice = JSON.parse(event.data);
        notice.value = `“${published.title}” was just published.`;
        void refresh();
      });
    },
    { immediate: true },
  );
  onScopeDispose(() => socket?.close());
}

const title = ref("");
const saving = ref(false);
const draftError = ref<string>();
async function saveDraft() {
  saving.value = true;
  draftError.value = undefined;

  try {
    await $fetch("/api/posts", { method: "POST", body: { title: title.value } });
    title.value = "";
    await refresh();
  } catch (failure) {
    draftError.value = toErrorMessage(failure);
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <div>
    <p v-if="route.query.unauth_error === 'ERR_AUTHN_CROSS_SITE_START'" role="alert">
      You are already signed in. To add another account, link it from
      <NuxtLink to="/account">your account</NuxtLink>.
    </p>
    <h1>Posts</h1>
    <p v-if="!loggedIn"><NuxtLink to="/login">Sign in</NuxtLink> to read the posts.</p>
    <template v-else-if="can({ permission: 'post:read' })">
      <p role="status">{{ notice }}</p>
      <ul v-if="posts.length">
        <PostItem
          v-for="post in posts"
          :key="post.id"
          :post="post"
          :can-publish="can({ permission: 'post:publish' })"
          @published="refresh()"
        />
      </ul>
      <p v-else>No posts yet.</p>
    </template>
    <p v-else>Your role doesn't let you read posts.</p>
    <form v-if="can({ permission: 'post:draft' })" @submit.prevent="saveDraft()">
      <h2>New draft</h2>
      <label>
        Title
        <input v-model="title" name="title" autocomplete="off" required />
      </label>
      <button type="submit" :disabled="saving">{{ saving ? "Saving…" : "Save draft" }}</button>
      <p v-if="draftError" role="alert">{{ draftError }}</p>
    </form>
  </div>
</template>
