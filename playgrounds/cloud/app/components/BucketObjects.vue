<script setup lang="ts">
import type { Resource } from "#shared/types/cloud";

const { bucket } = defineProps<{ bucket: Resource }>();

const { can } = usePermissions();
const { data: objects, refresh } = useAuthFetch(() => `/api/buckets/${bucket.id}/objects`, {
  enabled: () => can({ permission: "bucket:read", place: bucket.place }),
  default: () => [],
});

const opened = ref<{ name: string; body: string }>();
const openError = ref<string>();
async function open(name: string) {
  openError.value = undefined;
  try {
    opened.value = await $fetch(`/api/buckets/${bucket.id}/objects/${encodeURIComponent(name)}`);
  } catch (error) {
    openError.value = toErrorMessage(error);
  }
}

const upload = reactive({ name: "", body: "" });
const uploadError = ref<string>();
async function save() {
  uploadError.value = undefined;
  try {
    await $fetch(`/api/buckets/${bucket.id}/objects`, { method: "POST", body: upload });
  } catch (error) {
    uploadError.value = toErrorMessage(error);
    return;
  }

  upload.name = "";
  upload.body = "";
  await refresh();
}
</script>

<template>
  <section>
    <h2>Objects</h2>
    <template v-if="can({ permission: 'bucket:read', place: bucket.place })">
      <p v-if="objects.length === 0">This bucket is empty.</p>
      <ul v-else>
        <li v-for="object in objects" :key="object.name">
          <code>{{ object.name }}</code>, {{ object.size }}&nbsp;bytes
          <button
            v-if="can({ permission: 'object:read', place: bucket.place })"
            type="button"
            @click="open(object.name)"
          >
            Open
          </button>
        </li>
      </ul>
      <p v-if="openError" role="alert">{{ openError }}</p>
      <template v-if="opened">
        <h3>{{ opened.name }}</h3>
        <pre>{{ opened.body }}</pre>
      </template>
    </template>
    <p v-else>You may not list this bucket.</p>

    <form v-if="can({ permission: 'bucket:write', place: bucket.place })" @submit.prevent="save()">
      <h3>Upload an object</h3>
      <label>
        Name
        <input
          v-model="upload.name"
          name="name"
          placeholder="index.html…"
          autocomplete="off"
          required
        />
      </label>
      <label>
        Content
        <textarea v-model="upload.body" name="body" rows="3" required />
      </label>
      <button type="submit">Upload</button>
      <p v-if="uploadError" role="alert">{{ uploadError }}</p>
    </form>
  </section>
</template>
