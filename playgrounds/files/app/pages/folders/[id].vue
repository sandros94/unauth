<script setup lang="ts">
import type { RequestEventContext } from "nuxt/schema";
import type { Permission } from "#unauth/types";
import type { Item } from "#shared/types/files";

const route = useRoute();
const id = computed(() => String(route.params.id));

const requestContext: RequestEventContext | undefined = useRequestEvent()?.context;
const {
  data: folder,
  error,
  refresh,
} = await useAccountData(
  () => `folder:${id.value}`,
  () =>
    requestContext?.files
      ? requestContext.files.folder(id.value)
      : $fetch(`/api/folders/${id.value}`),
);

const { can } = await usePermissions(() =>
  folder.value ? toActionQuestions([folder.value.folder, ...folder.value.items]) : [],
);
const may = (permission: Permission, item: Item) => can({ permission, place: item.place });

const newName = ref("");
const createError = ref<string>();
async function create(kind: "file" | "folder") {
  createError.value = undefined;
  try {
    await $fetch(`/api/folders/${id.value}/items`, {
      method: "POST",
      body: { kind, name: newName.value },
    });
  } catch (failure) {
    createError.value = toErrorMessage(failure);
    return;
  }

  newName.value = "";
  await refresh();
}

const moving = ref<Item>();
const destinations = ref<Item[]>([]);
const target = ref("");
const moveError = ref<string>();
async function startMove(item: Item) {
  moving.value = item;
  moveError.value = undefined;
  try {
    destinations.value = await $fetch(`/api/items/${item.id}/destinations`);
  } catch (failure) {
    moveError.value = toErrorMessage(failure);
    return;
  }

  target.value = destinations.value[0]?.id ?? "";
}

async function move(item: Item) {
  moveError.value = undefined;
  try {
    await $fetch(`/api/items/${item.id}/move`, { method: "POST", body: { to: target.value } });
  } catch (failure) {
    moveError.value = toErrorMessage(failure);
    return;
  }

  moving.value = undefined;
  await refresh();
}
</script>

<template>
  <div v-if="folder">
    <p>
      <NuxtLink :to="folder.parent ? toItemPath(folder.parent) : '/'">
        Back to {{ folder.parent?.name ?? "your files" }}
      </NuxtLink>
    </p>
    <h1>{{ folder.folder.name }}</h1>
    <p class="muted">
      {{ folder.folder.kind }}
      <template v-if="folder.roles.length > 0"
        >· your roles here: {{ folder.roles.join(", ") }}</template
      >
    </p>
    <ShareForm v-if="may('file:share', folder.folder)" :item="folder.folder" />

    <form
      v-if="may('file:write', folder.folder) || may('folder:create', folder.folder)"
      @submit.prevent="create(may('file:write', folder.folder) ? 'file' : 'folder')"
    >
      <label>
        Name
        <input v-model="newName" name="name" placeholder="Notes…" autocomplete="off" required />
      </label>
      <button v-if="may('file:write', folder.folder)" type="submit">New file</button>
      <button v-if="may('folder:create', folder.folder)" type="button" @click="create('folder')">
        New folder
      </button>
      <p v-if="createError" role="alert">{{ createError }}</p>
    </form>

    <p v-if="folder.items.length === 0">Nothing in here is shared with you yet.</p>
    <ul v-else>
      <li v-for="item in folder.items" :key="item.id">
        <NuxtLink :to="toItemPath(item)">{{ item.name }}</NuxtLink>
        <span v-if="item.kind === 'file'" class="muted">
          {{
            may("file:write", item)
              ? "can edit"
              : may("file:comment", item)
                ? "can comment"
                : "can view"
          }}
        </span>
        <span v-else class="muted">folder</span>
        <button v-if="may('file:write', item)" type="button" @click="startMove(item)">Move</button>
        <ShareForm v-if="may('file:share', item)" :item="item" />
        <form v-if="moving?.id === item.id" @submit.prevent="move(item)">
          <label>
            Into
            <select v-model="target" name="to" required>
              <option
                v-for="destination in destinations"
                :key="destination.id"
                :value="destination.id"
              >
                {{ destination.name }} ({{ destination.kind }})
              </option>
            </select>
          </label>
          <button type="submit" :disabled="destinations.length === 0">Move {{ item.name }}</button>
          <button type="button" @click="moving = undefined">Cancel</button>
          <p v-if="moveError" role="alert">{{ moveError }}</p>
        </form>
      </li>
    </ul>
  </div>
  <p v-else-if="error" role="alert">
    {{ toErrorMessage(error) }} <NuxtLink to="/">Back to your files</NuxtLink>
  </p>
</template>
