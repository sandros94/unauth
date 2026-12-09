<script setup lang="ts">
import type { RequestEventContext } from "nuxt/schema";

const requestContext: RequestEventContext | undefined = useRequestEvent()?.context;
const { data: home, refresh } = await useAccountData("home", () =>
  requestContext?.files ? requestContext.files.home() : $fetch("/api/home"),
);

const { org, admin } = useOrgPlaces();
const { can } = await usePermissions(() => [
  ...(home.value ? toActionQuestions([...home.value.drives, ...home.value.shared]) : []),
  ...(org.value ? [{ permission: "drive:manage" as const, place: org.value }] : []),
  ...(admin.value ? [{ permission: "drive:create" as const, place: admin.value }] : []),
]);

const driveName = ref("");
const driveError = ref<string>();
async function createDrive() {
  driveError.value = undefined;
  try {
    await $fetch("/api/drives", { method: "POST", body: { name: driveName.value } });
  } catch (error) {
    driveError.value = toErrorMessage(error);
    return;
  }

  driveName.value = "";
  await refresh();
}
</script>

<template>
  <div v-if="home">
    <h1>{{ home.org?.name ?? "Shared with you" }}</h1>
    <p v-if="home.org && org && can({ permission: 'drive:manage', place: org })">
      You manage every drive of {{ home.org.name }}.
    </p>

    <section v-if="home.org">
      <h2>Drives</h2>
      <p v-if="home.drives.length === 0">No drive is open to you yet.</p>
      <ul v-else>
        <li v-for="drive in home.drives" :key="drive.id">
          <NuxtLink :to="toItemPath(drive)">{{ drive.name }}</NuxtLink>
        </li>
      </ul>
      <form
        v-if="admin && can({ permission: 'drive:create', place: admin })"
        @submit.prevent="createDrive()"
      >
        <label>
          New drive
          <input
            v-model="driveName"
            name="name"
            placeholder="Marketing…"
            autocomplete="off"
            required
          />
        </label>
        <button type="submit">Create drive</button>
        <p v-if="driveError" role="alert">{{ driveError }}</p>
      </form>
    </section>

    <section>
      <h2>Shared with me</h2>
      <p v-if="home.shared.length === 0">Nothing is shared with you directly.</p>
      <ul v-else>
        <li v-for="item in home.shared" :key="item.id">
          <NuxtLink :to="toItemPath(item)">{{ item.name }}</NuxtLink>
          <ShareForm v-if="can({ permission: 'file:share', place: item.place })" :item="item" />
        </li>
      </ul>
    </section>
  </div>
</template>
