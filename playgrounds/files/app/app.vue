<script setup lang="ts">
const { user, clear } = useUserSession();

const { admin } = useOrgPlaces();
const { can } = await usePermissions(() => {
  const place = admin.value;
  return place ? platformActions.map((permission) => ({ permission, place })) : [];
});

async function signOut() {
  await clear();
  await navigateTo("/login");
}
</script>

<template>
  <div class="files">
    <header>
      <nav>
        <NuxtLink to="/">Files</NuxtLink>
        <NuxtLink v-if="admin && can({ permission: 'billing:read', place: admin })" to="/billing">
          Billing
        </NuxtLink>
        <NuxtLink v-if="admin && can({ permission: 'member:manage', place: admin })" to="/members">
          Members
        </NuxtLink>
      </nav>
      <p v-if="user">
        Signed in as <strong>{{ user.name }}</strong><span v-if="!user.org"> (guest)</span>
        <button type="button" @click="signOut()">Sign out</button>
      </p>
    </header>
    <main>
      <NuxtPage />
    </main>
  </div>
</template>

<style>
.files {
  font-family: system-ui, sans-serif;
  max-width: 60rem;
  margin: 1.5rem auto;
  padding: 0 1rem;
}

.files header {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  border-bottom: 1px solid #ccc;
}

.files nav {
  display: flex;
  gap: 1rem;
}

.files section {
  border-top: 1px solid #ccc;
  margin-top: 1rem;
}

.files .choice {
  display: block;
}

.files .muted {
  color: #666;
}
</style>
