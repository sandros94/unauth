<script setup lang="ts">
definePageMeta({ middleware: "permission", permission: "billing:read" });

const { admin } = useOrgPlaces();
const { can } = await usePermissions(() =>
  admin.value ? [{ permission: "billing:read", place: admin.value }] : [],
);
const { data: billing } = await useAuthFetch("/api/billing", {
  enabled: () =>
    admin.value !== undefined && can({ permission: "billing:read", place: admin.value }),
});
</script>

<template>
  <div v-if="billing">
    <h1>Billing of {{ billing.org }}</h1>
    <p>Plan: {{ billing.plan }}</p>
    <p>Invoice for {{ billing.invoice.period }}: {{ billing.invoice.total }}</p>
  </div>
</template>
