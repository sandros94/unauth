export default defineNuxtRouteMiddleware(async (to) => {
  const { permission } = to.meta;
  if (permission === undefined) return;

  const { can } = await usePermissions([{ permission }]);
  if (!can({ permission })) return navigateTo("/");
});
