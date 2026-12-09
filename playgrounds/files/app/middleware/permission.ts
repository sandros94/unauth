export default defineNuxtRouteMiddleware(async (to) => {
  const { permission } = to.meta;
  if (permission === undefined) return;

  const { user } = useUserSession();
  const org = user.value?.org;
  if (org === undefined) return navigateTo("/");

  const question = { permission, place: adminPlace(org) };
  const { can } = await usePermissions([question]);
  if (!can(question)) return navigateTo("/");
});
