import { placeKey } from "unauth/z";

export default defineNuxtRouteMiddleware(async (to) => {
  const { permission } = to.meta;
  if (permission === undefined) return;

  const server = String(to.params.server);
  const place = placeKey({ server });
  const questions = (typeof permission === "string" ? [permission] : permission).map((each) => ({
    permission: each,
    place,
  }));
  const { can } = await usePermissions(questions);
  if (!questions.some((question) => can(question))) return navigateTo(`/servers/${server}`);
});
