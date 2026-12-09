import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const user = await requireUser(event);
  const service = await requireResource(getRouterParam(event, "id") ?? "", "service");

  await authorize(event, { permission: "service:deploy", place: service.place }, { fresh: true });

  return startOperation(service, "deploy", user);
});
