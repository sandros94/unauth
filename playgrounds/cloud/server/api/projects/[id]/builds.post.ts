import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const user = await requireUser(event);
  const project = await requireResource(getRouterParam(event, "id") ?? "", "project");

  await authorize(event, { permission: "build:run", place: project.place }, { fresh: true });

  return startOperation(project, "build", user);
});
