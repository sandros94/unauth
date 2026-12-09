import { defineEventHandler, getRouterParam } from "nuxt/server";
import { placeRange } from "unauth/z";

export default defineEventHandler(async (event) => {
  const project = await requireResource(getRouterParam(event, "id") ?? "", "project");

  await authorize(event, { permission: "project:delete", place: project.place }, { fresh: true });

  const { after, before } = placeRange(project.place);
  await inTransaction((run) => {
    for (const table of ["resources", "statements"]) {
      run(
        `DELETE FROM ${table} WHERE place = ? OR (place > ? AND place < ?)`,
        project.place,
        after,
        before,
      );
    }
  });

  return project;
});
