import { defineHandler } from "nuxt/server";
import { db } from "../db";
import { requireResource, withPolicy } from "../utils/access";
import { invalidInput, readForm, requireText } from "../utils/http";

export default defineHandler(async (event) => {
  const fields = await readForm(event);
  const id = requireText(fields.id);
  const { operation } = fields;

  return withPolicy(event, ({ assertAccess, name, at }) => {
    const { place, kind } = requireResource(id);
    if (operation === "upload" && kind === "bucket") {
      assertAccess("bucket:write", place);
      const key = requireText(fields.name, 200);
      const text = requireText(fields.text, 20000);
      db.prepare(
        `INSERT INTO objects VALUES (?,?,?) ON CONFLICT(bucket,name) DO UPDATE SET body=excluded.body`,
      ).run(id, key, text);
    } else if (operation === "delete" && kind === "project") {
      assertAccess("project:delete", place);
      db.prepare("DELETE FROM resources WHERE place=? OR (place>=? AND place<?)").run(
        place,
        place + "/",
        place + "0",
      );
    } else if (
      (operation === "build" && kind === "project") ||
      (operation === "deploy" && kind === "service")
    ) {
      assertAccess(operation === "build" ? "build:run" : "service:deploy", place);
      db.prepare("INSERT INTO operations(resource,actor,operation,at) VALUES (?,?,?,?)").run(
        id,
        name,
        operation,
        Math.round(at * 1000),
      );
    } else {
      throw invalidInput("Choose an operation for this resource type.");
    }
    return { id, operation };
  });
});
