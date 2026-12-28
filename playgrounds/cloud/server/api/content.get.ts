import { defineHandler, createError, getQuery } from "nuxt/server";
import { db } from "../db";
import { requireResource, withPolicy } from "../utils/access";
import { invalidInput, requireText } from "../utils/http";

export default defineHandler((event) =>
  withPolicy(event, ({ assertAccess }) => {
    const query = getQuery(event);
    const { id, kind, place } = requireResource(requireText(query.id));
    if (kind === "secret") {
      assertAccess("secret:access", place);
      return db.prepare("SELECT value AS text FROM secrets WHERE id=?").get(id) as { text: string };
    }
    if (kind !== "bucket") throw invalidInput("Select a secret or bucket.");
    assertAccess("object:read", place);
    const object = db
      .prepare("SELECT body AS text FROM objects WHERE bucket=? AND name=?")
      .get(id, requireText(query.name, 200));
    if (!object) throw createError({ status: 404, message: "Object not found. Check the name." });
    return object as { text: string };
  }),
);
