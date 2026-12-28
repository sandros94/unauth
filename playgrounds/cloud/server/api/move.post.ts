import { defineHandler } from "nuxt/server";
import { place as preparePlace } from "unauth/z";
import { db } from "../db";
import { requireResource, withPolicy } from "../utils/access";
import { forbidden, invalidInput, readForm, requireText } from "../utils/http";

export default defineHandler(async (event) => {
  const fields = await readForm(event);
  const id = requireText(fields.id);
  const to = requireText(fields.to);

  return withPolicy(event, ({ answers, catalog }) => {
    const source = requireResource(id);
    const parent = requireResource(to);
    const can = answers(
      [source, parent].map(({ place }) => ({ place, permissions: ["resource:move"] })),
    );
    if (!can("resource:move", source.place) || !can("resource:move", parent.place))
      throw forbidden();
    if (
      (source.kind !== "folder" && source.kind !== "project") ||
      (parent.kind !== "org" && parent.kind !== "folder")
    )
      throw invalidInput("Move a folder or project to a folder or the organization.");
    if (preparePlace(catalog, parent.place).chain.includes(source.place))
      throw invalidInput("Choose a destination outside this folder.");

    // Reuse the canonical final segment. Rules stay attached to stable resource IDs.
    const from = source.place;
    const next = preparePlace(catalog, parent.place + from.slice(from.lastIndexOf("/"))).key;
    db.prepare(`UPDATE resources SET place=? || substr(place,?)
      WHERE place=? OR (place>=? AND place<?)`).run(
      next,
      from.length + 1,
      from,
      from + "/",
      from + "0",
    );
    return { id };
  });
});
