import { defineHandler, HTTPError } from "nitro";
import { authz } from "#unauth/server";

import { useAccounts } from "../utils/accounts.ts";
import { activeNotebook } from "../utils/notebook.ts";

const preview = authz.related(["note:read", "note:edit"]);

export default defineHandler(async (event) => {
  event.res.headers.set("Cache-Control", "no-store");
  event.res.errHeaders.set("Cache-Control", "no-store");
  const { user, workspace, view } = await activeNotebook(event);
  const target = authz.place({ notebook: workspace });
  const [canRead, canEdit] = await authz.for(event).can(preview, target);
  if (canRead === undefined) throw new Error("Missing read coverage for the active notebook.");
  if (!canRead) throw new HTTPError({ status: 404, message: "Notebook not available." });

  if (workspace === "example") {
    return { workspace, view, text: "Switch to your personal notebook to write a note.", canEdit };
  }
  const db = await useAccounts();
  const { rows } = await db.sql<{ rows: { text: string | null }[] }>`
    SELECT notes.text FROM users LEFT JOIN notes ON notes.owner = users.id WHERE users.id = ${user.id}`;
  if (!rows[0]) throw new HTTPError({ status: 404, message: "Notebook not available." });
  return { workspace, view, text: rows[0].text ?? "", canEdit };
});
