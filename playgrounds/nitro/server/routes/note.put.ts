import { defineHandler, HTTPError } from "nitro";
import { authz } from "#unauth/server";

import { useAccounts } from "../utils/accounts.ts";
import { activeNotebook, notebookChange } from "../utils/notebook.ts";

export default defineHandler(async (event) => {
  event.res.headers.set("Cache-Control", "no-store");
  event.res.errHeaders.set("Cache-Control", "no-store");
  const { user, workspace, view } = await activeNotebook(event);
  const { text } = await notebookChange(event, view);
  const target = authz.place({ notebook: workspace });
  const allowed = await authz.for(event).can("note:edit", target);
  if (allowed === undefined) throw new Error("Missing edit coverage for the active notebook.");
  if (!allowed || workspace !== "personal")
    throw new HTTPError({ status: 403, message: "This notebook is read-only." });
  if (typeof text !== "string" || text.length > 2000)
    throw new HTTPError({ status: 400, message: "Enter at most 2,000 characters." });

  // An old sealed cookie must not recreate a deleted account's note.
  const db = await useAccounts();
  const { rows } = await db.sql<{ rows: { owner: string }[] }>`
    INSERT INTO notes (owner, text) SELECT id, ${text} FROM users WHERE id = ${user.id}
    ON CONFLICT(owner) DO UPDATE SET text = excluded.text RETURNING owner`;
  if (!rows.length) throw new HTTPError({ status: 404, message: "Notebook not available." });
  return { ok: true };
});
