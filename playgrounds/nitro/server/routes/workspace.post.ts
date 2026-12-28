import { defineHandler, HTTPError } from "nitro";
import { authz, sessionUpdate } from "#unauth/server";

import { activeNotebook, notebookChange } from "../utils/notebook.ts";
import { openNotebook } from "../utils/session.ts";

export default defineHandler(async (event) => {
  const { user, view } = await activeNotebook(event);
  const { workspace } = await notebookChange(event, view);
  if (workspace !== "personal" && workspace !== "example")
    throw new HTTPError({ status: 400, message: "Choose a notebook." });

  const { data, grants } = openNotebook(authz, user, workspace);
  await sessionUpdate(event, { data, grants });
  return { workspace };
});
