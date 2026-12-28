import { defineHandler, HTTPError } from "nitro";
import { authz, session } from "#unauth/server";

import { passwordInput, registerPassword } from "../utils/accounts.ts";
import { openNotebook } from "../utils/session.ts";

export default defineHandler(async (event) => {
  const { username, password } = await passwordInput(event);
  if (username.length > 100)
    throw new HTTPError({ status: 400, message: "Choose a username of up to 100 characters." });
  const user = await registerPassword(username, password);

  await session.create(event, openNotebook(authz, { id: user.id, name: username }, "personal"));
  return session.public(event);
});
