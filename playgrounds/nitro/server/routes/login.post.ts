import { HTTPError, defineHandler } from "nitro";
import { authz, session } from "#unauth/server";

import { passwordInput, verifyPassword } from "../utils/accounts.ts";
import { openNotebook } from "../utils/session.ts";

export default defineHandler(async (event) => {
  const { username, password } = await passwordInput(event);
  const user = await verifyPassword(username, password);
  if (user === undefined) throw new HTTPError({ status: 401, message: "Wrong user or password" });

  await session.create(event, openNotebook(authz, { id: user.id, name: username }, "personal"));
  return session.public(event);
});
