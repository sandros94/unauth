import { HTTPError, defineHandler } from "nitro";
import { session } from "#unauth/server";

export default defineHandler(async (event) => {
  await session.require(event);
  await session.clear(event);
  throw new HTTPError({ status: 401, message: "Session cleared. Sign in again." });
});
