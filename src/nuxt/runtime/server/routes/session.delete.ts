import { type EventHandler, defineEventHandler } from "nuxt/server";
import type { UnauthState } from "#unauth/types";
import { clearUserSession } from "../utils/user.ts";

const handler: EventHandler<Promise<UnauthState>> = defineEventHandler(
  async (event): Promise<UnauthState> => {
    event.res.headers.set("cache-control", "no-store");
    await clearUserSession(event);
    return { user: null };
  },
);

export default handler;
