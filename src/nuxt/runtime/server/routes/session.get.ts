import { type EventHandler, defineEventHandler } from "nuxt/server";
import type { UnauthState } from "#unauth/types";
import { unauthContext } from "../_internal/context.ts";

const handler: EventHandler<Promise<UnauthState>> = defineEventHandler(
  (event): Promise<UnauthState> => {
    event.res.headers.set("cache-control", "no-store");
    return unauthContext(event).state();
  },
);

export default handler;
