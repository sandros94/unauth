import { type EventHandler, defineEventHandler } from "nuxt/server";
import { unauthContext } from "./_internal/context.ts";

const handler: EventHandler<void> = defineEventHandler((event) => {
  unauthContext(event);
});

export default handler;
