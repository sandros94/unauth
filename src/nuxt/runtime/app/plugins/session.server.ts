import { type ObjectPlugin, type Plugin, defineNuxtPlugin, useRequestEvent } from "#app";
import type { RequestEventContext } from "nuxt/schema";
import type { UnauthContext } from "#unauth/types";
import { unauthState } from "../composables/session.ts";

const plugin: Plugin & ObjectPlugin = defineNuxtPlugin({
  name: "unauth:session",
  enforce: "pre",
  async setup() {
    const context: RequestEventContext | undefined = useRequestEvent()?.context;
    const unauth: UnauthContext | undefined = context?.unauth;
    const { state, ready } = unauthState();
    state.value = (await unauth?.state()) ?? { user: null };
    ready.value = true;
  },
});

export default plugin;
