import { type ObjectPlugin, type Plugin, defineNuxtPlugin } from "#app";
import { useUserSession } from "../composables/session.ts";

const plugin: Plugin & ObjectPlugin = defineNuxtPlugin({
  name: "unauth:session",
  enforce: "pre",
  async setup(nuxtApp) {
    const { payload } = nuxtApp;
    if (!payload.serverRendered) {
      await useUserSession().refresh();
      return;
    }
    if (payload.prerenderedAt !== undefined) {
      const { refresh } = useUserSession();
      nuxtApp.hook("app:mounted", refresh);
    }
  },
});

export default plugin;
