export default defineNitroPlugin(() => {
  sessionHooks.hook("fetch", async (session) => {
    if (session.user) session.roles = await listRoles(session.user.id, { at: Date.now() / 1000 });
  });
});
