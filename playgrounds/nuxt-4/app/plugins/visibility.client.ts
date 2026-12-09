export default defineNuxtPlugin(() => {
  const { refresh } = useUserSession();

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") void refresh();
  });
});
