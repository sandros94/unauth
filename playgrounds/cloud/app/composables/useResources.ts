import type { RequestEventContext } from "nuxt/schema";

export function useResources() {
  const requestContext: RequestEventContext | undefined = useRequestEvent()?.context;

  return useAuthAsyncData(
    "resources",
    () => (requestContext?.cloud ? requestContext.cloud.resources() : $fetch("/api/resources")),
    { default: () => [] },
  );
}
