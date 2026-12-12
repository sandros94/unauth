export function useResources() {
  const requestFetch = useRequestFetch();

  return useAuthAsyncData("resources", () => requestFetch("/api/resources"), {
    default: () => [],
  });
}
