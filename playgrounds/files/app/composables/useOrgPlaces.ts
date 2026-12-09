export function useOrgPlaces() {
  const { user } = useUserSession();

  return {
    org: computed(() => (user.value?.org ? orgPlace(user.value.org) : undefined)),
    admin: computed(() => (user.value?.org ? adminPlace(user.value.org) : undefined)),
  };
}
