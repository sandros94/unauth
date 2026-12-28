import { createUseFetch } from "#app/composables/fetch";
import { fetchAccess } from "#unauth/addons";

export const useCheckedFetch = createUseFetch({ addons: [fetchAccess] });
