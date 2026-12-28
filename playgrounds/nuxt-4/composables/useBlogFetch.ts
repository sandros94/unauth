import { createUseFetch } from "#app/composables/fetch";
import { fetchAccess } from "#unauth/addons";

export const useBlogFetch = createUseFetch({ addons: [fetchAccess] });
