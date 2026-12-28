import { createUseFetch } from "#app/composables/fetch";
import { fetchAccess } from "#unauth/addons";

export const useChatFetch = createUseFetch({ addons: [fetchAccess] });
