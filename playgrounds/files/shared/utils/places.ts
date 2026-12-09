import { placeKey } from "unauth/z";

export function orgPlace(orgId: string): string {
  return placeKey({ org: orgId });
}

export function adminPlace(orgId: string): string {
  return placeKey({ area: "admin" }, { under: orgPlace(orgId) });
}
