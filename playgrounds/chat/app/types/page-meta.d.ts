import type { Permission } from "#unauth/types";

declare module "#app" {
  interface PageMeta {
    permission?: Permission | readonly Permission[];
  }
}
