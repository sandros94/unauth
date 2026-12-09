declare module "#unauth/types" {
  interface User {
    name: string;
    org?: string;
  }
}

export type { User } from "#unauth/types";
