declare module "#auth-utils" {
  interface User {
    id: string;
    name: string;
  }
  interface UserSession {
    roles?: string[];
  }
}

declare module "#unauth/types" {
  interface User {
    name: string;
  }
}

export type { User } from "#unauth/types";
