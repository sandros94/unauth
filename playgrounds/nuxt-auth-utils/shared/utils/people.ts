import type { Preset } from "#unauth/types";

export interface Person {
  name: string;
  role: Preset;
}

export const people: readonly Person[] = [
  { name: "admin", role: "admin" },
  { name: "erin", role: "editor" },
  { name: "alex", role: "author" },
  { name: "rose", role: "reader" },
];
