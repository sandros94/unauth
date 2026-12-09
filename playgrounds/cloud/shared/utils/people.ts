export interface Person {
  name: string;
  about: string;
}

export const people: readonly Person[] = [
  { name: "olivia", about: "owner of acme, manages roles" },
  { name: "sam", about: "manages access on acme" },
  { name: "erin", about: "editor on the eng folder" },
  { name: "carl", about: "contractor, editor on web-prod" },
  { name: "cora", about: "contractor, editor on web-prod" },
  { name: "mia", about: "operator on the ops folder" },
  { name: "rita", about: "release-manager on the web folder" },
  { name: "pia", about: "release-manager on web-stage" },
  { name: "wes", about: "in web-team, editor on the web folder" },
  { name: "dora", about: "editor on the data folder" },
  { name: "max", about: "member of acme" },
  { name: "gina", about: "guest from outside acme" },
];
