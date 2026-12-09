export interface Person {
  name: string;
  about: string;
}

export const people: readonly Person[] = [
  { name: "alice", about: "org admin of Acme, manager of the Company drive, manages every drive" },
  { name: "bob", about: "staff, in Finance (billing)" },
  { name: "carol", about: "staff, editor of Plans" },
  { name: "dave", about: "staff, viewer of Plans, commenter on Brief" },
  { name: "erin", about: "guest outside Acme, viewer of Roadmap" },
  { name: "frank", about: "staff" },
  { name: "grace", about: "org admin of Acme" },
  { name: "henry", about: "staff, denied reading in HR" },
  { name: "irene", about: "staff, in HR (editor of HR)" },
  { name: "judy", about: "staff, in Design (editor of Design), manager of Labs" },
];

export const teams: readonly { id: string; name: string }[] = [
  { id: "team:staff", name: "Staff" },
  { id: "team:finance", name: "Finance" },
  { id: "team:design", name: "Design" },
  { id: "team:hr", name: "HR" },
];

export const shareRoles = ["viewer", "commenter", "editor", "manager"] as const;

export type ShareRole = (typeof shareRoles)[number];

export const platformRoles = ["org-admin", "billing"] as const;

export type PlatformRole = (typeof platformRoles)[number];
