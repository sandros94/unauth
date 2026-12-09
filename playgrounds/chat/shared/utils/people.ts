export interface Person {
  id: string;
  name: string;
  about: string;
}

export const people: readonly Person[] = [
  { id: "alice", name: "Alice", about: "admin of Acme, member of Globex" },
  { id: "bob", name: "Bob", about: "member of Acme and Initech" },
  { id: "carol", name: "Carol", about: "member of Acme" },
  { id: "dave", name: "Dave", about: "moderator of Acme, in quarantine" },
  { id: "erin", name: "Erin", about: "member of Acme" },
  { id: "frank", name: "Frank", about: "moderator of Acme" },
  { id: "gina", name: "Gina", about: "member of Acme and Globex" },
];
