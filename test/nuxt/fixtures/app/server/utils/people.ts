import type { Statement } from "unauth/z";

interface Person {
  role: string;
  disabled: boolean;
}

const people = new Map<string, Person>([
  ["ada", { role: "admin", disabled: false }],
  ["bo", { role: "editor", disabled: false }],
  ["cy", { role: "reader", disabled: false }],
]);

export function findPerson(name: string): Person | undefined {
  return people.get(name);
}

export function statementsOf(subject: string): Statement[] {
  const person = people.get(subject);
  if (person === undefined || person.disabled) return [];

  return [{ kind: "assign", subject, value: person.role, place: "/" }];
}
