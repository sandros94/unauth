import type { StoredRole, SubjectStatements } from "unauth/z";
import { type StatementsReader, questionsChain, readStatements } from "./statements.ts";
import { requestSeconds } from "./time.ts";

/**
 * A reader of the statements whose reads serve every later question of the same request: a list is
 * answered from what was read when every key of its chain was, and only the keys not read yet
 * are read. Each read takes every value at its keys, so that it holds what any later question
 * there asks. Every read is made for the time of the request, and every decision from them is
 * made at it. For the render path alone: made for one request, it never outlives it.
 */
export function sharedReads(): StatementsReader {
  const reads: KeysRead[] = [];
  return {
    async read(event, subject, questions) {
      const chain = questionsChain(questions);
      const held = reads.filter((read) => read.subject === subject);
      const missing = chain.filter((key) => !held.some((read) => read.keys.has(key)));
      if (missing.length > 0) {
        const read: KeysRead = {
          subject,
          keys: new Set(missing),
          read: readStatements(event, subject, {
            for: "question",
            at: requestSeconds(event),
            chain: missing,
            under: [],
          }),
        };
        reads.push(read);
        read.read.catch(() => reads.splice(reads.indexOf(read), 1));
        held.push(read);
      }
      const parts = held.filter((read) => chain.some((key) => read.keys.has(key)));
      return joined(subject, parts);
    },
  };
}

interface KeysRead {
  subject: string;
  /** The keys it read every statement at. */
  keys: Set<string>;
  read: Promise<SubjectStatements>;
}

async function joined(subject: string, parts: KeysRead[]): Promise<SubjectStatements> {
  const reads = await Promise.all(parts.map(({ read }) => read));
  if (reads.length === 1 && reads[0]) return reads[0];
  const roles = new Map<string, StoredRole>();
  for (const read of reads) {
    for (const role of read.roles ?? []) if (!roles.has(role.name)) roles.set(role.name, role);
  }
  return {
    subject,
    statements: reads.flatMap(({ statements }, index) =>
      statements.filter(({ place = "/" }) => parts[index]?.keys.has(place)),
    ),
    ...(roles.size > 0 ? { roles: [...roles.values()] } : {}),
  };
}
