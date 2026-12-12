import { catalogInvalid } from "./errors.ts";

export function closeImplications(
  direct: ReadonlyMap<string, ReadonlySet<string>>,
): Map<string, Set<string>> {
  const implies = new Map<string, Set<string>>();
  const visiting = new Set<string>();
  const frames: ClosureFrame[] = [];
  const open = (permission: string) => {
    visiting.add(permission);
    frames.push({
      permission,
      closure: new Set(),
      next: [...(direct.get(permission) ?? [])],
      index: 0,
    });
  };
  for (const start of direct.keys()) {
    if (!implies.has(start)) open(start);
    for (let frame = frames.at(-1); frame; frame = frames.at(-1)) {
      const next = frame.next[frame.index];
      if (next === undefined) {
        frames.pop();
        visiting.delete(frame.permission);
        implies.set(frame.permission, frame.closure);
        const parent = frames.at(-1);
        if (parent) for (const further of frame.closure) parent.closure.add(further);
        continue;
      }
      frame.index++;
      frame.closure.add(next);
      const known = implies.get(next);
      if (known) {
        for (const further of known) frame.closure.add(further);
        continue;
      }
      if (visiting.has(next)) {
        throw catalogInvalid("The catalog's implications form a cycle.", {
          reason: "cycle",
          at: "implies",
          value: next,
        });
      }
      open(next);
    }
  }

  for (const [above, below] of implies) if (below.size === 0) implies.delete(above);
  return implies;
}

interface ClosureFrame {
  readonly permission: string;
  readonly closure: Set<string>;
  readonly next: readonly string[];
  index: number;
}
