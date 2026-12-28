/** Order already declared references without expanding the graph or removing shortcuts. */
export function orderDependencies<T extends string | object>(
  graph: ReadonlyMap<T, readonly T[]>,
): { order: T[] } | { cycle: T } {
  const order: T[] = [];
  const active = new Set<T>();
  const done = new Set<T>();
  const stack: { name: T; next: number }[] = [];

  for (const name of graph.keys()) {
    if (done.has(name)) continue;
    stack.push({ name, next: 0 });
    active.add(name);

    while (true) {
      const current = stack.at(-1);
      if (!current) break;
      const child = graph.get(current.name)?.[current.next++];

      if (child === undefined) {
        stack.pop();
        active.delete(current.name);
        done.add(current.name);
        order.push(current.name);
        continue;
      }

      if (active.has(child)) return { cycle: child };
      if (done.has(child)) continue;
      stack.push({ name: child, next: 0 });
      active.add(child);
    }
  }

  return { order };
}
