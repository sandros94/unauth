import { describe, expect, it } from "vitest";
import { orderDependencies } from "../../../src/z/_internal/dependencies.ts";

describe("orderDependencies", () => {
  it("visits shared dependencies once and keeps every declared shortcut", () => {
    const graph = new Map([
      ["r:abc", ["r:jkl", "r:klj", "r:xyz"]],
      ["r:jkl", ["r:xyz"]],
      ["r:klj", ["r:xyz"]],
      ["r:xyz", []],
      ["t:abc", []],
    ]);
    const original = structuredClone(graph);

    const result = orderDependencies(graph);

    if ("cycle" in result) throw new Error(result.cycle);
    expect(result.order).toHaveLength(graph.size);
    expect(new Set(result.order)).toEqual(new Set(graph.keys()));
    for (const [source, targets] of graph) {
      for (const target of targets) {
        expect(result.order.indexOf(target)).toBeLessThan(result.order.indexOf(source));
      }
    }
    expect(graph).toEqual(original);
  });

  it("accepts an empty vocabulary", () => {
    expect(orderDependencies(new Map())).toEqual({ order: [] });
  });

  it("reports a vertex on the cycle, not an unrelated or dependent vertex", () => {
    const result = orderDependencies(
      new Map([
        ["empty", []],
        ["root", ["a"]],
        ["a", ["b"]],
        ["b", ["a"]],
      ]),
    );
    if (!("cycle" in result)) throw new Error("Expected a cycle");
    expect(["a", "b"]).toContain(result.cycle);
  });

  it("does not depend on the call stack for long chains or cycles", () => {
    const size = 20_000;
    const graph = new Map<string, string[]>();
    for (let i = 0; i < size; i++) graph.set(`r:p${i}`, i + 1 < size ? [`r:p${i + 1}`] : []);

    const result = orderDependencies(graph);
    graph.set(`r:p${size - 1}`, ["r:p0"]);

    if ("cycle" in result) throw new Error(result.cycle);
    expect(result.order).toHaveLength(size);
    expect(result.order[0]).toBe(`r:p${size - 1}`);
    expect(orderDependencies(graph)).toHaveProperty("cycle");
  });
});
