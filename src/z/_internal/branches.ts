import { isRecord } from "../../_internal/shared.ts";
import { type Catalog, indexOfCatalog } from "../catalog.ts";
import { type MixedEvidence, grantOf, type grantReader } from "../grants.ts";
import type { Target } from "../question.ts";
import { checkFields, knownValue, rulePlace } from "../rules.ts";
import type { Permission, Rule, Time } from "../types.ts";
import { malformed } from "./refuse.ts";
import {
  type Assignment,
  type Exclusions,
  type LinkIndex,
  type Sources,
  readLinks,
} from "./routes.ts";

type Input = Pick<MixedEvidence, "rules" | "links" | "branches">;

export interface Question extends Target {
  subject: string;
  target: Permission;
  chain: Set<string>;
  at: Time;
  links?: LinkIndex;
  snapshot: ReturnType<typeof grantReader>;
}

interface Layer {
  assignments: Assignment[];
  denied: Set<Permission>;
  excluded: Exclusions;
  blocker?: Rule;
  sources?: Sources;
  children: Layer[];
  seen?: { scope: Set<Permission>; excluded: Exclusions }[];
}

/** Read every branch before relying on any answer. Even a blocked sibling may require refusal. */
export function readBranches(
  catalog: Catalog,
  evidence: MixedEvidence,
  question: Question,
): Layer | undefined {
  const { target, scope, matches, chain, at } = question;
  const { roles } = indexOfCatalog(catalog);

  function readLayer(input: Input): Layer {
    if (!Array.isArray(input.rules)) malformed("rules");
    if (input.branches !== undefined && !Array.isArray(input.branches)) malformed("branches");
    const sources = readLinks(input.links, question.links);
    const assignments: Assignment[] = [];
    const excluded: Exclusions = new Map();
    const denied = new Set<Permission>();
    let blocker: Rule | undefined;
    for (const row of input.rules) {
      const key = rulePlace(row);
      if (!chain.has(key) || !knownValue(catalog, row.value)) continue;
      const starts = matches.get(row.value) ?? roles.get(row.value)?.direct.intersection(scope);
      if (!starts?.size) continue;
      const source = checkFields(row);
      if (row.notBefore !== undefined && at < row.notBefore) continue;
      if (row.expiresAt !== undefined && at >= row.expiresAt) continue;

      // All keys here are on one chain. Length orders them exactly as depth does.
      if (row.kind === "assign") {
        assignments.push({ row, source, depth: key.length, starts });
      } else if (row.kind === "deny") {
        if (starts.has(target)) blocker ??= row;
        for (const current of starts) denied.add(current);
      } else {
        const cuts = excluded.get(source) ?? new Map<Permission, number>();
        for (const current of starts) {
          cuts.set(current, Math.max(key.length, cuts.get(current) ?? 0));
        }
        excluded.set(source, cuts);
      }
    }
    return { assignments, excluded, denied, blocker, sources, children: [] };
  }

  const root = readLayer(evidence);
  if (!evidence.branches?.length) return root;

  // Reusing a branch is valid. A branch containing itself has no enclosing order.
  const stack: { input: Input; layer: Layer; next: number }[] = [
    { input: evidence, layer: root, next: 0 },
  ];
  let covered = true;
  const active = new Set<Input>([evidence]);
  const loaded = new Map<Input, Layer>([[evidence, root]]);
  while (true) {
    const frame = stack.at(-1);
    if (!frame) return covered ? root : undefined;
    const { branches } = frame.input;
    if (!branches || frame.next === branches.length) {
      // Children have already been checked, including coverage and refusals. Restrictions
      // in an assignment-free subtree cannot affect a parent or sibling.
      if (frame.layer.children.length) {
        frame.layer.children = frame.layer.children.filter(
          (child) => child.assignments.length || child.children.length,
        );
      }

      active.delete(frame.input);
      stack.pop();
      continue;
    }

    const child = branches[frame.next++];
    if (!isRecord(child)) malformed("branches");
    if (child.subject !== undefined) malformed("subject");
    if (child.at !== undefined) malformed("at");
    const input =
      child.grants === undefined ? child : question.snapshot(grantOf(child), target, chain);
    if (!input) {
      // A miss prevents a decision, but it must not hide a refusal in another branch.
      covered = false;
      continue;
    }
    if (active.has(input)) malformed("branches");
    let layer = loaded.get(input);
    if (layer) {
      layer.seen ??= [];
    } else {
      layer = readLayer(input);
      loaded.set(input, layer);
      active.add(input);
      stack.push({ input, layer, next: 0 });
    }
    frame.layer.children.push(layer);
  }
}

/** Combine only restrictions that govern this use of the branch. */
export function enter(
  layer: Layer,
  scope: Set<Permission>,
  outer: Exclusions,
): Exclusions | undefined {
  const local = layer.excluded;
  let excluded = local.size ? local : outer;
  if (outer.size && local.size) {
    excluded = new Map(outer);
    for (const [source, cuts] of local) {
      const merged = new Map(outer.get(source));
      for (const [vertex, depth] of cuts) {
        merged.set(vertex, Math.max(depth, merged.get(vertex) ?? 0));
      }
      excluded.set(source, merged);
    }
  }

  // Only shared branches need a history. A wider search covers this continuation
  // if it also imposed no stronger exclusion on any subject along any route.
  if (layer.seen) {
    for (const prior of layer.seen) {
      if (scope !== prior.scope && !scope.isSubsetOf(prior.scope)) continue;
      if (excluded === prior.excluded || coversCuts(excluded, prior.excluded)) return undefined;
    }
    layer.seen.push({ scope, excluded });
  }
  return excluded;
}

function coversCuts(current: Exclusions, prior: Exclusions): boolean {
  for (const [source, cuts] of prior) {
    const other = current.get(source);
    if (!other) return false;
    for (const [vertex, depth] of cuts) if ((other.get(vertex) ?? 0) < depth) return false;
  }
  return true;
}
