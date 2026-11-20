import { describe, expect, it } from "vitest";
import { ask } from "../../../src/z/ask.ts";
import { type CatalogData, defineCatalog } from "../../../src/z/catalog.ts";
import { assertGrants, could, diverged, issueGrants } from "../../../src/z/grants.ts";
import { packCatalog } from "../../../src/z/pack.ts";
import { placeChain, placeRange } from "../../../src/z/place.ts";
import { unpackCatalog } from "../../../src/z/unpack.ts";
import { validateRole, validateStatement } from "../../../src/z/validate.ts";
import { cases } from "../../../src/z/conformance/cases.ts";
import { runConformance } from "../../../src/z/conformance/run.ts";
import type { Engine } from "../../../src/z/conformance/engine.ts";

function packedThroughJson(data: CatalogData) {
  const packed = JSON.parse(JSON.stringify(packCatalog(defineCatalog(data)))) as ReturnType<
    typeof packCatalog
  >;
  return unpackCatalog(packed);
}

const packed: Engine = {
  defineCatalog: packedThroughJson,
  ask,
  could,
  diverged,
  assertGrants,
  issueGrants,
  placeChain,
  placeRange,
  validateStatement: (catalog, value, options) => validateStatement(catalog, value, options).issues,
  validateRole: (catalog, value, options) => validateRole(catalog, value, options).issues,
};

describe("the conformance suite with every catalog packed, through JSON and unpacked", () => {
  it("passes", () => {
    const report = runConformance(packed, cases);
    expect(report.failed).toEqual([]);
    expect(report.passed.length).toBeGreaterThan(0);
  });
});
