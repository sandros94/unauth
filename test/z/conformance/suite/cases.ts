import { catalogCases } from "./cases/catalog.ts";
import { ageCases } from "./cases/grants/age.ts";
import { copyCases } from "./cases/grants/copies.ts";
import { definitionCases } from "./cases/grants/definitions.ts";
import { divergedCases } from "./cases/grants/diverged.ts";
import { formCases } from "./cases/grants/form.ts";
import { malformedCases } from "./cases/grants/malformed.ts";
import { nameCases } from "./cases/grants/names.ts";
import { printedCases } from "./cases/grants/printed.ts";
import { timeCases } from "./cases/grants/times.ts";
import { toleranceCases } from "./cases/grants/tolerance.ts";
import { unreadCases } from "./cases/grants/unread.ts";
import { placeCases } from "./cases/place.ts";
import { roleCases } from "./cases/role.ts";
import { statementCases } from "./cases/statement.ts";
import { appendixScenarios } from "./scenarios/appendix.ts";
import { catalogScenarios } from "./scenarios/catalog.ts";
import { clockScenarios } from "./scenarios/clock.ts";
import { decisionScenarios } from "./scenarios/decision.ts";
import { depthScenarios } from "./scenarios/depth.ts";
import { grantsScenarios } from "./scenarios/grants.ts";
import { handedScenarios } from "./scenarios/handed.ts";
import { roleScenarios } from "./scenarios/roles.ts";
import type { Cases, GrantsCase, Scenario } from "./types.ts";

/**
 * Every scenario: decisions first, then statements handed beside what a question reads, then
 * roles, then grants, then grants read under a clock tolerance by a clock that runs behind or ahead, then
 * grants read under another catalog, then roles and implications thousands deep, then the model's
 * Appendix A.
 */
export const scenarios: readonly Scenario[] = [
  ...decisionScenarios,
  ...handedScenarios,
  ...roleScenarios,
  ...grantsScenarios,
  ...clockScenarios,
  ...catalogScenarios,
  ...depthScenarios,
  ...appendixScenarios,
];

/**
 * Every grants object written by hand: those the model prints, the checks of their form, grants
 * that fail one where a read looks and where it does not, times and role names as the model
 * spells them, preset copies under the presets of issue or others, roles read from their
 * definitions, grants read under another catalog, grants read under a clock tolerance, before
 * their issue and after an end, and grants read under a maximum age.
 */
export const grantsCases: readonly GrantsCase[] = [
  ...printedCases,
  ...formCases,
  ...malformedCases,
  ...unreadCases,
  ...timeCases,
  ...nameCases,
  ...copyCases,
  ...definitionCases,
  ...divergedCases,
  ...toleranceCases,
  ...ageCases,
];

/** Every case of the model, as `runConformance` takes them. */
export const cases: Cases = {
  scenarios,
  catalogCases,
  placeCases,
  grantsCases,
  statementCases,
  roleCases,
};
