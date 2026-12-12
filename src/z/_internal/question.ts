import { isRecord } from "../../_internal/shared.ts";
import type { CompiledCatalog } from "./compiled.ts";
import { malformed, questionInvalid } from "./errors.ts";
import { assertQuestionPermission } from "./permissions.ts";
import { checkPlace } from "./structure.ts";

export interface ReadAsked {
  readonly permission: string;
  readonly place: string;
}

export function readAsked(catalog: CompiledCatalog, question: unknown): ReadAsked {
  if (!isRecord(question)) {
    throw malformed("The question is not in its shape.", { what: "question", value: question });
  }
  const { permission, place } = question;
  if (typeof permission !== "string" || permission === "") throw questionInvalid("empty");
  return {
    permission: assertQuestionPermission(catalog, permission),
    place: checkPlace(catalog, place),
  };
}
