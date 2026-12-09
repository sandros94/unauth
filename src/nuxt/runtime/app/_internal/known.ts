import type { Question } from "unauth/z";
import { localCan } from "#unauth/local";
import type { Permission, UnauthState } from "#unauth/types";
import type { ReadContext } from "./clock.ts";

/**
 * What `state` tells of `question`: the grants it holds when they cover the place, else the
 * answers, `false` for nobody, `undefined` when nothing is known. `context.onAged` is called when the
 * grants answered though they are too old.
 */
export function knownCan(
  state: UnauthState,
  question: Question<Permission>,
  context: ReadContext,
): boolean | undefined {
  if (state.user === null) return false;
  return (
    localCan(state, question, context) ??
    state.answers?.[question.place ?? "/"]?.[question.permission]
  );
}

/** Writes `answers`, whether each of `questions` is allowed in that order, into `state`. */
export function remember(
  state: UnauthState,
  questions: readonly Question<Permission>[],
  answers: readonly boolean[],
): void {
  const known = (state.answers ??= {});
  questions.forEach(({ permission, place = "/" }, index) => {
    (known[place] ??= {})[permission] = answers[index] ?? false;
  });
}
