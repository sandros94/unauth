import { type MaybeRefOrGetter, onScopeDispose, toValue } from "vue";
import type { NuxtApp } from "#app";
import type { Question } from "unauth/z";
import type { Permission } from "#unauth/types";

/** Keeps `questions` among the mounted questions of `nuxtApp` until the current effect scope ends. */
export function mountQuestions(
  nuxtApp: NuxtApp,
  questions: MaybeRefOrGetter<readonly Question<Permission>[]>,
): void {
  const entry = { questions };
  let entries = mounted.get(nuxtApp);
  if (entries === undefined) {
    entries = new Set();
    mounted.set(nuxtApp, entries);
  }
  entries.add(entry);

  const held = entries;
  onScopeDispose(() => held.delete(entry));
}

/** The current value of every list of questions mounted in `nuxtApp`, joined. */
export function mountedQuestions(nuxtApp: NuxtApp): Question<Permission>[] {
  return [...(mounted.get(nuxtApp) ?? [])].flatMap(({ questions }) => toValue(questions));
}

const mounted = new WeakMap<
  NuxtApp,
  Set<{ questions: MaybeRefOrGetter<readonly Question<Permission>[]> }>
>();
