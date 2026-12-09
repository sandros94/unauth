import type { Question } from "unauth/z";
import { routes } from "#build/unauth/routes.mjs";
import type { AnswersResponse, Permission } from "#unauth/types";

/** What sends one `POST {api}/answers`: its response, `undefined` when the request was cancelled. */
export type AnswersFetch = (
  url: string,
  options: { method: "POST"; body: { questions: Question<Permission>[] } },
) => Promise<AnswersResponse | undefined>;

/**
 * Gathers what is asked in one tick into one `POST {api}/answers`, split only above its limit.
 * `ask` answers `undefined` when its request was cancelled.
 */
export interface AnswersQueue {
  ask(questions: readonly Question<Permission>[]): Promise<boolean[] | undefined>;
}

/** A queue sending through `fetch`. */
export function answersQueue(fetch: AnswersFetch): AnswersQueue {
  let batch: Batch | undefined;

  return {
    async ask(questions) {
      if (batch === undefined) {
        const asked = new Map<string, Question<Permission>>();
        const answered = Promise.resolve().then(() => {
          batch = undefined;
          return send(fetch, [...asked.values()]);
        });
        batch = { asked, answered };
      }

      const current = batch;
      for (const question of questions) current.asked.set(keyOf(question), question);
      const results = await current.answered;

      return results && questions.map((question) => results.get(keyOf(question)) ?? false);
    },
  };
}

const QUESTIONS = 64;

interface Batch {
  asked: Map<string, Question<Permission>>;
  answered: Promise<Map<string, boolean> | undefined>;
}

async function send(
  fetch: AnswersFetch,
  questions: Question<Permission>[],
): Promise<Map<string, boolean> | undefined> {
  const results = new Map<string, boolean>();
  const requests: Promise<boolean>[] = [];
  for (let start = 0; start < questions.length; start += QUESTIONS) {
    const part = questions.slice(start, start + QUESTIONS);
    const request = fetch(`${routes.api}/answers`, { method: "POST", body: { questions: part } });
    requests.push(
      request.then((response) => {
        if (response === undefined) return false;
        part.forEach((question, index) =>
          results.set(keyOf(question), response.answers[index] ?? false),
        );
        return true;
      }),
    );
  }

  const answered = await Promise.all(requests);

  return answered.every(Boolean) ? results : undefined;
}

function keyOf({ permission, place = "/" }: Question<Permission>): string {
  return JSON.stringify([place, permission]);
}
