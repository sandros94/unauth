import { type EventHandler, createError, defineEventHandler, readBody } from "nuxt/server";
import { authz } from "#unauth/config";
import type { Question } from "unauth/z";
import type { AnswersResponse, Permission } from "#unauth/types";
import { unauthContext } from "../_internal/context.ts";
import { issuedGrants } from "../_internal/issue.ts";
import { isRecord } from "../_internal/record.ts";

const handler: EventHandler<Promise<AnswersResponse>> = defineEventHandler(
  async (event): Promise<AnswersResponse> => {
    event.res.headers.set("cache-control", "no-store");
    const body: unknown = await readBody(event);
    const answers = await unauthContext(event).answers(readQuestions(body));
    const grants = client ? issuedGrants(event) : undefined;

    return grants === undefined ? { answers } : { answers, grants };
  },
);

export default handler;

const client = authz !== false && authz.grants !== false && authz.grants.client;
const QUESTIONS = 64;

function readQuestions(body: unknown): Question<Permission>[] {
  if (!isRecord(body)) throw refused();
  const { questions, ...rest } = body;
  if (Object.keys(rest).length > 0 || !Array.isArray(questions)) throw refused();
  if (questions.length > QUESTIONS) throw refused(`At most ${QUESTIONS} questions per request.`);
  if (!questions.every(isQuestion)) throw refused();

  return questions;
}

function isQuestion(value: unknown): value is Question<Permission> {
  if (!isRecord(value)) return false;
  const { permission, place, ...rest } = value;
  return (
    Object.keys(rest).length === 0 &&
    typeof permission === "string" &&
    (place === undefined || typeof place === "string")
  );
}

function refused(message = "The body must be `{ questions }`.") {
  return createError({ status: 400, statusText: "Bad Request", message });
}
