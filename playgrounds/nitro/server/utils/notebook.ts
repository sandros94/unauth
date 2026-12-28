import { type H3Event, HTTPError } from "nitro";
import { assertBodySize, readBody } from "nitro/h3";
import { sessionRequire } from "#unauth/server";

export async function activeNotebook(event: H3Event) {
  const { user, data } = await sessionRequire(event);
  if (!data) throw new HTTPError({ status: 409, message: "Sign in again to open your notebook." });
  return { user, ...data };
}

export async function notebookChange(event: H3Event, view: string) {
  assertBodySize(event, 16_384);
  const body: { view?: unknown; workspace?: unknown; text?: unknown } | undefined =
    await readBody(event);
  // Another tab may have changed the account or workspace since the form was opened.
  if (body?.view !== view)
    throw new HTTPError({
      status: 409,
      message: "The notebook changed. Reload before continuing.",
    });
  return body;
}
