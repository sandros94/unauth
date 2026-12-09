import { createError, defineEventHandler, readBody } from "nuxt/server";
import { argon2Hash, argon2Verify } from "unauth/argon2";

export default defineEventHandler(async (event) => {
  const body: { name?: unknown; password?: unknown } | undefined = await readBody(event);
  const password = typeof body?.password === "string" ? body.password : "";

  const member = await readMember(event, typeof body?.name === "string" ? body.name : "");
  const valid = member
    ? await argon2Verify(member.passwordHash, password)
    : await argon2Verify(await dummyHash(), password).then(() => false);
  if (!member || !valid)
    throw createError({
      status: 401,
      statusText: "Unauthorized",
      message: "Wrong name or password",
    });

  const user = { id: member.id, name: member.name };
  await setUserSession(event, user);

  return { user };
});

let dummy: Promise<string> | undefined;

function dummyHash(): Promise<string> {
  return (dummy ??= argon2Hash(crypto.randomUUID()));
}
