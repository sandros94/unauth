import { createError, defineEventHandler, readBody } from "nuxt/server";
import { argon2Verify, argon2Hash } from "unauth/argon2";
import { authz, sessionCreate, sessionPublic } from "#unauth/server";
import { query } from "../utils/storage";
import { invalid } from "../utils/policy";

let dummy: Promise<string> | undefined;
export default defineEventHandler(async (event) => {
  const body = await readBody<{ name?: unknown; password?: unknown }>(event);
  const name = body?.name;
  const password = body?.password;
  if (
    typeof name !== "string" ||
    !/^[a-z]{1,32}$/.test(name) ||
    typeof password !== "string" ||
    !password ||
    password.length > 128
  )
    invalid();
  dummy ??= argon2Hash(crypto.randomUUID());
  const account = await query<{ hash: string; member: boolean } | null>(
    `SELECT coalesce((SELECT jsonb_build_object('hash',password_hash,'member',member) FROM people WHERE name=$1),'null'::jsonb)::text AS result`,
    [name],
  );
  if (!(await argon2Verify(account?.hash ?? (await dummy), password)) || !account)
    throw createError({ status: 401, message: "Check your name and password." });
  const subject = `user:${name}`;
  const grants = authz.issue(
    { subject, rules: account.member ? [{ kind: "assign", subject, value: "profile:read" }] : [] },
    account.member ? "profile:read" : [],
  );
  await sessionCreate(event, { user: { name, member: account.member }, grants });
  return { ...(await sessionPublic(event)), access: await authz.public(event) };
});
