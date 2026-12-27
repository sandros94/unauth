import { createError, defineEventHandler } from "nuxt/server";
import { currentProfile } from "../utils/profile";

export default defineEventHandler(async (event) => {
  const current = await currentProfile(event);
  if (!current) throw createError({ statusCode: 401, message: "Sign in first" });

  return {
    id: current.id,
    userId: current.data.userId,
    name: current.data.name,
    signedInAt: current.data.signedInAt,
    memberSince: current.user.createdAt,
    identities: current.user.identities,
    expiresAt: current.expiresAt,
  };
});
