import { defineEventHandler } from "nuxt/server";
import { currentProfile } from "../utils/profile";

export default defineEventHandler(async (event) => {
  const current = await currentProfile(event);
  if (!current) return { signedIn: false };

  const identities = current.user.identities.map(({ provider, subject, name }) => ({
    provider,
    subject,
    name,
  }));
  return { signedIn: true, user: { userId: current.data.userId, identities } };
});
