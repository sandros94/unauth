import { defineBuildConfig } from "obuild/config";

/** One entry per provider preset (`unauth/n/providers/<id>`), so an app bundles only the ones it imports. */
const PROVIDERS = [
  "apple",
  "atproto",
  "cloudflare-access",
  "discord",
  "facebook",
  "github",
  "gitlab",
  "google",
  "linkedin",
  "microsoft",
  "netlify",
  "spotify",
  "steam",
  "tiktok",
  "twitch",
  "vercel",
  "x",
];

/**
 * A single bundle for every public entry, so rolldown splits what they share into `dist/_chunks/`
 * once instead of inlining a copy per entry. `dependencies` and `peerDependencies` are external
 * by default.
 */
export default defineBuildConfig({
  entries: [
    {
      type: "bundle",
      input: [
        "./src/n/index.ts",
        "./src/nitro/index.ts",
        "./src/nitro/config.ts",
        "./src/nitro/runtime/index.ts",
        "./src/nuxt/index.ts",
        "./src/nuxt/config.ts",
        "./src/nuxt/runtime/access.ts",
        "./src/nuxt/runtime/session.ts",
        "./src/jwk.ts",
        "./src/jws.ts",
        "./src/jwe.ts",
        "./src/utils.ts",
        "./src/session/index.ts",
        "./src/token/index.ts",
        "./src/z/index.ts",
        "./src/z/digest.ts",
        "./src/dpop.ts",
        "./src/error.ts",
        "./src/argon2.ts",
        ...PROVIDERS.map((id) => `./src/n/providers/${id}.ts`),
      ],
      rolldown: { platform: "neutral" },
    },
  ],
});
