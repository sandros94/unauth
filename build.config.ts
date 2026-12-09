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
        "./src/jwk.ts",
        "./src/jws.ts",
        "./src/jwe.ts",
        "./src/utils.ts",
        "./src/session/index.ts",
        "./src/token/index.ts",
        "./src/dpop.ts",
        "./src/error.ts",
        "./src/argon2.ts",
        "./src/z/index.ts",
        ...PROVIDERS.map((id) => `./src/n/providers/${id}.ts`),
      ],
      rolldown: { platform: "neutral" },
    },
    {
      type: "bundle",
      input: "./src/nuxt/index.ts",
      rolldown: { platform: "node", external: [/^unauth(\/|$)/, "@nuxt/schema"] },
    },
    {
      type: "transform",
      input: "./src/nuxt/runtime",
      outDir: "./dist/nuxt/runtime",
      filter: (file) => !file.endsWith(".d.ts") && !file.endsWith(".json"),
    },
  ],
});
