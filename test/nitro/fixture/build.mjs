import { build, createNitro, prepare } from "nitro/builder";
const nitro = await createNitro({
  serverDir: "./backend",
  modules: ["unauth/nitro"],
  preset: "node-middleware",
  compatibilityDate: "2026-12-01",
  minify: false,
});
try {
  await prepare(nitro);
  await build(nitro);
} finally {
  await nitro.close();
}
