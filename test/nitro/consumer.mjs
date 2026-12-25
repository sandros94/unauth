import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cp, mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import pkg from "../../package.json" with { type: "json" };

const root = await mkdtemp(join(tmpdir(), "unauth-nitro-"));
const build = (command, args, options = {}) =>
  execFileSync(command, args, { cwd: root, stdio: "inherit", ...options });
try {
  const packageDir = fileURLToPath(new URL("../../", import.meta.url));
  build("pnpm", ["pack", "--pack-destination", root], { cwd: packageDir });
  const { nitro, rolldown, typescript } = pkg.devDependencies;
  const dependencies = {
    "unauth": `file:./unauth-${pkg.version}.tgz`,
    nitro,
    rolldown,
    typescript,
    "@types/node": pkg.devDependencies["@types/node"],
  };
  await writeFile(
    join(root, "package.json"),
    JSON.stringify({ private: true, type: "module", dependencies }),
  );
  await cp(new URL("./fixture/", import.meta.url), root, { recursive: true });
  for (const name of ["backend/unauth.config.ts", "backend/routes/account.ts", "consumer.mts"]) {
    await rename(join(root, `${name}.template`), join(root, name));
  }
  build("pnpm", ["install", "--prefer-offline"]);
  const env = { ...process.env, NODE_ENV: "production" };
  delete env.NITRO_UNAUTH_SECRET;
  for (const carrier of ["sealed", "opaque"]) {
    if (carrier === "opaque")
      await cp(join(root, "opaque.ts.template"), join(root, "backend/unauth.config.ts"));
    build(process.execPath, ["build.mjs"], { env });
    build("pnpm", ["exec", "tsc", "--noEmit"]);
    const first = "a".repeat(48);
    const runs = carrier === "opaque" ? [undefined] : [undefined, first, first, "b".repeat(48)];
    for (const [index, secret] of runs.entries()) {
      const runtime = {
        ...env,
        TEST_CARRIER: carrier,
        TEST_RESTART: index === 2 ? "same" : "different",
      };
      if (secret) runtime.NITRO_UNAUTH_SECRET = secret;
      const result = execFileSync(process.execPath, ["run.mjs"], {
        cwd: root,
        encoding: "utf8",
        env: runtime,
      });
      assert.match(result, /consumer passed/);
    }
    console.log(`Nitro ${carrier} consumer passed`);
  }
} finally {
  await rm(root, { recursive: true, force: true });
}
