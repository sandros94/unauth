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
  for (const carrier of ["sealed", "opaque", "providers", "external"]) {
    if (carrier !== "sealed")
      await cp(join(root, `${carrier}.ts.template`), join(root, "backend/unauth.config.ts"));
    if (carrier === "external") {
      await cp(join(root, "external-route.ts.template"), join(root, "backend/routes/account.ts"));
      await cp(join(root, "external-consumer.mts.template"), join(root, "consumer.mts"));
    }
    build(process.execPath, ["build.mjs"], { env });
    build("pnpm", ["exec", "tsc", "--noEmit"]);
    const first = "a".repeat(48);
    if (carrier === "providers") {
      build(process.execPath, ["providers.mjs"], { env: { ...env, NITRO_UNAUTH_SECRET: first } });
      continue;
    }
    const runs = carrier === "sealed" ? [undefined, first, first, "b".repeat(48)] : [undefined];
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
