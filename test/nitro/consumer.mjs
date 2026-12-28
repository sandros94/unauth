import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cp, mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = await mkdtemp(join(tmpdir(), "unauth-nitro-"));
const build = (command, args, options = {}) =>
  execFileSync(command, args, { cwd: root, stdio: "inherit", ...options });
try {
  const packageDir = fileURLToPath(new URL("../../", import.meta.url));
  const archive = "unauth.tgz";
  build("pnpm", ["pack", "--out", join(root, archive)], { cwd: packageDir });

  // Only the packed manifest has version ranges the standalone app can use without our catalog.
  const manifest = execFileSync("tar", ["-xOzf", archive, "package/package.json"], {
    cwd: root,
    encoding: "utf8",
  });
  const { devDependencies } = JSON.parse(manifest);
  const { nitro, rolldown, typescript } = devDependencies;
  const dependencies = {
    "unauth": `file:./${archive}`,
    nitro,
    rolldown,
    typescript,
    "@types/node": devDependencies["@types/node"],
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
  for (const carrier of [
    "sealed",
    "opaque",
    "providers",
    "owner",
    "external",
    "authz",
    "requests",
  ]) {
    if (carrier !== "sealed")
      await cp(join(root, `${carrier}.ts.template`), join(root, "backend/unauth.config.ts"));
    if (carrier === "providers")
      await cp(join(root, "providers-route.ts.template"), join(root, "backend/routes/account.ts"));
    if (["owner", "external", "authz", "requests"].includes(carrier)) {
      await cp(join(root, `${carrier}-route.ts.template`), join(root, "backend/routes/account.ts"));
      await cp(join(root, `${carrier}-consumer.mts.template`), join(root, "consumer.mts"));
    }
    build(process.execPath, ["build.mjs"], { env });
    // Check explicit grant removal in application code. Keep the full declaration check below.
    if (carrier === "requests")
      build("pnpm", ["exec", "tsc", "--noEmit", "--exactOptionalPropertyTypes", "--skipLibCheck"]);
    if (["authz", "sealed", "requests", "providers", "owner"].includes(carrier)) {
      build("pnpm", [
        "exec",
        "tsc",
        "--noEmit",
        "false",
        "--declaration",
        "--emitDeclarationOnly",
        "--rootDir",
        ".",
        "--outDir",
        "types",
      ]);
      const downstream = carrier === "owner" ? "providers" : carrier;
      await cp(join(root, `${downstream}-downstream.mts.template`), join(root, "downstream.mts"));
      build("pnpm", [
        "exec",
        "tsc",
        "--ignoreConfig",
        "--strict",
        "--module",
        "preserve",
        "--target",
        "esnext",
        "--noEmit",
        "downstream.mts",
      ]);
    } else build("pnpm", ["exec", "tsc", "--noEmit"]);
    const first = "a".repeat(48);
    if (carrier === "owner") {
      build(process.execPath, ["providers.mjs", "--external"], {
        env: { ...env, NITRO_UNAUTH_SECRET: first },
      });
      continue;
    }
    if (carrier === "providers") {
      const options = { env: { ...env, NITRO_UNAUTH_SECRET: first } };
      build(process.execPath, ["providers.mjs"], options);
      build(process.execPath, ["providers.mjs", "--missing-github"], options);
      continue;
    }
    const runs =
      carrier === "sealed"
        ? [undefined, first, first, "b".repeat(48)]
        : [carrier === "requests" ? first : undefined];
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
