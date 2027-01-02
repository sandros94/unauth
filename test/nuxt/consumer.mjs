import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pack } from "../pack.mjs";

const root = await mkdtemp(join(tmpdir(), "unauth-nuxt-"));
try {
  const { devDependencies } = pack(root);
  for (const [nuxt, builder] of [
    ["4.7.0", 2],
    ["4.7.0", 3],
    ["5.0.0-alpha.1", 3],
  ]) {
    const cwd = join(root, `${nuxt}-${builder}`);
    await cp(new URL("./fixture/", import.meta.url), cwd, { recursive: true });
    for (const file of await readdir(cwd, { recursive: true })) {
      if (file.endsWith(".template")) await rename(join(cwd, file), join(cwd, file.slice(0, -9)));
    }
    const dependencies = {
      nuxt,
      // Nuxt emits @nuxt/schema references. The second consumer doesn't use .nuxt's path aliases.
      "@nuxt/schema": nuxt,
      ...(builder === 2 ? { nitropack: "2.14.0" } : { nitro: devDependencies.nitro }),
      "unauth": "file:../unauth.tgz",
      "vue": "^3.5.46",
      "vue-tsc": "^3.4.1",
      "typescript": "npm:typescript-native-bridge@6.0.3-tsgo.7.1.2.bridge.2",
      "rolldown": devDependencies.rolldown,
      "@types/node": devDependencies["@types/node"],
    };
    await writeFile(
      join(cwd, "package.json"),
      JSON.stringify({ private: true, type: "module", dependencies }),
    );
    const env = { ...process.env, UNAUTH_TEST_BUILD: "1", NUXT_TELEMETRY_DISABLED: "1" };
    delete env.NUXT_APP_SECRET;
    const run = (...args) => execFileSync("pnpm", args, { cwd, env, stdio: "inherit" });
    run("install", "--prefer-offline");
    run("exec", "nuxt", "prepare");
    const appImports = await readFile(join(cwd, ".nuxt/imports.d.ts"), "utf8");
    assert.doesNotMatch(appImports, /\b(?:defineUnauthConfig|isUnauthError|sessionRequire)\b/);
    run("exec", "vue-tsc", "--build", "--force");
    run(
      "exec",
      "vue-tsc",
      "-p",
      ".nuxt/tsconfig.server.json",
      "--noEmit",
      "false",
      "--declaration",
      "--emitDeclarationOnly",
      "--rootDir",
      ".",
      "--outDir",
      "emitted",
      "--tsBuildInfoFile",
      "emitted/build.tsbuildinfo",
      "--incremental",
    );
    await cp(new URL("./downstream.mts.template", import.meta.url), join(cwd, "downstream.mts"));
    run(
      "exec",
      "vue-tsc",
      "--ignoreConfig",
      "--strict",
      "--module",
      "preserve",
      "--target",
      "esnext",
      "--skipLibCheck",
      "--noEmit",
      "downstream.mts",
    );
    const preset = builder === 2 ? "node-listener" : "node-middleware";
    function checkApp(mode) {
      run("exec", "nuxt", "build", "--preset", preset);
      const output = execFileSync(process.execPath, ["run.mjs", String(builder), mode], {
        cwd,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "inherit"],
      });
      assert.match(output, /Nuxt HTTP checks passed/);
    }
    checkApp("server");

    const config = await readFile(join(cwd, "nuxt.config.ts"), "utf8");
    const appRoute = join(cwd, "backend/routes/api/_unauth/session.get.ts");
    await mkdir(join(cwd, "backend/routes/api/_unauth"), { recursive: true });
    await writeFile(
      appRoute,
      `import { defineHandler } from 'nuxt/server'
export default defineHandler(event => {
  event.res.headers.set('cache-control', 'no-store')
  const view: { signedIn: boolean; user?: { name: string }; owner: 'app' } = { signedIn: false, owner: 'app' }
  return view
})`,
    );
    const collision = spawnSync("pnpm", ["exec", "nuxt", "prepare"], {
      cwd,
      env,
      encoding: "utf8",
    });
    assert.notEqual(collision.status, 0, "A generated endpoint shadowed an application route");
    assert.match(collision.stdout + collision.stderr, /unauth.*\/api\/_unauth\/session/);
    await writeFile(
      join(cwd, "nuxt.config.ts"),
      config.replace("modules:", "unauth: { endpoints: false },\n  modules:"),
    );
    await writeFile(
      join(cwd, "app/app.vue"),
      `<script setup lang="ts">
const { user } = await useAuthSession();
const { $sessionFetch } = useNuxtApp();
if (false) await $sessionFetch('/switch', { method: 'POST' });
// @ts-expect-error Middleware can supply a user even without a read endpoint.
const absent: undefined = user.value;
// @ts-expect-error No endpoint type describes the supplied projection.
const name = user.value?.name;
// The cookie addon remains available for an application's own request.
const { data } = await useLocal('/account');
</script><template>{{ data && 'signedIn' in data && data.signedIn }}</template>`,
    );
    run("exec", "nuxt", "prepare");
    run("exec", "vue-tsc", "--build", "--force");

    for (const mode of ["catalog", "all"]) {
      if (mode === "all") {
        await rm(appRoute);
        await cp(
          new URL("./protected.ts.template", import.meta.url),
          join(cwd, "app/composables/protected.ts"),
        );
      }
      const endpoints =
        mode === "all"
          ? "session: { path: '/api/current' }"
          : "session: { owner: 'app' }, logout: false";
      await writeFile(
        join(cwd, "nuxt.config.ts"),
        config.replace(
          "modules:",
          `unauth: { authz: '${mode}', endpoints: { ${endpoints} } },\n  modules:`,
        ),
      );
      const page = mode === "all" ? "access" : "catalog";
      await cp(new URL(`./${page}.vue.template`, import.meta.url), join(cwd, "app/app.vue"));
      run("exec", "nuxt", "prepare");
      const schema = await readFile(join(cwd, ".nuxt/server-routes.d.ts"), "utf8");
      if (mode === "catalog")
        assert.doesNotMatch(schema, /unauth\/server\/(?:session|logout)|\/api\/_unauth\/logout/);
      else assert.doesNotMatch(schema, /\/api\/_unauth\/session/);
      run("exec", "vue-tsc", "--build", "--force");
      checkApp(mode);
    }

    for (const source of [
      "#private/account.ts?raw",
      "#private/unauth.config.ts?raw",
      "../backend/unauth.config",
      "#unauth/server",
      "#build/unauth/server/session.ts?raw",
    ]) {
      await writeFile(
        join(cwd, "app/app.vue"),
        `<script setup>import * as config from '${source}'; console.log(config)</script><template>Blocked</template>`,
      );
      const denied = spawnSync("pnpm", ["exec", "nuxt", "build", "--preset", preset], {
        cwd,
        env,
        encoding: "utf8",
      });
      assert.notEqual(denied.status, 0, `Unexpected browser import of ${source}`);
      assert.match(denied.stdout + denied.stderr, /unauth.*server.only/i);
    }
    console.log(`Nuxt ${nuxt} with Nitro ${builder} consumer passed`);
  }
} finally {
  await rm(root, { recursive: true, force: true });
}
