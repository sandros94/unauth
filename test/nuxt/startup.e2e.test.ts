import { spawn } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup, useTestContext } from "@nuxt/test-utils/e2e";
import { describe, expect, it } from "vitest";

process.env.NUXT_APP_SECRET = btoa("a secret of the fixture app only");

describe("the startup check", async () => {
  await setup({
    rootDir: fileURLToPath(new URL("fixtures/missing-store", import.meta.url)),
    server: false,
  });

  it("stops a server whose functions miss one the settings read", async () => {
    const output = useTestContext().nuxt!.options.nitro.output!.dir!;

    const { code, stderr } = await run(join(output, "server/index.mjs"));

    expect(code).not.toBe(0);
    expect(stderr).toContain(
      '[unauth/nuxt] server/unauth.config.ts needs `session.store`: `session.kind: "opaque"` keeps its sessions in it.',
    );
  });
});

/** Runs the server at `entry` until it exits, or for 10 seconds at most. */
function run(entry: string): Promise<{ code: number | null; stderr: string }> {
  const server = spawn(process.execPath, [entry], {
    env: { ...process.env, PORT: "0" },
    timeout: 10_000,
  });

  let stderr = "";
  server.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString()));

  return new Promise((resolve) => server.on("exit", (code) => resolve({ code, stderr })));
}
