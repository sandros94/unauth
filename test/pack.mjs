import { execFileSync } from "node:child_process";
import { join } from "node:path";

/** Only the packed manifest contains version ranges standalone apps can use without our catalog. */
export function pack(root) {
  const archive = join(root, "unauth.tgz");
  execFileSync("pnpm", ["pack", "--out", archive], {
    cwd: new URL("../", import.meta.url),
    stdio: "inherit",
  });
  const manifest = execFileSync("tar", ["-xOzf", archive, "package/package.json"], {
    encoding: "utf8",
  });
  return JSON.parse(manifest);
}
