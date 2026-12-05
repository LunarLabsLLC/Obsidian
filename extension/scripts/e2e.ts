import { readdirSync } from "node:fs";
import { join } from "node:path";

const dir = join(import.meta.dir, "../test/e2e");
const files = readdirSync(dir)
  .filter((name) => name.endsWith(".e2e.test.ts"))
  .sort();
let failed = 0;
for (const file of files) {
  const run = Bun.spawnSync(["bun", "test", join(dir, file), "--timeout", "60000"], { stdout: "inherit", stderr: "inherit" });
  if (run.exitCode !== 0) failed++;
}
process.exit(failed ? 1 : 0);
