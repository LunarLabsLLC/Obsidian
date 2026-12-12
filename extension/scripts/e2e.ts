import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const dir = join(import.meta.dir, "../test/e2e");
const lanes = Number(process.env.E2E_LANES ?? 3);
if (!Number.isInteger(lanes) || lanes < 1) throw new Error(`E2E_LANES must be a positive whole number, not ${process.env.E2E_LANES}`);

const queue = readdirSync(dir)
  .filter((name) => name.endsWith(".e2e.test.ts"))
  .map((name) => ({ name, size: statSync(join(dir, name)).size }))
  .sort((a, b) => b.size - a.size)
  .map(({ name }) => name);
const failed: string[] = [];

async function lane(): Promise<void> {
  for (let file = queue.shift(); file; file = queue.shift()) {
    const run = Bun.spawn(["sh", "-c", 'exec "$@" 2>&1', "sh", "bun", "test", join(dir, file), "--timeout", "60000"], { stdout: "pipe" });
    const output = await new Response(run.stdout).text();
    if ((await run.exited) !== 0) failed.push(file);
    process.stdout.write(output);
  }
}

await Promise.all(Array.from({ length: lanes }, lane));
if (failed.length) console.error(`failed: ${failed.join(", ")}`);
process.exit(failed.length ? 1 : 0);
