import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const dir = join(import.meta.dir, "../test/e2e");
const lanes = Number(process.env.E2E_LANES ?? 5);
if (!Number.isInteger(lanes) || lanes < 1) throw new Error(`E2E_LANES must be a positive whole number, not ${process.env.E2E_LANES}`);

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",");
const queue = readdirSync(dir)
  .filter((name) => name.endsWith(".e2e.test.ts"))
  .map((name) => ({ name, size: statSync(join(dir, name)).size }))
  .sort((a, b) => b.size - a.size)
  .flatMap(({ name }) => browsers.map((browser) => ({ name, browser })));
const failed: string[] = [];

async function lane(): Promise<void> {
  for (let next = queue.shift(); next; next = queue.shift()) {
    const { name, browser } = next;
    const run = Bun.spawn(["sh", "-c", 'exec "$@" 2>&1', "sh", "bun", "test", join(dir, name), "--timeout", "60000"], {
      stdout: "pipe",
      env: { ...process.env, BROWSERS: browser },
    });
    const output = await new Response(run.stdout).text();
    if ((await run.exited) !== 0) failed.push(`${name} in ${browser}`);
    process.stdout.write(output);
  }
}

await Promise.all(Array.from({ length: lanes }, lane));
if (failed.length) console.error(`failed: ${failed.join(", ")}`);
process.exit(failed.length ? 1 : 0);
