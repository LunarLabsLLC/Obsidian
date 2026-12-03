import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { launchChromium, launchFirefox, scratch, targetDir } from "./browsers.ts";

const base = "http://localhost:47801";
const urls = [`${base}/frames.html`, `${base}/frames.html?pp=publickey-credentials-get%3D()`];
const which = process.argv[2];
const dir = scratch(`probe-${which}`);
const out: unknown[] = [];
if (which === "chromium") {
  const context = await launchChromium(dir);
  try {
    const page = await context.newPage();
    for (const url of urls) {
      await page.goto(url);
      await page.waitForTimeout(500);
      for (const frame of page.frames()) out.push({ url, frame: frame.url(), ...(await frame.evaluate("probe()")) });
    }
    out.unshift({ version: context.browser()?.version() });
  } finally { await context.close(); }
} else {
  const browser = await launchFirefox(dir);
  try {
    const page = await browser.newPage();
    for (const url of urls) {
      await page.goto(url);
      await new Promise((r) => setTimeout(r, 800));
      for (const frame of page.frames()) out.push({ url, frame: frame.url(), ...(await frame.evaluate("probe()")) });
    }
    out.unshift({ version: await browser.version() });
  } finally { await browser.close(); }
}
rmSync(dir, { recursive: true, force: true });
mkdirSync(`${targetDir}/results`, { recursive: true });
writeFileSync(`${targetDir}/results/native-probe-${which}.json`, JSON.stringify(out, null, 1));
console.log(JSON.stringify(out, null, 1));
