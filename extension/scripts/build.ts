import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { $ } from "bun";

const PSL_COMMIT = "bbe3e322e3f50c1dac7c7c9cff740fe2a319467f";
const PSL_SHA256 = "32ec55b7558b63816f29136383d8107093e53cf51ebeaf3d6b2d75b0ac724472";

const here = join(import.meta.dir, "..");
const repo = join(here, "..");
const wasm = join(repo, "target/obsidian-wasm/vault");
const out = join(here, "dist");
const version = JSON.parse(readFileSync(join(here, "package.json"), "utf8")).version as string;

const psl = createHash("sha256")
  .update(readFileSync(join(here, "src/shared/site/public_suffix_list.dat")))
  .digest("hex");
if (psl !== PSL_SHA256) throw new Error(`public suffix list does not match the pinned snapshot ${PSL_COMMIT}`);
if (!existsSync(join(wasm, "obsidian-vault_bg.wasm")))
  throw new Error("build the vault module first: core/crates/obsidian-wasm/build.sh vault");

const pages = ["popup", "inline-menu", "save-prompt", "setup", "settings", "offscreen"];
const iconSizes = [16, 19, 32, 38, 48, 128];
const icons = (art: string, sizes: number[]) => Object.fromEntries(sizes.map((size) => [size, `icons/${art}-${size}.png`]));
const extensionPages = "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'";

const amethyst = readFileSync(join(repo, "desktop/src/theme.css"), "utf8");
const palette = (name: string) => {
  const rules = amethyst.match(new RegExp(`\\[data-theme="${name}"\\] (\\{[^}]*\\})`))?.[1];
  if (!rules) throw new Error(`desktop/src/theme.css has no ${name} palette`);
  return `:root:not([data-theme]) ${rules}`;
};
const theme = `${amethyst.slice(0, amethyst.indexOf("[data-theme="))}
@media (not (prefers-color-scheme: light)) and (not (prefers-contrast: more)) { ${palette("obsidian")} }
@media (prefers-color-scheme: light) and (not (prefers-contrast: more)) { ${palette("snow")} }
`;

function manifest(browser: "chromium" | "firefox") {
  return {
    manifest_version: 3,
    name: "Obsidian",
    short_name: "Obsidian",
    description: "Your secrets. Your control. Fill and save logins from your Obsidian vault.",
    version,
    icons: icons("locked", [16, 32, 48, 128]),
    action: { default_title: "Obsidian", default_popup: "popup.html", default_icon: icons("locked", [16, 19, 32, 38]) },
    options_ui: { page: "settings.html", open_in_tab: true },
    permissions: ["activeTab", "scripting", "storage", "idle", "clipboardWrite", ...(browser === "chromium" ? ["offscreen"] : [])],
    host_permissions: ["http://*/*", "https://*/*"],
    content_scripts: [{ matches: ["http://*/*", "https://*/*"], js: ["content.js"], run_at: "document_idle", all_frames: true }],
    web_accessible_resources: [{ resources: ["inline-menu.html", "save-prompt.html"], matches: ["http://*/*", "https://*/*"] }],
    content_security_policy: { extension_pages: extensionPages },
    ...(browser === "chromium"
      ? { background: { service_worker: "background.js", type: "module" }, minimum_chrome_version: "127" }
      : {
          background: { scripts: ["background.js"], type: "module" },
          browser_specific_settings: {
            gecko: { id: "extension@obsidian.scala.gg", strict_min_version: "128.0", data_collection_permissions: { required: ["none"] } },
          },
        }),
  };
}

async function bundle(entrypoints: string[], dir: string, format: "esm" | "iife") {
  const result = await Bun.build({
    entrypoints,
    outdir: dir,
    target: "browser",
    format,
    minify: true,
    splitting: false,
    naming: "[name].js",
    tsconfig: join(here, "tsconfig.json"),
  });
  if (!result.success) throw new AggregateError(result.logs, "bundle failed");
}

rmSync(out, { recursive: true, force: true });
for (const browser of ["chromium", "firefox"] as const) {
  const dir = join(out, browser);
  mkdirSync(join(dir, "styles"), { recursive: true });
  await bundle(
    [
      join(here, "src/background/index.ts"),
      join(here, "src/popup/popup.ts"),
      join(here, "src/frames/inline-menu.ts"),
      join(here, "src/frames/save-prompt.ts"),
      join(here, "src/setup/setup.ts"),
      join(here, "src/settings/settings.ts"),
      join(here, "src/offscreen/offscreen.ts"),
    ],
    dir,
    "esm",
  );
  await $`mv ${join(dir, "index.js")} ${join(dir, "background.js")}`.quiet();
  await bundle([join(here, "src/content/index.ts")], join(dir, "content"), "iife");
  await $`mv ${join(dir, "content/index.js")} ${join(dir, "content.js")} && rmdir ${join(dir, "content")}`.quiet();
  await bundle([join(here, "src/content/passkey.ts"), join(here, "src/content/passkey-page.ts")], dir, "iife");
  for (const page of pages) cpSync(join(here, "src/pages", `${page}.html`), join(dir, `${page}.html`));
  cpSync(join(here, "src/pages/app.css"), join(dir, "styles/app.css"));
  cpSync(join(repo, "design/tokens/tokens.css"), join(dir, "styles/tokens.css"));
  writeFileSync(join(dir, "styles/theme.css"), theme);
  for (const art of [
    "mark",
    "mark-on-dark",
    "lockup-horizontal-small",
    "lockup-horizontal-small-on-dark",
    "wordmark",
    "wordmark-on-dark",
    "folds",
  ])
    cpSync(join(repo, `assets/brand/${art}.svg`), join(dir, `styles/brand/${art}.svg`));
  cpSync(join(here, "src/pages/key.svg"), join(dir, "styles/key.svg"));
  cpSync(join(repo, "design/prototypes/shared/base.css"), join(dir, "styles/base.css"));
  cpSync(join(repo, "design/prototypes/shared/extension.css"), join(dir, "styles/extension.css"));
  cpSync(join(repo, "design/prototypes/shared/fonts"), join(dir, "styles/fonts"), { recursive: true });
  cpSync(join(wasm, "obsidian-vault_bg.wasm"), join(dir, "obsidian-vault_bg.wasm"));
  mkdirSync(join(dir, "licenses"), { recursive: true });
  cpSync(join(repo, "design/icons/open/LICENSE"), join(dir, "licenses/lucide-ISC.txt"));
  mkdirSync(join(dir, "icons"), { recursive: true });
  for (const art of ["locked", "unlocked"])
    for (const size of iconSizes)
      cpSync(join(repo, `assets/brand/platform/extension/${art}-${size}.png`), join(dir, `icons/${art}-${size}.png`));
  writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(manifest(browser), null, 2)}\n`);
  await $`cd ${dir} && zip -qrX ${join(out, `obsidian-${browser}-${version}.zip`)} .`;
}
console.log(`built ${out}`);
