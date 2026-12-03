import { mkdirSync, rmSync } from "node:fs";
import { chromium } from "playwright-core";
import puppeteer from "puppeteer-core";

export const targetDir = `${import.meta.dir}/../target`;

export function scratch(name: string) {
  const dir = `${targetDir}/${name}-${process.pid}`;
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(`${dir}/home`, { recursive: true });
  return dir;
}

export function isolatedEnv(dir: string) {
  return {
    PATH: process.env.PATH ?? "/usr/bin",
    HOME: `${dir}/home`,
    XDG_CONFIG_HOME: `${dir}/home/.config`,
    XDG_CACHE_HOME: `${dir}/home/.cache`,
    XDG_DATA_HOME: `${dir}/home/.local/share`,
    XDG_RUNTIME_DIR: `${dir}/home/run`,
    DBUS_SESSION_BUS_ADDRESS: "unix:path=/dev/null",
    S4_HOST_LOG: `${dir}/host.log`,
    LANG: "C.UTF-8",
  };
}

export async function launchChromium(dir: string, extension?: string) {
  mkdirSync(`${dir}/home/run`, { recursive: true, mode: 0o700 });
  const args = ["--headless=new", "--no-first-run", "--password-store=basic", "--use-mock-keychain", "--disable-features=DisableLoadExtensionCommandLineSwitch"];
  if (extension) args.push(`--disable-extensions-except=${extension}`, `--load-extension=${extension}`);
  const context = await chromium.launchPersistentContext(`${dir}/profile`, {
    executablePath: "/usr/bin/chromium",
    headless: false,
    args,
    ignoreDefaultArgs: ["--disable-extensions", "--headless"],
    env: isolatedEnv(dir),
  });
  return context;
}

export async function launchFirefox(dir: string, prefs: Record<string, unknown> = {}) {
  mkdirSync(`${dir}/home/run`, { recursive: true, mode: 0o700 });
  mkdirSync(`${dir}/profile`, { recursive: true });
  return puppeteer.launch({
    browser: "firefox",
    executablePath: "/usr/bin/firefox",
    headless: true,
    userDataDir: `${dir}/profile`,
    env: { ...isolatedEnv(dir), MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" },
    extraPrefsFirefox: prefs,
  });
}
