import { execFileSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const rc = JSON.parse(readFileSync(".releaserc.json", "utf8"));
const analyzer = rc.plugins.find(
  (plugin) =>
    plugin === "@semantic-release/commit-analyzer" ||
    (Array.isArray(plugin) && plugin[0] === "@semantic-release/commit-analyzer"),
);
if (!analyzer) {
  throw new Error("missing @semantic-release/commit-analyzer in .releaserc.json");
}

const semanticReleasePath = resolve(".github/node/node_modules/semantic-release/index.js");
const { default: semanticRelease } = await import(pathToFileURL(semanticReleasePath).href);

const scratch = mkdtempSync(join(tmpdir(), "obsidian-release-version-"));
let result;
try {
  const bare = join(scratch, "origin.git");
  execFileSync("git", ["clone", "--bare", "--quiet", ".", bare], { stdio: "inherit" });
  result = await semanticRelease(
    {
      dryRun: true,
      ci: Boolean(process.env.GITHUB_ACTIONS),
      repositoryUrl: pathToFileURL(bare).href,
      branches: rc.branches,
      tagFormat: rc.tagFormat,
      plugins: [analyzer],
    },
    { cwd: process.cwd() },
  );
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

const fallbackVersion = () => {
  try {
    const described = execFileSync("git", ["describe", "--tags", "--match", "v[0-9]*"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    return described.replace(/^v(?=\d)/, "") || "0.0.0";
  } catch {
    return "0.0.0";
  }
};

const shouldRelease = Boolean(result && result.nextRelease && result.nextRelease.version);
const version = shouldRelease ? result.nextRelease.version : fallbackVersion();
const tag = shouldRelease ? result.nextRelease.gitTag : "";
const isPrerelease = shouldRelease
  ? Boolean(result.nextRelease.channel || version.includes("-"))
  : false;

const lines = [
  `should_release=${shouldRelease}`,
  `version=${version}`,
  `tag=${tag}`,
  `is_prerelease=${isPrerelease}`,
];

if (process.env.GITHUB_OUTPUT) {
  appendFileSync(process.env.GITHUB_OUTPUT, `${lines.join("\n")}\n`);
} else {
  process.stdout.write(`${lines.join("\n")}\n`);
}
