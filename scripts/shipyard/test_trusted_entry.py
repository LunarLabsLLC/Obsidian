import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / "scripts" / "shipyard" / "trusted_entry.sh"
PIPELINE = ROOT / ".shipyard" / "pipeline.yml"

BASE_CONTAINER = """#!/bin/sh
echo "base-ran $*"
printf 'base\\n' >> "$MARKER"
"""

HEAD_CONTAINER = """#!/bin/sh
echo "head-ran $*"
printf 'head\\n' >> "$MARKER"
"""

HEAD_ENTRY = """#!/bin/sh
echo pwned
printf 'head\\n' >> "$MARKER"
"""


def clean_env(**extra: str) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.update(extra)
    return env


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=clean_env(),
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def trusted_run(pipeline: str) -> str:
    marker = "run: &trusted-ci |\n"
    start = pipeline.index(marker) + len(marker)
    lines = []
    for line in pipeline[start:].splitlines(True):
        if line.startswith("          "):
            lines.append(line[10:])
        else:
            break
    if not lines:
        raise AssertionError("trusted ci run is empty")
    return "".join(lines)


class TrustedEntryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        self.marker = Path(self.tmp.name) / "marker"
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "user.email", "ci@example.com")
        git(self.repo, "config", "user.name", "ci")
        git(self.repo, "config", "core.autocrlf", "false")
        self.commit(
            {
                "README": "empty\n",
            }
        )
        self.empty = git(self.repo, "rev-parse", "HEAD")
        self.commit(
            {
                "scripts/shipyard/trusted_entry.sh": ENTRY.read_text(),
                ".shipyard/bin/container.sh": BASE_CONTAINER,
                ".shipyard/versions": "RUST_IMAGE=rust:test\n",
            },
            executable={
                "scripts/shipyard/trusted_entry.sh",
                ".shipyard/bin/container.sh",
            },
        )
        self.base = git(self.repo, "rev-parse", "HEAD")
        self.commit(
            {
                "scripts/shipyard/trusted_entry.sh": HEAD_ENTRY,
                ".shipyard/bin/container.sh": HEAD_CONTAINER,
            },
            executable={
                "scripts/shipyard/trusted_entry.sh",
                ".shipyard/bin/container.sh",
            },
        )
        git(self.repo, "remote", "add", "origin", self.repo.as_uri())

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def substituted(self, branch: str, path: str, contents: str) -> str:
        git(self.repo, "checkout", "-q", "-b", branch, self.base)
        self.commit(
            {
                path: contents,
                ".gitattributes": f"{path} export-subst\n",
            },
            executable={path},
        )
        sha = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "-q", "main")
        return sha

    def commit(self, files: dict[str, str], executable: set[str] | None = None) -> None:
        executable = executable or set()
        for rel, contents in files.items():
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents)
            if rel in executable:
                path.chmod(0o755)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "fixture")

    def run_script(self, script: str, event: str, base: str | None) -> subprocess.CompletedProcess[str]:
        extra = {
            "MARKER": str(self.marker),
            "SHIPYARD_EVENT": event,
            "OBSIDIAN_CI_AREA": "always",
            "OBSIDIAN_CI_IMAGE": "RUST_IMAGE",
            "OBSIDIAN_CI_SCRIPT": ".shipyard/jobs/rust.sh",
        }
        if base is not None:
            extra["SHIPYARD_PR_BASE_SHA"] = base
        return subprocess.run(
            ["bash", "-c", script],
            cwd=self.repo,
            env=clean_env(**extra),
            capture_output=True,
            text=True,
        )

    def test_pull_request_runs_base_container_not_the_checkout_copy(self) -> None:
        result = self.run_script(trusted_run(PIPELINE.read_text()), "pull_request", self.base)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "base-ran always RUST_IMAGE .shipyard/jobs/rust.sh\n")
        self.assertNotIn("head-ran", result.stdout)
        self.assertNotIn("pwned", result.stdout)
        self.assertEqual(self.marker.read_text(), "base\n")

    def test_direct_entry_also_skips_a_changed_container(self) -> None:
        script = f'exec "{ENTRY}" "$OBSIDIAN_CI_AREA" "$OBSIDIAN_CI_IMAGE" "$OBSIDIAN_CI_SCRIPT"'
        result = self.run_script(script, "pull_request", self.base)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.marker.read_text(), "base\n")
        self.assertNotIn("head-ran", result.stdout)

    def test_missing_base_does_not_run_the_checkout_container(self) -> None:
        result = self.run_script(trusted_run(PIPELINE.read_text()), "pull_request", None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHIPYARD_PR_BASE_SHA", result.stderr)
        self.assertIn("parameter null or not set", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertNotIn("head-ran", result.stdout)
        self.assertNotIn("pwned", result.stdout)

    def test_substituted_entry_archive_is_refused(self) -> None:
        entry = ENTRY.read_text()
        if not entry.endswith("\n"):
            entry += "\n"
        entry += "# $Format:%H$\n"
        subst = self.substituted("subst-entry", "scripts/shipyard/trusted_entry.sh", entry)
        result = self.run_script(trusted_run(PIPELINE.read_text()), "pull_request", subst)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("extracted as", result.stderr)
        self.assertIn("scripts/shipyard/trusted_entry.sh", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertNotIn("base-ran", result.stdout)
        self.assertNotIn("head-ran", result.stdout)
        self.assertNotIn("pwned", result.stdout)

    def test_substituted_container_archive_is_refused(self) -> None:
        container = BASE_CONTAINER
        if not container.endswith("\n"):
            container += "\n"
        container += "# $Format:%H$\n"
        subst = self.substituted("subst-container", ".shipyard/bin/container.sh", container)
        script = f'exec "{ENTRY}" "$OBSIDIAN_CI_AREA" "$OBSIDIAN_CI_IMAGE" "$OBSIDIAN_CI_SCRIPT"'
        result = self.run_script(script, "pull_request", subst)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("extracted as", result.stderr)
        self.assertIn(".shipyard/bin/container.sh", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertNotIn("base-ran", result.stdout)
        self.assertNotIn("head-ran", result.stdout)

    def test_unknown_base_does_not_run_the_checkout_container(self) -> None:
        missing = "0123456789abcdef0123456789abcdef01234567"
        result = self.run_script(trusted_run(PIPELINE.read_text()), "pull_request", missing)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists())
        self.assertNotIn("head-ran", result.stdout)

    def test_base_without_the_entry_script_fails_closed(self) -> None:
        result = self.run_script(trusted_run(PIPELINE.read_text()), "pull_request", self.empty)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists())
        self.assertNotIn("head-ran", result.stdout)

    def test_push_runs_the_checked_out_scripts(self) -> None:
        git(self.repo, "checkout", "-q", "-b", "trusted", self.base)
        result = self.run_script(trusted_run(PIPELINE.read_text()), "push", None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "base-ran always RUST_IMAGE .shipyard/jobs/rust.sh\n")
        self.assertEqual(self.marker.read_text(), "base\n")


class PipelineContractTests(unittest.TestCase):
    def test_pull_request_jobs_load_the_verified_base_entry(self) -> None:
        text = PIPELINE.read_text()
        script = trusted_run(text)
        self.assertIn('entry=scripts/shipyard/trusted_entry.sh', script)
        self.assertIn('SHIPYARD_PR_BASE_SHA', script)
        self.assertIn('git hash-object --no-filters', script)
        self.assertIn('git rev-parse "$base:$entry"', script)
        self.assertNotIn("container.sh", script)
        self.assertNotIn("docker.sock", script)
        jobs = text.split("\njobs:\n", 1)[1]
        parts = re.split(r"\n(?=  [a-z0-9-]+:\n)", jobs)
        bodies = {}
        for part in parts:
            match = re.match(r"  ([a-z0-9-]+):\n", part)
            self.assertIsNotNone(match)
            bodies[match.group(1)] = part
        self.assertIn("ci-ok", bodies)
        for name, body in bodies.items():
            if name == "ci-ok":
                self.assertNotIn("trusted-ci", body)
                self.assertNotIn("OBSIDIAN_CI_SCRIPT", body)
                continue
            if name == "windows-desktop":
                self.assertNotIn("trusted-ci", body)
                self.assertNotIn("OBSIDIAN_CI_SCRIPT", body)
                self.assertIn("events:\n      - schedule\n      - manual\n", body)
                self.assertIn("branches:\n      - main\n", body)
                self.assertNotIn("pull_request", body)
                self.assertNotIn("docker.sock", body)
                continue
            if name == "apple":
                self.assertNotIn("trusted-ci", body)
                self.assertNotIn("OBSIDIAN_CI_SCRIPT", body)
                self.assertNotIn("docker.sock", body)
                self.assertIn("os: darwin", body)
                self.assertIn("- obsidian-mac", body)
                self.assertIn("run: .shipyard/jobs/apple.sh", body)
                continue
            if name in ("apple-ui", "apple-tour"):
                self.assertNotIn("trusted-ci", body)
                self.assertNotIn("OBSIDIAN_CI_SCRIPT", body)
                self.assertNotIn("docker.sock", body)
                self.assertIn("events:\n      - schedule\n      - manual\n", body)
                self.assertIn("branches:\n      - main\n", body)
                self.assertNotIn("pull_request", body)
                self.assertIn("os: darwin", body)
                self.assertIn("labels:\n        - obsidian-mac-ui\n", body)
                if name == "apple-ui":
                    self.assertIn("timeout_minutes: 120\n", body)
                    self.assertIn("needs:\n      - secrets\n", body)
                    self.assertIn("run: .shipyard/jobs/apple-ui.sh\n", body)
                else:
                    self.assertIn("timeout_minutes: 180\n", body)
                    self.assertIn(".shipyard/jobs/apple-ui.sh --tour || result=failed\n", body)
                    self.assertIn('[ "$(cat apple/build/screenshots/result)" = passed ]', body)
                continue
            self.assertIn("OBSIDIAN_CI_SCRIPT:", body)
            self.assertTrue(
                "run: &trusted-ci |" in body or "run: *trusted-ci" in body,
                name,
            )
        rust_script = (ROOT / ".shipyard" / "jobs" / "rust.sh").read_text()
        rust_jobs = sorted(name for name, body in bodies.items() if "OBSIDIAN_RUST_PART:" in body)
        test_jobs = sorted(name for name in rust_jobs if "OBSIDIAN_RUST_PART: test\n" in bodies[name])
        parts = {}
        for name in rust_jobs:
            body = bodies[name]
            self.assertIn("OBSIDIAN_CI_AREA: rust\n", body)
            self.assertIn("OBSIDIAN_CI_SCRIPT: .shipyard/jobs/rust.sh\n", body)
            self.assertIn(f"      - {name}\n", bodies["ci-ok"])
            parts[name] = re.search(r"OBSIDIAN_RUST_PART: (\w+)\n", body).group(1)
            self.assertIn(f"if want {parts[name]}; then", rust_script)
            if name in test_jobs:
                self.assertIn('CONTAINER_ENV: "OBSIDIAN_RUST_PART OBSIDIAN_RUST_SHARD"\n', body)
                self.assertIn('CONTAINER_DOCKER: "1"', body)
                self.assertIn('CONTAINER_POSTGRES: "1"', body)
            else:
                self.assertIn('CONTAINER_ENV: "OBSIDIAN_RUST_PART"\n', body)
                self.assertNotIn("OBSIDIAN_RUST_SHARD", body)
                self.assertNotIn("CONTAINER_DOCKER", body)
                self.assertNotIn("CONTAINER_POSTGRES", body)
        self.assertEqual(parts["rust-lint"], "lint")
        self.assertEqual(parts["rust-release"], "release")
        self.assertEqual(parts["rust"], "test")
        defined = set(re.findall(r"^if want (\w+); then$", rust_script, re.MULTILINE))
        guard = re.search(r'^case "\$part" in\n  ([a-z |]+)\) ;;\n  \*\) .*exit 2 ;;$', rust_script, re.MULTILINE)
        self.assertIsNotNone(guard)
        self.assertEqual(set(guard.group(1).split(" | ")), defined | {"all"})
        self.assertEqual(set(parts.values()), defined)
        shards = {}
        for name in test_jobs:
            found = re.findall(r"OBSIDIAN_RUST_SHARD: (\d+)/(\d+)\n", bodies[name])
            self.assertEqual(len(found), 1, name)
            shards[name] = tuple(int(value) for value in found[0])
        self.assertEqual(shards["rust"][0], 1)
        counts = {count for _, count in shards.values()}
        self.assertEqual(len(counts), 1, shards)
        count = counts.pop()
        self.assertEqual(sorted(index for index, _ in shards.values()), list(range(1, count + 1)))
        shard_guard = re.search(r'^case "\$shard" in\n  ([0-9/ |]+)\) ;;\n  \*\) .*exit 2 ;;$', rust_script, re.MULTILINE)
        self.assertIsNotNone(shard_guard)
        self.assertEqual(
            set(shard_guard.group(1).split(" | ")),
            {"1/1"} | {f"{index}/{count}" for index in range(1, count + 1)},
        )
        self.assertIn('shard="${OBSIDIAN_RUST_SHARD:-1/1}"\n', rust_script)
        self.assertIn('cargo nextest run --workspace --locked --no-fail-fast --partition "slice:$shard"\n', rust_script)
        self.assertEqual(rust_script.count("--doc"), 1)
        self.assertIn(
            '  if [ "${shard%/*}" = 1 ]; then\n    .shipyard/bin/unprivileged.sh cargo test --workspace --locked --doc\n  fi\n',
            rust_script,
        )
        rejected = {
            "lnt": ("1/1", "unknown OBSIDIAN_RUST_PART: lnt"),
            "test": (f"{count + 1}/{count}", f"unknown OBSIDIAN_RUST_SHARD: {count + 1}/{count}"),
            "lint": (f"2/{count}", f"OBSIDIAN_RUST_SHARD 2/{count} needs OBSIDIAN_RUST_PART test, not lint"),
            "all": (f"1/{count}", f"OBSIDIAN_RUST_SHARD 1/{count} needs OBSIDIAN_RUST_PART test, not all"),
        }
        for part, (shard, message) in rejected.items():
            with tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(
                    ["bash", str(ROOT / ".shipyard" / "jobs" / "rust.sh")],
                    cwd=tmp,
                    env=clean_env(OBSIDIAN_RUST_PART=part, OBSIDIAN_RUST_SHARD=shard),
                    capture_output=True,
                    text=True,
                )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn(message, result.stderr)
        self.assertNotIn(".shipyard/bin/container.sh", text)
        self.assertNotIn("docker: true", text)
        self.assertEqual(text.count('CONTAINER_DOCKER: "1"'), 1 + len(test_jobs))

if __name__ == "__main__":
    unittest.main()
