import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".shipyard" / "bin" / "changed.sh"


def git(repo: Path, *args: str) -> None:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT")}
    subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)


class ChangedTests(unittest.TestCase):
    def test_a_diff_larger_than_a_pipe_buffer_still_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q", "-b", "main")
            git(repo, "-c", "user.name=ci", "-c", "user.email=ci@example.com", "commit", "-q", "--allow-empty", "-m", "base")
            files = ["Cargo.lock"] + [f"zz/{index:05d}-{'x' * 80}" for index in range(3000)]
            for rel in files:
                path = repo / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(rel)
            git(repo, "add", "-A")
            git(repo, "-c", "user.name=ci", "-c", "user.email=ci@example.com", "commit", "-q", "-m", "change")
            env = dict(os.environ, SHIPYARD_EVENT="push")
            for _ in range(5):
                result = subprocess.run(["bash", str(SCRIPT), "rust"], cwd=repo, env=env, capture_output=True, text=True)
                self.assertEqual(result.stdout.strip(), "run", result.stderr)

    def main_after_merge(self, changed: str = "core/a.rs", state: str = "success", drift: bool = False, subject: str = "feat: change (#7)") -> str:
        author = ("-c", "user.name=ci", "-c", "user.email=ci@example.com")
        with tempfile.TemporaryDirectory() as tmp:
            repo, tools = Path(tmp) / "repo", Path(tmp) / "tools"
            repo.mkdir()
            tools.mkdir()
            curl = tools / "curl"
            curl.write_text(f"#!/bin/sh\nprintf '{{\\n  \"state\": \"{state}\",\\n  \"statuses\": [{{\"state\": \"success\"}}]\\n}}\\n'\n")
            curl.chmod(0o755)
            git(repo, "init", "-q", "-b", "main")
            git(repo, *author, "commit", "-q", "--allow-empty", "-m", "base")
            git(repo, "remote", "add", "origin", str(repo))
            path = repo / changed
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("tested")
            git(repo, "add", "-A")
            git(repo, *author, "commit", "-q", "-m", "work")
            git(repo, "update-ref", "refs/pull/7/head", "HEAD")
            git(repo, "reset", "-q", "--soft", "HEAD^")
            if drift:
                path.write_text("something else")
                git(repo, "add", "-A")
            git(repo, *author, "commit", "-q", "-m", subject)
            env = dict(os.environ, SHIPYARD_EVENT="push", PATH=f"{tools}:{os.environ['PATH']}")
            result = subprocess.run(["bash", str(SCRIPT), "rust"], cwd=repo, env=env, capture_output=True, text=True)
            return result.stdout.strip()

    def test_main_skips_what_its_pull_request_already_passed(self) -> None:
        self.assertEqual(self.main_after_merge(), "skip")

    def test_main_runs_when_the_pull_request_did_not_pass(self) -> None:
        for state in ("pending", "failure", ""):
            self.assertEqual(self.main_after_merge(state=state), "run", state)

    def test_main_runs_when_the_files_differ_from_the_pull_request(self) -> None:
        self.assertEqual(self.main_after_merge(drift=True), "run")

    def test_main_runs_without_a_pull_request(self) -> None:
        for subject in ("feat: change", "feat: change (#8)"):
            self.assertEqual(self.main_after_merge(subject=subject), "run", subject)

    def test_main_runs_when_the_change_refreshes_the_caches(self) -> None:
        for changed in ("Cargo.lock", "core/crates/a/Cargo.toml", "rust-toolchain.toml", ".shipyard/versions"):
            self.assertEqual(self.main_after_merge(changed=changed), "run", changed)

    def test_a_full_run_ignores_what_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            author = ("-c", "user.name=ci", "-c", "user.email=ci@example.com")
            git(repo, "init", "-q", "-b", "main")
            git(repo, *author, "commit", "-q", "--allow-empty", "-m", "base")
            (repo / "README.md").write_text("changed")
            git(repo, "add", "-A")
            git(repo, *author, "commit", "-q", "-m", "change")
            for full, expected in (("", "skip"), ("1", "run")):
                env = dict(os.environ, SHIPYARD_EVENT="push", OBSIDIAN_CI_FULL=full)
                result = subprocess.run(["bash", str(SCRIPT), "rust"], cwd=repo, env=env, capture_output=True, text=True)
                self.assertEqual(result.stdout.strip(), expected, result.stderr)


if __name__ == "__main__":
    unittest.main()
