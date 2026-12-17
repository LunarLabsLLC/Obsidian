import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".lefthook" / "changed.sh"

CASES = [
    (["docs/notes.md"], "skip", "skip"),
    (["README.md", ".shipyard/pipeline.yml"], "skip", "skip"),
    ([".github/workflows/plane.yml", "scripts/shipyard/sync_pipeline.py"], "skip", "skip"),
    (["android/app/build.gradle.kts", "apple/App.swift", "desktop/src/main.ts"], "skip", "skip"),
    (["extension/src/popup.ts"], "skip", "run"),
    (["design/tokens/color.json"], "skip", "run"),
    (["core/crates/obsidian-vault/src/lib.rs"], "run", "skip"),
    (["server/src/main.rs", "docs/a.md"], "run", "skip"),
    (["spec/vectors/vault/backup.json"], "run", "skip"),
    (["Cargo.lock"], "run", "run"),
    (["rust-toolchain.toml"], "run", "run"),
    (["lefthook.yml"], "run", "run"),
    ([".lefthook/changed.sh"], "run", "run"),
    ([".shipyard/versions"], "run", "run"),
    ([".shipyard/bin/install.sh"], "run", "run"),
    (["tools/new-thing.sh"], "run", "run"),
    (["unknown.toml"], "run", "run"),
    ([], "run", "run"),
]


def git(repo: Path, *args: str) -> str:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT")}
    result = subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True, text=True)
    return result.stdout.strip()


class PrePushChangedTests(unittest.TestCase):
    def test_stages_follow_the_changed_paths(self) -> None:
        for paths, rust, extension in CASES:
            with self.subTest(paths=paths), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                git(repo, "init", "-q", "-b", "main")
                git(repo, "config", "user.email", "ci@example.com")
                git(repo, "config", "user.name", "ci")
                git(repo, "commit", "-q", "--allow-empty", "-m", "base")
                git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
                git(repo, "switch", "-q", "-c", "topic")
                for rel in paths:
                    path = repo / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(rel)
                git(repo, "add", "-A")
                git(repo, "commit", "-q", "--allow-empty", "-m", "change")
                for stage, expected in (("rust", rust), ("extension", extension)):
                    result = subprocess.run(["bash", str(SCRIPT), stage], cwd=repo, capture_output=True, text=True)
                    self.assertEqual(result.stdout.strip(), expected, (stage, result.stderr))

    def test_missing_origin_main_runs_everything(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q", "-b", "main")
            git(repo, "config", "user.email", "ci@example.com")
            git(repo, "config", "user.name", "ci")
            git(repo, "commit", "-q", "--allow-empty", "-m", "base")
            result = subprocess.run(["bash", str(SCRIPT), "rust"], cwd=repo, capture_output=True, text=True)
            self.assertEqual(result.stdout.strip(), "run")
            result = subprocess.run(["bash", str(SCRIPT), "rusty"], cwd=repo, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotEqual(result.stdout.strip(), "skip")


if __name__ == "__main__":
    unittest.main()
