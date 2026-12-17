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


if __name__ == "__main__":
    unittest.main()
