"""The documentation-only classifier that lets CI skip the platform matrix."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "ci_docs_only.sh"


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True).stdout.strip()


class DocsOnlyClassifier(unittest.TestCase):
    def classify(self, files, event="pull_request"):
        with tempfile.TemporaryDirectory() as repo:
            git(repo, "init", "-q")
            git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "base")
            base = git(repo, "rev-parse", "HEAD")
            for name in files:
                path = Path(repo, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("x\n")
            git(repo, "add", "-A")
            git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "change")
            head = git(repo, "rev-parse", "HEAD")
            env = {k: v for k, v in os.environ.items() if k != "GITHUB_OUTPUT"}
            env.update(EVENT=event, BASE=base, HEAD=head)
            out = subprocess.run(["bash", str(SCRIPT)], cwd=repo, env=env, check=True, capture_output=True, text=True)
            return out.stdout.strip()

    def test_markdown_and_doc_images_are_documentation_only(self):
        self.assertEqual(self.classify(["README.md", "docs/a.md", "docs/assets/x.png"]), "docs_only=true")

    def test_any_other_file_runs_everything(self):
        self.assertEqual(self.classify(["README.md", "src/lib.rs"]), "docs_only=false")
        self.assertEqual(self.classify(["docs/capabilities.toml"]), "docs_only=false")
        self.assertEqual(self.classify([".github/workflows/ci.yml"]), "docs_only=false")
        self.assertEqual(self.classify(["assets/x.png"]), "docs_only=false")

    def test_pushes_are_never_documentation_only(self):
        self.assertEqual(self.classify(["README.md"], event="push"), "docs_only=false")


if __name__ == "__main__":
    unittest.main()
