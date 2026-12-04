"""Offline tests for scripts/install.sh against a temp-dir "release".

The release is built with the real archive builder and served through a
file:// base URL, so no test touches the network.
"""

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from build_cli_archive import BINARIES, build_archive

INSTALLER = Path(__file__).resolve().parents[1] / "install.sh"
TAG = "v9.9.9"
TARGET = "x86_64-unknown-linux-gnu"
ARCHIVE = f"starlings-{TAG}-{TARGET}.zip"
TOOLS = ("bash", "curl", "unzip", "sha256sum", "getconf")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(
    sys.platform.startswith("linux") and all(shutil.which(tool) for tool in TOOLS),
    "needs Linux with bash, curl, unzip and coreutils",
)
class InstallScriptTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        # Holds only the fake cosign some tests add; the rest is the ambient PATH.
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.path = f"{self.tools}{os.pathsep}{os.environ['PATH']}"
        self.stage = self.root / "stage"
        self.stage.mkdir()
        for name in BINARIES:
            binary = self.stage / name
            binary.write_text(f'#!/bin/sh\necho "{name} 9.9.9"\n', encoding="utf-8")
            binary.chmod(0o755)
        self.release = self.root / "releases" / TAG
        self.release.mkdir(parents=True)
        build_archive(self.stage, self.release / ARCHIVE)
        self.write_sums()
        self.prefix = self.root / "prefix"

    def tearDown(self):
        self.temporary.cleanup()

    def write_sums(self, digest: str | None = None):
        digest = digest or _sha256(self.release / ARCHIVE)
        # The exact row format of `sha256sum` run inside dist/ by release.yml.
        (self.release / "SHA256SUMS").write_text(
            f"{'0' * 64}  ./starlings-{TAG}-{TARGET}.cdx.json\n{digest}  ./{ARCHIVE}\n",
            encoding="utf-8",
        )

    def run_installer(self, *args: str, env: dict[str, str] | None = None, base: bool = True):
        command = ["bash", str(INSTALLER), "--prefix", str(self.prefix)]
        if base:
            command += ["--base-url", (self.root / "releases").as_uri(), "--version", TAG]
        command += args  # a later --version replaces the default one
        environment = {
            "PATH": self.path,
            "HOME": str(self.root / "home"),
            "TMPDIR": str(self.root),
            **(env or {}),
        }
        return subprocess.run(
            command, env=environment, capture_output=True, text=True, timeout=60, check=False
        )

    def installed(self) -> list[str]:
        directory = self.prefix / "bin"
        return sorted(path.name for path in directory.iterdir()) if directory.is_dir() else []

    def fake_cosign(self, exit_code: int):
        cosign = self.tools / "cosign"
        cosign.write_text(
            f'#!/bin/sh\necho "$@" > "{self.root}/cosign-args"\nexit {exit_code}\n',
            encoding="utf-8",
        )
        cosign.chmod(0o755)
        bundle = self.release / "SHA256SUMS.sigstore.json"
        bundle.write_text("{}", encoding="utf-8")

    def test_installer_and_archive_builder_agree_on_the_binary_set(self):
        text = INSTALLER.read_text(encoding="utf-8")
        match = re.search(r'^EXPECTED_BINARIES="([^"]+)"$', text, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(sorted(match.group(1).split()), sorted(BINARIES))
        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("\nset -euo pipefail\n", text)
        self.assertTrue(os.access(INSTALLER, os.X_OK))

    def test_installs_verified_archive_then_uninstalls(self):
        # A developer machine with a real cosign would (correctly) reject the
        # unsigned fixture; the signature paths have their own test below.
        mode = [] if shutil.which("cosign") is None else ["--signature", "skip"]
        result = self.run_installer(*mode)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installed(), sorted(BINARIES))
        for name in BINARIES:
            mode = (self.prefix / "bin" / name).stat().st_mode
            self.assertEqual(stat.S_IMODE(mode), 0o755)
        self.assertIn("SHA-256 verified", result.stdout)
        self.assertIn("Installed: starlings 9.9.9", result.stdout)
        if shutil.which("cosign") is None:
            self.assertIn("Sigstore signature was NOT checked", result.stdout)
        self.assertIn("docs/QUICKSTART.md", result.stdout)
        manifest = (self.prefix / "share/starlings/install-manifest").read_text()
        self.assertIn(f"version={TAG}", manifest)
        self.assertEqual(manifest.count("file="), len(BINARIES))
        leftovers = [path.name for path in self.root.iterdir() if "starlings-install" in path.name]
        self.assertEqual(leftovers, [])

        other = self.prefix / "bin" / "unrelated-tool"
        other.write_text("keep me", encoding="utf-8")
        result = self.run_installer("--uninstall", base=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installed(), ["unrelated-tool"])
        self.assertFalse((self.prefix / "share/starlings").exists())
        self.assertIn("Configuration and data were left in place", result.stdout)

    def test_dry_run_prints_the_plan_and_writes_nothing(self):
        result = self.run_installer("--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"would download {(self.root / 'releases').as_uri()}/{TAG}/{ARCHIVE}", result.stdout)
        self.assertIn("/SHA256SUMS", result.stdout)
        self.assertIn("would verify the archive's SHA-256", result.stdout)
        self.assertIn(f"would install into {self.prefix}/bin", result.stdout)
        self.assertFalse(self.prefix.exists())

        default = self.run_installer("--dry-run", "--version", "v1.2.3", base=False)
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertIn(
            "https://github.com/surya-koritala/AIagentOS/releases/download/v1.2.3/"
            f"starlings-v1.2.3-{TARGET}.zip",
            default.stdout,
        )
        renamed = self.run_installer(
            "--dry-run", "--version", "v1.2.3", base=False, env={"STARLINGS_REPO": "owner/starlings"}
        )
        self.assertIn("https://github.com/owner/starlings/releases/download/v1.2.3/", renamed.stdout)

    def test_checksum_mismatch_refuses_and_installs_nothing(self):
        self.write_sums("f" * 64)
        result = self.run_installer()
        self.assertEqual(result.returncode, 1)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertIn("Nothing was installed", result.stderr)
        self.assertEqual(self.installed(), [])

    def test_missing_duplicate_or_malformed_checksum_rows_refuse(self):
        sums = self.release / "SHA256SUMS"
        digest = _sha256(self.release / ARCHIVE)
        cases = {
            "does not list": f"{digest}  ./some-other-file.zip\n",
            "more than once": f"{digest}  ./{ARCHIVE}\n{digest}  {ARCHIVE}\n",
            "malformed digest": f"{digest[:40]}  ./{ARCHIVE}\n",
        }
        for message, content in cases.items():
            with self.subTest(message):
                sums.write_text(content, encoding="utf-8")
                result = self.run_installer()
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
                self.assertEqual(self.installed(), [])

    def test_missing_release_explains_the_source_fallback(self):
        result = self.run_installer("--version", "v0.0.1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not download", result.stderr)
        self.assertIn("cargo install --locked --path crates/cli", result.stderr)

    def test_archive_with_unexpected_entries_is_refused_even_with_a_valid_checksum(self):
        archive = self.release / ARCHIVE
        with zipfile.ZipFile(archive, "a") as handle:
            handle.writestr("extra-tool", "#!/bin/sh\n")
        self.write_sums()
        result = self.run_installer()
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not contain exactly the expected binaries", result.stderr)
        self.assertEqual(self.installed(), [])

        archive.unlink()
        with zipfile.ZipFile(archive, "w") as handle:
            for name in BINARIES[:-1]:
                handle.writestr(name, "#!/bin/sh\n")
            handle.writestr(f"../{BINARIES[-1]}", "#!/bin/sh\n")
        self.write_sums()
        result = self.run_installer()
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not contain exactly the expected binaries", result.stderr)
        self.assertFalse((self.root / BINARIES[-1]).exists())

    def test_unsupported_platforms_fail_with_an_actionable_message(self):
        cases = [
            ({"STARLINGS_INSTALL_TEST_ARCH": "riscv64"}, "CPU architecture 'riscv64'"),
            ({"STARLINGS_INSTALL_TEST_OS": "Darwin"}, "supports Linux only"),
            ({"STARLINGS_INSTALL_TEST_LIBC": "musl"}, "musl C library"),
            ({"STARLINGS_INSTALL_TEST_LIBC": "glibc-2.31"}, "need glibc 2.35 or newer"),
        ]
        for env, message in cases:
            with self.subTest(message):
                result = self.run_installer(env=env)
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
                self.assertIn("cargo install --locked --path crates/cli", result.stderr)
                self.assertEqual(self.installed(), [])

    def test_aarch64_selects_its_own_archive(self):
        result = self.run_installer("--dry-run", env={"STARLINGS_INSTALL_TEST_ARCH": "aarch64"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"starlings-{TAG}-aarch64-unknown-linux-gnu.zip", result.stdout)

    def test_unsafe_sources_and_arguments_are_rejected_before_any_download(self):
        cases = [
            (["--base-url", "http://example.com/releases", "--version", TAG], 1, "non-loopback"),
            (["--base-url", "ftp://example.com/x", "--version", TAG], 1, "--base-url must start"),
            (["--base-url", "https://example.com/x"], 2, "needs an explicit --version"),
            (["--version", "latest; rm -rf /"], 2, "release tag"),
            (["--version", "v1/../../x"], 2, "unsupported characters"),
            (["--signature", "maybe"], 2, "auto, require or skip"),
            (["--frobnicate"], 2, "unrecognized argument"),
        ]
        for arguments, code, message in cases:
            with self.subTest(message):
                result = self.run_installer(*arguments, base=False)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertFalse(self.prefix.exists())
        relative = subprocess.run(
            ["bash", str(INSTALLER), "--prefix", "relative/dir", "--dry-run", "--version", TAG],
            env={"PATH": self.path, "HOME": str(self.root)},
            capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        self.assertEqual(relative.returncode, 1)
        self.assertIn("absolute path", relative.stderr)

    def test_signature_is_enforced_whenever_cosign_is_present(self):
        if shutil.which("cosign") is None:
            required = self.run_installer("--signature", "require")
            self.assertEqual(required.returncode, 1)
            self.assertIn("cosign is not installed", required.stderr)
            self.assertEqual(self.installed(), [])

        self.fake_cosign(1)
        rejected = self.run_installer()
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("Sigstore verification of SHA256SUMS failed", rejected.stderr)
        self.assertEqual(self.installed(), [])

        (self.release / "SHA256SUMS.sigstore.json").unlink()
        unsigned = self.run_installer()
        self.assertEqual(unsigned.returncode, 1)
        self.assertIn("has no SHA256SUMS.sigstore.json", unsigned.stderr)
        self.assertEqual(self.installed(), [])

        skipped = self.run_installer("--signature", "skip")
        self.assertEqual(skipped.returncode, 0, skipped.stderr)
        self.assertIn("Signature check skipped", skipped.stdout)

        self.fake_cosign(0)
        accepted = self.run_installer("--signature", "require")
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertIn("Sigstore signature of SHA256SUMS verified", accepted.stdout)
        arguments = (self.root / "cosign-args").read_text()
        self.assertIn(
            "--certificate-identity https://github.com/surya-koritala/AIagentOS/"
            f".github/workflows/release.yml@refs/tags/{TAG}",
            arguments,
        )
        self.assertIn("--certificate-oidc-issuer https://token.actions.githubusercontent.com", arguments)


if __name__ == "__main__":
    unittest.main()
