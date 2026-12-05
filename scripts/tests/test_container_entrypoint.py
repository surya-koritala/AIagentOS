import os
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
ENTRYPOINT = REPO_ROOT / "docker" / "entrypoint.sh"


class ContainerEntrypointTests(unittest.TestCase):
    def run_entrypoint(self, root: Path, **overrides: str) -> subprocess.CompletedProcess[str]:
        environment = {
            **os.environ,
            "HOME": str(root),
            "XDG_CONFIG_HOME": str(root / "config"),
            "XDG_DATA_HOME": str(root / "data"),
            **overrides,
        }
        return subprocess.run(
            [
                "sh",
                str(ENTRYPOINT),
                "sh",
                "-c",
                'cat "$XDG_CONFIG_HOME/starlings/config.toml"',
            ],
            check=False,
            capture_output=True,
            text=True,
            env=environment,
        )

    def test_renders_valid_scheduled_backup_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            backup_root = Path(directory) / "backups"
            result = self.run_entrypoint(
                Path(directory),
                STARLINGS_BACKUP_ENABLED="true",
                STARLINGS_BACKUP_ROOT=str(backup_root),
                STARLINGS_BACKUP_INTERVAL_SECONDS="300",
                STARLINGS_BACKUP_RUN_ON_START="false",
                STARLINGS_BACKUP_KEEP_LATEST="5",
                STARLINGS_BACKUP_MAX_AGE_SECONDS="86400",
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        config = tomllib.loads(result.stdout)
        self.assertEqual(
            config["backup"],
            {
                "enabled": True,
                "root": str(backup_root),
                "interval_seconds": 300,
                "run_on_start": False,
                "keep_latest": 5,
                "max_age_seconds": 86400,
            },
        )

    def test_reads_legacy_agentos_names_with_a_deprecation_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            backup_root = Path(directory) / "legacy-backups"
            result = self.run_entrypoint(
                Path(directory),
                AGENTOS_LLM_PROVIDER="openai",
                AGENTOS_BACKUP_ENABLED="true",
                AGENTOS_BACKUP_ROOT=str(backup_root),
                AGENTOS_BACKUP_KEEP_LATEST="7",
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        config = tomllib.loads(result.stdout)
        self.assertEqual(config["llm_provider"], "openai")
        self.assertTrue(config["backup"]["enabled"])
        self.assertEqual(config["backup"]["root"], str(backup_root))
        self.assertEqual(config["backup"]["keep_latest"], 7)
        for name in ("LLM_PROVIDER", "BACKUP_ENABLED", "BACKUP_ROOT", "BACKUP_KEEP_LATEST"):
            self.assertEqual(
                result.stderr.count(f"AGENTOS_{name} is deprecated; rename it to STARLINGS_{name}"),
                1,
                result.stderr,
            )

    def test_current_name_wins_over_legacy_name(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_entrypoint(
                Path(directory),
                STARLINGS_MODEL="new-model",
                AGENTOS_MODEL="old-model",
                AGENTOS_STORAGE_KEY_ID="$(touch injected)",
                STARLINGS_STORAGE_KEY_ID="kept-id",
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        config = tomllib.loads(result.stdout)
        self.assertEqual(config["default_model"], "new-model")
        self.assertIn("AGENTOS_MODEL is ignored because STARLINGS_MODEL is set", result.stderr)
        self.assertNotIn("deprecated", result.stderr)

    def test_legacy_values_are_copied_not_evaluated(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "evaluated"
            result = self.run_entrypoint(
                Path(directory),
                AGENTOS_MODEL=f"$(touch {marker})",
            )
            self.assertFalse(marker.exists(), "legacy value was evaluated by the shell")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(tomllib.loads(result.stdout)["default_model"], f"$(touch {marker})")

    def test_renders_paired_backup_signing_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            signing_key = root / "backup-signing.pk8"
            signing_key.write_bytes(b"test-key-material")
            signing_key.chmod(0o600)
            result = self.run_entrypoint(
                root,
                STARLINGS_BACKUP_SIGNING_KEY_PATH=str(signing_key),
                STARLINGS_BACKUP_SIGNING_KEY_ID="release-2026.1",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            config = tomllib.loads(result.stdout)
            self.assertEqual(
                config["backup"]["signing_key_path"], str(signing_key)
            )
            self.assertEqual(
                config["backup"]["signing_key_id"], "release-2026.1"
            )

    def test_rejects_relative_or_injectable_root_and_non_numeric_policy(self):
        invalid = (
            {"STARLINGS_BACKUP_ROOT": "relative/backups"},
            {"STARLINGS_BACKUP_ROOT": '/backups"\nenabled = false'},
            {"STARLINGS_BACKUP_INTERVAL_SECONDS": "1h"},
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory() as directory:
                result = self.run_entrypoint(Path(directory), **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("error:", result.stderr)

    def test_rejects_unpaired_or_unsafe_backup_signing_identity(self):
        invalid = (
            {"STARLINGS_BACKUP_SIGNING_KEY_ID": "release-1"},
            {
                "STARLINGS_BACKUP_SIGNING_KEY_PATH": "relative/key.pk8",
                "STARLINGS_BACKUP_SIGNING_KEY_ID": "release-1",
            },
            {
                "STARLINGS_BACKUP_SIGNING_KEY_PATH": "/missing/key.pk8",
                "STARLINGS_BACKUP_SIGNING_KEY_ID": "release-1",
            },
            {
                "STARLINGS_BACKUP_SIGNING_KEY_PATH": "/tmp/key.pk8",
                "STARLINGS_BACKUP_SIGNING_KEY_ID": 'bad"\nenabled=false',
            },
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory() as directory:
                result = self.run_entrypoint(Path(directory), **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("error:", result.stderr)

    def test_renders_required_storage_encryption_with_separate_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            storage_key = root / "keys" / "storage.json"
            storage_key.parent.mkdir()
            storage_key.write_text('{"test":"operator-custodied"}')
            storage_key.chmod(0o600)
            retired_key = storage_key.parent / "retired.json"
            retired_key.write_text('{"test":"retired"}')
            retired_key.chmod(0o600)
            result = self.run_entrypoint(
                root,
                STARLINGS_STORAGE_ENCRYPTION_REQUIRED="true",
                STARLINGS_STORAGE_KEY_PATH=str(storage_key),
                STARLINGS_STORAGE_RETIRED_KEY_PATHS=str(retired_key),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            config = tomllib.loads(result.stdout)
            self.assertEqual(
                config["storage_encryption"],
                {
                    "required": True,
                    "key_path": str(storage_key),
                    "retired_key_paths": [str(retired_key)],
                },
            )

    def test_rejects_missing_relative_or_injectable_storage_key_policy(self):
        invalid = (
            {"STARLINGS_STORAGE_ENCRYPTION_REQUIRED": "true"},
            {
                "STARLINGS_STORAGE_ENCRYPTION_REQUIRED": "true",
                "STARLINGS_STORAGE_KEY_PATH": "relative/storage.json",
            },
            {
                "STARLINGS_STORAGE_KEY_PATH": '/keys/key"\nrequired = false',
            },
            {"STARLINGS_STORAGE_KEY_AUTO_GENERATE": "sometimes"},
            {"STARLINGS_STORAGE_RETIRED_KEY_PATHS": "/keys/old.json"},
            {
                "STARLINGS_STORAGE_KEY_PATH": "/keys/current.json",
                "STARLINGS_STORAGE_RETIRED_KEY_PATHS": "relative/old.json",
            },
            {
                "STARLINGS_STORAGE_KEY_PATH": "/keys/current.json",
                "STARLINGS_STORAGE_RETIRED_KEY_PATHS": "/keys/current.json",
            },
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory() as directory:
                result = self.run_entrypoint(Path(directory), **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("error:", result.stderr)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self.run_entrypoint(
                root,
                STARLINGS_STORAGE_KEY_PATH=str(root / "keys" / "storage.json"),
                STARLINGS_STORAGE_KEY_ID='bad"\nkey_path="/tmp/other"',
                STARLINGS_STORAGE_KEY_AUTO_GENERATE="true",
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("error:", result.stderr)

    def test_auto_generation_is_one_time_and_uses_operator_key_command(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            stub = bin_dir / "starlingsctl"
            stub.write_text(
                "#!/bin/sh\n"
                "[ \"$1\" = storage-key-generate ] || exit 9\n"
                "printf '{\"generated\":true}\\n' > \"$3\"\n"
                "chmod 600 \"$3\"\n"
            )
            stub.chmod(0o700)
            storage_key = root / "keys" / "storage.json"
            result = self.run_entrypoint(
                root,
                PATH=f"{bin_dir}:{os.environ.get('PATH', '')}",
                STARLINGS_STORAGE_ENCRYPTION_REQUIRED="true",
                STARLINGS_STORAGE_KEY_PATH=str(storage_key),
                STARLINGS_STORAGE_KEY_ID="container-generation-1",
                STARLINGS_STORAGE_KEY_AUTO_GENERATE="true",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(storage_key.read_text(), '{"generated":true}\n')

            # A second boot must reuse the file, not invoke key generation.
            stub.write_text("#!/bin/sh\nexit 8\n")
            stub.chmod(0o700)
            second = self.run_entrypoint(
                root,
                PATH=f"{bin_dir}:{os.environ.get('PATH', '')}",
                STARLINGS_STORAGE_ENCRYPTION_REQUIRED="true",
                STARLINGS_STORAGE_KEY_PATH=str(storage_key),
                STARLINGS_STORAGE_KEY_AUTO_GENERATE="true",
            )
            self.assertEqual(second.returncode, 0, second.stderr)


    def test_renders_receipt_key_workspace_root_and_process_isolation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt_key = root / "secrets" / "receipt-signing-key.pk8"
            receipt_key.parent.mkdir()
            receipt_key.write_bytes(b"test-key-material")
            receipt_key.chmod(0o440)
            result = self.run_entrypoint(
                root,
                STARLINGS_RECEIPT_SIGNING_KEY_PATH=str(receipt_key),
                STARLINGS_WORKSPACE_ROOT="/data/workspaces",
                STARLINGS_SANDBOX_ISOLATION="process",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            config = tomllib.loads(result.stdout)
            self.assertEqual(
                config["receipts"], {"signing_key_path": str(receipt_key)}
            )
            self.assertEqual(
                config["sandbox"],
                {"isolation": "process", "workspace_root": "/data/workspaces"},
            )

    def test_defaults_keep_filesystem_isolation_and_no_receipt_key(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_entrypoint(Path(directory))
            self.assertEqual(result.returncode, 0, result.stderr)
            config = tomllib.loads(result.stdout)
            self.assertNotIn("receipts", config)
            self.assertEqual(config["sandbox"], {"isolation": "filesystem"})

    def test_rejects_missing_or_unsafe_receipt_key_and_workspace_settings(self):
        invalid = (
            {"STARLINGS_RECEIPT_SIGNING_KEY_PATH": "/nonexistent/receipt.pk8"},
            {"STARLINGS_RECEIPT_SIGNING_KEY_PATH": "relative/receipt.pk8"},
            {"STARLINGS_WORKSPACE_ROOT": "relative"},
            {"STARLINGS_WORKSPACE_ROOT": '/data/"; echo pwned'},
            {"STARLINGS_SANDBOX_ISOLATION": "container"},
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with tempfile.TemporaryDirectory() as directory:
                    result = self.run_entrypoint(Path(directory), **overrides)
                self.assertNotEqual(result.returncode, 0, overrides)


if __name__ == "__main__":
    unittest.main()
