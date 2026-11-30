#!/usr/bin/env python3
"""Offline generator guards with failing crypto stubs; never generates usable credentials or calls Docker."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "infra/history-cache/generate-local-credentials.sh"
BASH = shutil.which("bash")
if os.name == "nt":
    git_bash = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe"
    if git_bash.exists():
        BASH = str(git_bash)


def shell_path(value):
    if os.name != "nt":
        return str(value)
    result = subprocess.run([BASH, "--noprofile", "--norc", "-c", 'cygpath -u -- "$1"', "guard-path", str(value)],
                            capture_output=True, text=True, timeout=10, check=True)
    return result.stdout.strip()


class CredentialGuards(unittest.TestCase):
    def setUp(self):
        if not BASH:
            self.fail("Bash is required for offline generator guards")
        self.temporary = tempfile.TemporaryDirectory(prefix="armoney-history-guards-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name).resolve()
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.marker = self.directory / "crypto-invoked"
        self.environment = {key: value for key, value in os.environ.items()
                            if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE",
                                               "APPDATA", "LOCALAPPDATA", "PATHEXT", "COMSPEC", "PROGRAMFILES"}}
        self.environment.update(PATH=str(self.bin) + os.pathsep + self.environment.get("PATH", ""),
                                HISTORY_CACHE_GUARD_BIN=shell_path(self.bin),
                                HISTORY_CACHE_GUARD_MARKER=shell_path(self.marker), HISTORY_CACHE_GUARD_UID="1000")
        for name in ("openssl", "keytool"):
            self.write_stub(name, '#!/bin/sh\nprintf "invoked\\n" >> "$HISTORY_CACHE_GUARD_MARKER"\nexit 73\n')
        self.write_stub("id", '#!/bin/sh\nprintf "%s\\n" "$HISTORY_CACHE_GUARD_UID"\n')

    def write_stub(self, name, contents):
        target = self.bin / name
        target.write_text(contents, encoding="utf-8", newline="\n")
        target.chmod(0o700)

    def invoke(self, *arguments, environment=None):
        wrapper = ('if [ "${HISTORY_CACHE_GUARD_ONLY_BIN:-}" = true ]; then PATH="$HISTORY_CACHE_GUARD_BIN"; '
                   'else PATH="$HISTORY_CACHE_GUARD_BIN:/usr/bin:/bin:$PATH"; fi; '
                   'export PATH; exec "$BASH" --noprofile --norc "$@"')
        return subprocess.run([BASH, "--noprofile", "--norc", "-c", wrapper, "guard-generator", shell_path(SCRIPT), *arguments],
                              cwd=ROOT, env=environment or self.environment, capture_output=True, text=True, timeout=15)

    def rejected(self, *arguments):
        result = self.invoke(*arguments)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists(), "Invalid destination reached a crypto operation")
        return result

    def test_absolute_single_argument_required(self):
        self.rejected()
        self.rejected("relative-destination")
        self.rejected(shell_path(self.directory / "new"), "extra")

    def test_repository_destination_rejected(self):
        result = self.rejected(shell_path(ROOT))
        self.assertIn("outside the repository", result.stderr)

    def test_existing_directory_and_file_preserved(self):
        for name in ("existing-directory", "existing-file"):
            target = self.directory / name
            if name.endswith("directory"):
                target.mkdir()
                sentinel = target / "sentinel"
            else:
                sentinel = target
            sentinel.write_text("synthetic-preserve-me", encoding="utf-8")
            self.rejected(shell_path(target))
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "synthetic-preserve-me")

    def test_noncanonical_destination_rejected(self):
        self.rejected(shell_path(self.directory) + "/unused/../new")
        self.assertFalse((self.directory / "new").exists())

    def test_missing_parent_rejected_without_creating_it(self):
        self.rejected(shell_path(self.directory / "missing-parent" / "new"))
        self.assertFalse((self.directory / "missing-parent").exists())

    def test_wrong_uid_rejected_before_destination_creation(self):
        self.environment["HISTORY_CACHE_GUARD_UID"] = "12345"
        target = self.directory / "new"
        self.rejected(shell_path(target))
        self.assertFalse(target.exists())

    def test_symlink_destination_and_ancestor_rejected(self):
        real = self.directory / "real"
        real.mkdir()
        link = self.directory / "link"
        dangling = self.directory / "dangling"
        # This case requires actual OS symlink support; inability is a failed prerequisite, not a skip.
        link.symlink_to(real, target_is_directory=True)
        dangling.symlink_to(self.directory / "absent", target_is_directory=True)
        self.rejected(shell_path(link) + "/new")
        self.rejected(shell_path(dangling))
        self.assertFalse((real / "new").exists())

    def test_missing_crypto_prerequisite_rejected(self):
        isolated = dict(self.environment, HISTORY_CACHE_GUARD_ONLY_BIN="true")
        (self.bin / "openssl").unlink()
        result = self.invoke(shell_path(self.directory / "new"), environment=isolated)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists())

    def test_failed_generation_retains_incomplete_external_directory(self):
        target = self.directory / "incomplete"
        result = self.invoke(shell_path(target))
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.marker.exists(), "Crypto stub did not execute; guard harness failed")
        self.assertTrue(target.is_dir())
        self.assertIn("incomplete", result.stderr)
        self.assertIn("retained", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertFalse((target / "tls/client.p12").exists())
        self.marker.unlink()
        self.rejected(shell_path(target))


if __name__ == "__main__":
    unittest.main(verbosity=2)
