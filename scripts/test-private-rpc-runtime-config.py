#!/usr/bin/env python3
"""Offline credential guards and actual Compose rendering; never starts containers."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "infra/private-rpc/generate-local-credentials.sh"
ROLES = ("app-gateway", "auth-service", "user-service", "wallet-service", "payment-service",
         "ledger-service", "sso-service", "ai-assistant-service")
BASH = shutil.which("bash")
if os.name == "nt":
    candidate = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe"
    if candidate.exists():
        BASH = str(candidate)


def shell_path(value):
    if os.name != "nt":
        return str(value)
    return subprocess.run([BASH, "--noprofile", "--norc", "-c", 'cygpath -u -- "$1"', "path", str(value)],
                          capture_output=True, text=True, check=True, timeout=10).stdout.strip()


class CredentialGuards(unittest.TestCase):
    def setUp(self):
        self.assertTrue(BASH, "Bash is required; no guard tests are skipped")
        self.temporary = tempfile.TemporaryDirectory(prefix="armoney-rpc-guards-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name).resolve()
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.marker = self.directory / "crypto-invoked"
        self.environment = {key: value for key, value in os.environ.items()
                            if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE",
                                               "APPDATA", "LOCALAPPDATA", "PATHEXT", "COMSPEC", "PROGRAMFILES"}}
        self.environment.update(RPC_GUARD_BIN=shell_path(self.bin), RPC_GUARD_UID="1000",
                                RPC_GUARD_MARKER=shell_path(self.marker))
        for name in ("openssl", "keytool"):
            self.stub(name, '#!/bin/sh\nprintf "invoked\\n" >> "$RPC_GUARD_MARKER"\nexit 73\n')
        self.stub("id", '#!/bin/sh\nprintf "%s\\n" "$RPC_GUARD_UID"\n')

    def stub(self, name, content):
        target = self.bin / name
        target.write_text(content, encoding="utf-8", newline="\n")
        target.chmod(0o700)

    def invoke(self, *arguments):
        environment = dict(self.environment)
        # Native Windows -> MSYS command-line conversion can strip apostrophes.
        # Carry hostile path arguments in the environment, preserving exact bytes.
        environment["RPC_GUARD_SCRIPT"] = shell_path(GENERATOR)
        for index, value in enumerate(arguments):
            environment[f"RPC_GUARD_ARG_{index}"] = value
        wrapper = ('if [ "${RPC_GUARD_ONLY_BIN:-}" = true ]; then PATH="$RPC_GUARD_BIN"; '
                   'else PATH="$RPC_GUARD_BIN:/usr/bin:/bin:$PATH"; fi; '
                   'export PATH; exec "$BASH" --noprofile --norc "$RPC_GUARD_SCRIPT" ')
        wrapper += " ".join(f'"$RPC_GUARD_ARG_{index}"' for index in range(len(arguments)))
        return subprocess.run([BASH, "--noprofile", "--norc", "-c", wrapper],
                              cwd=ROOT, env=environment, capture_output=True, text=True, timeout=15)

    def rejected(self, *arguments):
        result = self.invoke(*arguments)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists(), "Invalid destination reached cryptography")
        return result

    def test_absolute_single_argument_and_safe_env_path(self):
        self.rejected()
        self.rejected("relative")
        self.rejected(shell_path(self.directory / "new"), "extra")
        self.rejected(shell_path(self.directory) + "/bad\npath")
        self.rejected(shell_path(self.directory) + "/bad'path")

    def test_repository_root_and_noncanonical_paths_rejected(self):
        self.rejected(shell_path(ROOT))
        self.rejected("/")
        self.rejected(shell_path(self.directory) + "/unused/../new")
        self.assertFalse((self.directory / "new").exists())

    def test_existing_file_and_directory_preserved(self):
        for is_directory in (False, True):
            target = self.directory / ("existing-dir" if is_directory else "existing-file")
            if is_directory:
                target.mkdir()
            sentinel = target / "sentinel" if is_directory else target
            sentinel.write_text("preserve-synthetic", encoding="utf-8")
            self.rejected(shell_path(target))
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve-synthetic")

    def test_missing_parent_and_wrong_uid_rejected(self):
        self.rejected(shell_path(self.directory / "missing" / "new"))
        self.environment["RPC_GUARD_UID"] = "12345"
        self.rejected(shell_path(self.directory / "new"))
        self.assertFalse((self.directory / "new").exists())

    def test_symlink_destination_and_ancestor_rejected(self):
        real = self.directory / "real"
        real.mkdir()
        link = self.directory / "link"
        dangling = self.directory / "dangling"
        if os.name == "nt":
            # Actual filesystem reparse points without Developer Mode/admin symlink privilege.
            for target, destination in ((link, real), (dangling, self.directory / "absent")):
                subprocess.run(["cmd", "/c", "mklink", "/J", str(target), str(destination)],
                               capture_output=True, text=True, check=True, timeout=10)
                self.assertTrue(target.is_junction())
        else:
            link.symlink_to(real, target_is_directory=True)
            dangling.symlink_to(self.directory / "absent", target_is_directory=True)
        self.rejected(shell_path(link) + "/new")
        self.rejected(shell_path(dangling))
        self.assertFalse((real / "new").exists())

    def test_missing_tool_rejected_without_crypto(self):
        self.environment["RPC_GUARD_ONLY_BIN"] = "true"
        (self.bin / "openssl").unlink()
        self.rejected(shell_path(self.directory / "new"))

    def test_crypto_failure_retains_incomplete_directory_without_credentials(self):
        target = self.directory / "incomplete"
        result = self.invoke(shell_path(target))
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.marker.exists(), "Guard harness failed to reach crypto stub")
        self.assertTrue(target.is_dir())
        self.assertIn("incomplete", result.stderr)
        self.assertIn("retained", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertFalse((target / "passwords.env").exists())
        self.marker.unlink()
        self.rejected(shell_path(target))


class ComposeConfiguration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docker = shutil.which("docker")
        if not cls.docker:
            raise RuntimeError("Docker Compose CLI is required for config rendering; no daemon is used")
        cls.temporary = tempfile.TemporaryDirectory(prefix="armoney-rpc-compose-")
        cls.directory = Path(cls.temporary.name).resolve()
        cls.empty_env = cls.directory / "empty.env"
        cls.empty_env.write_text("", encoding="utf-8")
        cls.files = [ROOT / name for name in ("compose.yaml", "compose.sso.yaml", "compose.assistant.yaml", "compose.private-rpc.yaml")]
        cls.environment = {key: value for key, value in os.environ.items()
                           if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE",
                                              "APPDATA", "LOCALAPPDATA", "PATHEXT", "COMSPEC", "PROGRAMFILES"}}
        for file in cls.files:
            for name in re.findall(r"\$\{([A-Z0-9_]+):\?", file.read_text(encoding="utf-8")):
                cls.environment[name] = hashlib.sha256(("synthetic-" + name).encode()).hexdigest()
        cls.environment["RPC_TLS_DIR"] = str(cls.directory / "external-rpc")
        cls.base = cls.render(cls.files[:-1])
        cls.rpc = cls.render(cls.files)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    @classmethod
    def render(cls, files):
        command = [cls.docker, "compose", "--project-directory", str(ROOT), "--env-file", str(cls.empty_env)]
        for file in files:
            command += ["-f", str(file)]
        command += ["config", "--format", "json"]
        result = subprocess.run(command, cwd=ROOT, env=cls.environment, capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise AssertionError("Synthetic Compose configuration failed: " + result.stderr[:1500])
        return json.loads(result.stdout)

    def test_eight_private_listeners_and_individual_read_only_files(self):
        for role in ROLES:
            with self.subTest(role=role):
                service = self.rpc["services"][role]
                env = service["environment"]
                self.assertEqual(env["INTERNAL_GRPC_ENABLED"], "true")
                self.assertEqual(env["INTERNAL_RPC_TRANSPORT"], "grpc")
                self.assertEqual(str(env["INTERNAL_GRPC_PORT"]), "9090")
                self.assertEqual(env["INTERNAL_GRPC_BIND_ADDRESS"], "0.0.0.0")
                mounts = [item for item in service["volumes"] if item["target"].startswith("/run/armoney-rpc/")]
                self.assertEqual(len(mounts), 2)
                for mount in mounts:
                    filename = Path(mount["target"]).name
                    self.assertIn(filename, ("keystore.p12", "truststore.p12"))
                    self.assertEqual(Path(mount["source"]), Path(self.environment["RPC_TLS_DIR"]) / role / filename)
                    self.assertEqual(mount["type"], "bind")
                    self.assertTrue(mount["read_only"])
                    self.assertIs(mount["bind"]["create_host_path"], False)

    def test_no_private_host_ports_uid_changes_or_persistent_resource_renames(self):
        self.assertEqual(self.rpc["name"], self.base["name"])
        self.assertEqual(self.rpc.get("volumes"), self.base.get("volumes"))
        self.assertEqual(self.rpc.get("networks"), self.base.get("networks"))
        self.assertEqual(set(self.rpc["services"]), set(self.base["services"]))
        for role in ROLES:
            self.assertEqual(self.rpc["services"][role].get("ports"), self.base["services"][role].get("ports"))
            self.assertEqual(self.rpc["services"][role].get("user"), self.base["services"][role].get("user"))
            self.assertNotIn("INTERNAL_GRPC_ENABLED", self.base["services"][role].get("environment", {}))

    def test_java_absent_key_password_and_assistant_explicit_requirement(self):
        for role in ROLES:
            env = self.rpc["services"][role]["environment"]
            self.assertNotEqual(env["RPC_TLS_KEYSTORE_PASSWORD"], env["RPC_TLS_TRUSTSTORE_PASSWORD"])
            if role == "ai-assistant-service":
                self.assertEqual(env["RPC_TLS_KEY_PASSWORD"], env["RPC_TLS_KEYSTORE_PASSWORD"])
                self.assertNotIn("INTERNAL_AUTH_KEY", env)
            else:
                self.assertNotIn("RPC_TLS_KEY_PASSWORD", env)
        self.assertNotIn("INTERNAL_AUTH_KEY", self.rpc["services"]["sso-service"]["environment"])

    def test_fixed_targets_primary_binding_and_exact_issuer(self):
        names = {"AUTH": "auth-service", "USER": "user-service", "WALLET": "wallet-service",
                 "PAYMENT": "payment-service", "LEDGER": "ledger-service", "ASSISTANT": "ai-assistant-service",
                 "GATEWAY": "app-gateway", "SSO": "sso-service"}
        for role in ROLES:
            for key, value in self.rpc["services"][role]["environment"].items():
                if key.endswith("_GRPC_TARGET"):
                    self.assertEqual(value, names[key.split("_")[0]] + ":9090")
        self.assertEqual(self.rpc["services"]["sso-service"]["environment"]["ARMONEY_SSO_RPC_ISSUER"],
                         self.rpc["services"]["auth-service"]["environment"]["SSO_ISSUER"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
