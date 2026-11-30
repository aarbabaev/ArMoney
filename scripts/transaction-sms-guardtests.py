"""Offline negative guard tests. Never invokes Docker, HTTP or a database."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("sms_acceptance", Path(__file__).with_name("transaction-sms-acceptance.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SyntheticRoot:
    """Model the Linux CI path on Windows without changing the runtime guard."""
    def __init__(self, text):
        self.text = text

    def __str__(self):
        return self.text

    def __truediv__(self, child):
        return Path("synthetic-unopened-root") / child


class IsolationGuardTest(unittest.TestCase):
    def setUp(self):
        self.root = SyntheticRoot("/work/sms-fixture")
        self.project = "armoney-sms-acceptance-" + "a" * 32
        self.env = {"CI": "true", "ARMONEY_DISPOSABLE_CI": "true", "ARMONEY_SMS_ACCEPTANCE_ISOLATED": "true",
                    "DOCKER_HOST": module.HOST, "GITHUB_WORKSPACE": str(self.root)}
        self.marker = dict(version=1, project=self.project, docker_host=module.HOST, daemon_id="synthetic-inner-id",
                           source_revision="b" * 40, classifier_sha256="c" * 64,
                           images={role: "sha256:" + "d" * 64 for role in module.ROLES})

    def check(self):
        with patch.object(Path, "resolve", return_value=self.root), patch.object(Path, "exists", return_value=False):
            module.guard(self.project, self.marker, self.env, self.root)

    def test_valid_synthetic_marker_passes_pure_guard_only(self):
        self.check()

    def test_each_missing_environment_guard_denies(self):
        for field in list(self.env):
            with self.subTest(field=field):
                old = self.env.pop(field)
                with self.assertRaises(RuntimeError):
                    self.check()
                self.env[field] = old

    def test_host_socket_denied(self):
        self.env["DOCKER_HOST"] = "unix:///var/run/docker.sock"
        with self.assertRaises(RuntimeError):
            self.check()

    def test_wrong_project_and_unknown_marker_fields_denied(self):
        self.marker["project"] = "arman-bank"
        with self.assertRaises(RuntimeError):
            self.check()
        self.marker["project"] = self.project
        self.marker["extra"] = True
        with self.assertRaises(RuntimeError):
            self.check()

    def test_mutable_images_denied(self):
        self.marker["images"]["postgres"] = "postgres:latest"
        with self.assertRaises(RuntimeError):
            self.check()

    def test_local_override_denied(self):
        with patch.object(Path, "resolve", return_value=self.root), patch.object(Path, "exists", return_value=True):
            with self.assertRaises(RuntimeError):
                module.guard(self.project, self.marker, self.env, self.root)

    def test_nondisposable_checkout_denied(self):
        self.root = SyntheticRoot("/home/persistent-bank")
        with self.assertRaises(RuntimeError):
            self.check()


if __name__ == "__main__":
    unittest.main()
