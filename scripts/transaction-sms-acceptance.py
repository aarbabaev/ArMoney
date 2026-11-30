"""Root-run, prebuilt-image acceptance. Refuses host Docker and non-disposable CI.

Synthetic directory/contact responses are transport fixtures, NOT Auth verification
acceptance. Financial outcomes always come from the real Ledger process.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
HOST = "unix:///run/inner-docker/docker.sock"
KEY = "synthetic_sms_acceptance_service_key_00001"
READER = "synthetic_sms_acceptance_reader_000000002"
ROLES = {"payment", "ledger", "sandbox", "python", "postgres"}


def need(value):
    if not value:
        raise RuntimeError("SMS acceptance assertion failed; payload withheld")


def guard(project, marker, env, root=ROOT):
    need(env.get("CI") == "true" and env.get("ARMONEY_DISPOSABLE_CI") == "true")
    need(env.get("ARMONEY_SMS_ACCEPTANCE_ISOLATED") == "true" and env.get("DOCKER_HOST") == HOST)
    need(str(root).startswith("/work/") and env.get("GITHUB_WORKSPACE", "").startswith("/work/"))
    need(Path(env["GITHUB_WORKSPACE"]).resolve() == root)
    need(not (root / ".env").exists() and not (root / "compose.override.yaml").exists())
    need(re.fullmatch(r"armoney-sms-acceptance-[a-f0-9]{32}", project) is not None)
    need(set(marker) == {"version", "project", "docker_host", "daemon_id", "source_revision", "classifier_sha256", "images"})
    need(type(marker["version"]) is int and marker["version"] == 1)
    need(marker["project"] == project and marker["docker_host"] == HOST)
    need(type(marker["daemon_id"]) is str and 0 < len(marker["daemon_id"]) <= 128)
    need(re.fullmatch("[a-f0-9]{40}", marker["source_revision"]) is not None)
    need(re.fullmatch("[a-f0-9]{64}", marker["classifier_sha256"]) is not None)
    need(set(marker["images"]) == ROLES)
    need(all(re.fullmatch("sha256:[a-f0-9]{64}", v) for v in marker["images"].values()))


def command(args, data=None, timeout=90):
    result = subprocess.run(args, input=data, capture_output=True, text=True, cwd=ROOT, timeout=timeout)
    need(result.returncode == 0)
    return result.stdout


class Run:
    def __init__(self, project, marker):
        guard(project, marker, os.environ)
        self.project, self.marker = project, marker
        need(self.docker("info", "--format", "{{.ID}}").strip() == marker["daemon_id"])
        need(command(["git", "rev-parse", "HEAD"]).strip() == marker["source_revision"])
        need(not command(["git", "status", "--porcelain", "--untracked-files=all"]).strip())
        classifier = ROOT / "payment-service/build/libs/payment-service-0.1.0-sms-acceptance.jar"
        need(classifier.is_file() and not classifier.is_symlink())
        need(hashlib.sha256(classifier.read_bytes()).hexdigest() == marker["classifier_sha256"])
        for role, image in marker["images"].items():
            info = json.loads(self.docker("image", "inspect", image))[0]
            need(info["Id"] == image and info["Os"] == "linux" and info["Architecture"] == "amd64")
            if role in {"payment", "ledger", "sandbox"}:
                need(info["Config"].get("Labels", {}).get("io.armoney.sms.source-revision") == marker["source_revision"])
        for role in ROLES:
            os.environ["ARMONEY_SMS_" + role.upper() + "_IMAGE"] = marker["images"][role]
        self.base = ["compose", "--project-name", project, "--file", str(ROOT / "compose.transaction-sms-acceptance.yaml")]
        config = json.loads(self.dc("config", "--format", "json"))
        need(set(config["services"]) == {"sms-payment-db", "sms-ledger-db", "sms-ledger", "sms-store", "sms-sandbox", "sms-payment"})
        need(all(not s.get("ports") and not s.get("privileged") and not s.get("network_mode") for s in config["services"].values()))
        need(all(not v.get("external") and v["name"].startswith(project + "_") for v in config["volumes"].values()))
        need(all(n.get("internal") and not n.get("external") and n["name"].startswith(project + "_") for n in config["networks"].values()))
        need(not self.docker("ps", "-aq", "--filter", "label=com.docker.compose.project=" + project).strip())
        need(not self.docker("volume", "ls", "-q", "--filter", "label=com.docker.compose.project=" + project).strip())
        need(not self.docker("network", "ls", "-q", "--filter", "label=com.docker.compose.project=" + project).strip())

    def docker(self, *args, data=None, timeout=90):
        # Every operation targets the verified inner socket explicitly, including cleanup.
        return command(["docker", "--host", HOST, *args], data, timeout)

    def dc(self, *args, data=None, timeout=90):
        return self.docker(*self.base, *args, data=data, timeout=timeout)

    def http(self, method, url, body=None, headers=None):
        raw = self.dc("exec", "-T", "sms-sandbox", "python", "/harness/transaction-sms-fixture.py", "request",
                      data=json.dumps(dict(method=method, url=url, body=body, headers=headers or {})))
        return json.loads(raw)

    def control(self, **change):
        need(self.http("PUT", "http://127.0.0.1:8080/control", change, {"X-Service-Key": KEY})[0] == 200)

    def cli(self, *args):
        raw = self.dc("run", "--rm", "--no-deps", "-T", "sms-payment", *args)
        # Logs are not evidence, and cannot accidentally become printed payloads.
        rows = [json.loads(line) for line in raw.splitlines() if line.startswith("{")]
        need(len(rows) == 1)
        return rows[0]

    def status(self, payment):
        return self.cli("status", "--requester", self.alice, "--payment", payment)

    def inbox(self):
        code, rows = self.http("GET", "http://sms-store:8080/api/messages?purpose=TRANSACTION_SMS", headers={"Authorization": "Bearer " + READER})
        need(code == 200 and type(rows) is list)
        return rows

    def wait(self, predicate, seconds=80):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                if predicate():
                    return
            except RuntimeError:
                pass  # Bounded startup/dependency outage; never interpreted as a pass.
            time.sleep(1)
        need(False)

    def ticks(self, payment, expected):
        def done():
            self.cli("sms-tick")
            state = self.status(payment)
            return bool(state["outbox"]) and all(r["status"] == expected for r in state["outbox"])
        self.wait(done, 85)

    def submit(self, key, amount=125):
        result = self.cli("submit", "--requester", self.alice, "--recipient", self.bob,
                          "--source-wallet", self.aw, "--recipient-phone", "+971500000002", "--amount", str(amount), "--key", key)
        payment = result["payment_id"]
        need(str(uuid.UUID(payment)) == payment)
        self.wait(lambda: self.payment_done(payment), 40)
        return payment

    def payment_done(self, payment):
        self.cli("payment-tick")
        return self.status(payment)["paymentstatus"] in {"COMPLETED", "REJECTED"}

    def ledger(self, method, path, owner, body=None):
        return self.http(method, "http://sms-ledger:8080" + path, body, {"X-Service-Key": KEY, "X-Identity-Id": owner, "Content-Type": "application/json"})

    def financial(self):
        # These readouts must remain identical throughout delivery faults/replay.
        a = self.ledger("GET", "/v1/ledger/accounts/" + self.a, self.alice)
        b = self.ledger("GET", "/v1/ledger/accounts/" + self.b, self.bob)
        need(a[0] == b[0] == 200)
        return a[1]["balance_minor"], b[1]["balance_minor"]

    def setup(self):
        self.dc("up", "-d", "--no-build", "sms-payment-db", "sms-ledger-db", "sms-sandbox", "sms-store")
        for service, database in [("sms-payment-db", "sms_acceptance"), ("sms-ledger-db", "sms_ledger_acceptance")]:
            self.wait(lambda: self.ready_db(service, database), 60)
        self.dc("up", "-d", "--no-build", "sms-ledger")
        self.wait(lambda: self.http("GET", "http://sms-ledger:8080/health/ready")[0] == 200, 60)
        self.wait(lambda: self.http("GET", "http://sms-store:8080/health/ready")[0] == 200, 40)
        self.alice, self.bob, self.aw, self.bw = [str(uuid.uuid4()) for _ in range(4)]
        code, a = self.ledger("POST", "/v1/ledger/accounts", self.alice, {"wallet_id": self.aw, "currency": "AED"})
        need(code == 200)
        code, b = self.ledger("POST", "/v1/ledger/accounts", self.bob, {"wallet_id": self.bw, "currency": "AED"})
        need(code == 200)
        self.a, self.b = str(uuid.UUID(a["id"])), str(uuid.UUID(b["id"]))
        wallets = {wallet: dict(id=wallet, owner_id=owner, currency="AED", status="ACTIVE", provisioning_status="READY", ledger_account_id=account)
                   for wallet, owner, account in [(self.aw, self.alice, self.a), (self.bw, self.bob, self.b)]}
        self.contacts = {owner: dict(identity_id=owner, phone_number=phone, phone_verified=True, contact_version=1)
                         for owner, phone in [(self.alice, "+971500000001"), (self.bob, "+971500000002")]}
        self.control(wallets=wallets, contacts=self.contacts)
        clearing, wallet, payment = [str(uuid.uuid4()) for _ in range(3)]
        # Only locally generated/round-tripped canonical UUIDs are interpolated.
        sql = f"BEGIN; INSERT INTO accounts(id,wallet_id,currency,account_kind) VALUES ('{clearing}','{wallet}','AED','CLEARING'); INSERT INTO transfers(payment_id,debit_account_id,credit_account_id,currency,amount_minor) VALUES ('{payment}','{clearing}','{self.a}','AED',10000); COMMIT;"
        self.dc("exec", "-T", "sms-ledger-db", "psql", "-U", "sms_acceptance", "-d", "sms_ledger_acceptance", "-v", "ON_ERROR_STOP=1", data=sql)
        need(self.financial() == (10000, 0))

    def ready_db(self, service, database):
        try:
            self.dc("exec", "-T", service, "pg_isready", "-h", "127.0.0.1", "-U", "sms_acceptance", "-d", database)
            return True
        except RuntimeError:
            return False

    def cases(self):
        checks = {}
        first = self.submit("sms-lost-ack")
        need(self.status(first)["paymentstatus"] == "COMPLETED")
        baseline = self.financial()
        self.control(mode="drop")
        self.cli("sms-tick")
        need(len(self.inbox()) == 1)
        self.control(mode="normal")
        self.ticks(first, "SENT")
        need(len(self.inbox()) == 2 and self.financial() == baseline)
        need(self.submit("sms-lost-ack") == first)
        self.cli("sms-tick")
        need(len(self.inbox()) == 2 and self.financial() == baseline)
        self.dc("restart", "sms-store")
        self.wait(lambda: len(self.inbox()) == 2, 30)
        checks["lost_ack_replay_and_sandbox_restart"] = True

        outage = self.submit("sms-outage")
        baseline = self.financial()
        self.control(mode="outage")
        self.cli("sms-tick"); self.cli("sms-tick")
        need(self.status(outage)["paymentstatus"] == "COMPLETED" and self.financial() == baseline)
        self.control(mode="normal")
        self.ticks(outage, "SENT")
        need(len(self.inbox()) == 4 and self.financial() == baseline)
        checks["channel_outage_preserves_confirmed_payment"] = True

        change = self.submit("sms-contact-change")
        baseline = self.financial()
        self.control(mode="outage")
        self.cli("sms-tick"); self.cli("sms-tick")
        for contact in self.contacts.values():
            contact.update(phone_number="+971500000003", contact_version=2)
        self.control(mode="normal", contacts=self.contacts)
        self.ticks(change, "SKIPPED")
        need(len(self.inbox()) == 4 and self.financial() == baseline)
        checks["changed_pinned_contact_skips_without_retarget"] = True
        # Restore trusted transport fixture only; this does not establish Auth ownership.
        self.contacts[self.alice].update(phone_number="+971500000001", contact_version=3)
        self.contacts[self.bob].update(phone_number="+971500000002", contact_version=3)
        self.control(contacts=self.contacts)

        missing = self.submit("sms-missing-contact")
        baseline = self.financial()
        self.control(contacts={})
        self.ticks(missing, "SKIPPED")
        need(len(self.inbox()) == 4 and self.financial() == baseline)
        self.control(contacts=self.contacts)
        checks["missing_contact_skips_without_send"] = True

        unverified = self.submit("sms-unverified-contact")
        baseline = self.financial()
        for contact in self.contacts.values():
            contact["phone_verified"] = False
        self.control(contacts=self.contacts)
        self.ticks(unverified, "SKIPPED")
        state = self.status(unverified)
        need(len(state["outbox"]) == 2)
        need(all(row["error_code"] == "contact_unavailable" for row in state["outbox"]))
        need(len(self.inbox()) == 4 and self.financial() == baseline)
        for contact in self.contacts.values():
            contact["phone_verified"] = True
        self.control(contacts=self.contacts)
        checks["unverified_contact_auth_denial_skips_without_send"] = True

        restart = self.submit("sms-process-restart")
        baseline = self.financial()
        before = self.http("GET", "http://127.0.0.1:8080/control", headers={"X-Service-Key": KEY})[1]["forwarded"]
        self.control(mode="hold")
        name = self.project + "-worker"
        child = subprocess.Popen(["docker", "--host", HOST, *self.base, "run", "--rm", "--name", name, "--no-deps", "-T", "sms-payment", "sms-run", "--max-run-seconds", "180"], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.wait(lambda: self.http("GET", "http://127.0.0.1:8080/control", headers={"X-Service-Key": KEY})[1]["forwarded"] > before, 20)
            labels = json.loads(self.docker("inspect", name))[0]["Config"]["Labels"]
            need(labels["com.docker.compose.project"] == self.project and labels["com.docker.compose.service"] == "sms-payment")
            observed = self.http("GET", "http://127.0.0.1:8080/control", headers={"X-Service-Key": KEY})[1]
            need(observed["forward_age_ms"] < 2000)
            self.docker("kill", name)
        finally:
            child.wait(timeout=25)
        self.control(mode="normal")
        self.ticks(restart, "SENT")  # Natural original 30-second lease expiry, no DB rewrites.
        need(len(self.inbox()) == 6 and self.financial() == baseline)
        checks["accepted_sms_before_process_kill_recovers_once"] = True

        rejected = self.submit("sms-insufficient", 1000000)
        need(self.status(rejected)["paymentstatus"] == "REJECTED")
        self.ticks(rejected, "SENT")
        need(len(self.status(rejected)["outbox"]) == 1 and self.financial() == baseline)
        rows = self.inbox()
        need(len(rows) == 7)
        need(all(r["purpose"] == "TRANSACTION_SMS" and r["destination"] in {"+971500000001", "+971500000002"} for r in rows))
        need(all(r["text"].startswith("ArMoney payment ") and "Reference " in r["text"] and "Synthetic" not in r["text"] for r in rows))
        for payment in [first, outage, restart, rejected]:
            related = [r for r in rows if r["text"].endswith("Reference " + payment + ".")]
            expected = 1 if payment == rejected else 2
            need(len(related) == expected)
            need(len({r["id"] for r in related}) == expected)
            outcomes = {"rejected"} if payment == rejected else {"completed", "received"}
            amount = "10000.00" if payment == rejected else "1.25"
            need({r["text"] for r in related} == {"ArMoney payment " + outcome + ": AED " + amount + ". Reference " + payment + "." for outcome in outcomes})
        checks["rejection_sender_only_no_financial_effect"] = True
        need(self.http("GET", "http://sms-store:8080/api/messages", headers={"Authorization": "Bearer synthetic_sms_acceptance_sender_000000001"})[0] == 401)
        checks["sender_cannot_read_inbox"] = True
        return checks


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", required=True)
    parser.add_argument("--marker", type=Path, required=True)
    args = parser.parse_args()
    marker = json.loads(args.marker.read_text())
    run = Run(args.project, marker)
    result = {"scope": "synthetic_contact_real_ledger_payment_sms_process", "source_revision": marker["source_revision"], "verified": False, "cleanup": False}
    try:
        run.setup()
        result["checks"] = run.cases()
        result["verified"] = True
    finally:
        run.dc("down", "--volumes", "--remove-orphans", timeout=90)
        result["cleanup"] = not run.docker("ps", "-aq", "--filter", "label=com.docker.compose.project=" + args.project).strip()
        result["cleanup"] = result["cleanup"] and not run.docker("volume", "ls", "-q", "--filter", "label=com.docker.compose.project=" + args.project).strip()
        result["cleanup"] = result["cleanup"] and not run.docker("network", "ls", "-q", "--filter", "label=com.docker.compose.project=" + args.project).strip()
        print(json.dumps(result, sort_keys=True))
    need(result["verified"] and result["cleanup"])


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print(json.dumps({"verified": False, "error": "SMS_ACCEPTANCE_FAILED_PRIVATE_DETAILS_WITHHELD"}))
        raise SystemExit(1) from None
