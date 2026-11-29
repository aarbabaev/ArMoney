"""Disposable synthetic directory and ACK-loss proxy; never an Auth acceptance proof."""
import http.server
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request


def request(method, url, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError("response bound")
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        return error.code, None


class Handler(http.server.BaseHTTPRequestHandler):
    state = {"contacts": {}, "wallets": {}, "mode": "normal", "forwarded": 0, "forwarded_at": 0}
    lock = threading.Lock()

    def log_message(self, *args):
        pass  # No contacts, credentials, requests or response bodies in logs.

    def reply(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 <= size <= 8192:
            raise ValueError("body bound")
        return json.loads(self.rfile.read(size)) if size else None

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def do_PUT(self):
        self.handle_request()

    def handle_request(self):
        try:
            if self.path == "/health/ready":
                return self.reply(200, {"status": "UP"})
            if self.path == "/api/messages":
                return self.proxy()
            if self.headers.get("X-Service-Key") != os.environ["INTERNAL_AUTH_KEY"]:
                return self.reply(401, {})
            if self.path == "/control" and self.command == "PUT":
                change = self.body()
                if not set(change) <= {"contacts", "wallets", "mode"}:
                    raise ValueError("control fields")
                if change.get("mode", "normal") not in {"normal", "outage", "drop", "hold"}:
                    raise ValueError("mode")
                with self.lock:
                    self.state.update(change)
                return self.reply(200, {"configured": True})
            if self.path == "/control" and self.command == "GET":
                return self.reply(200, {"forwarded": self.state["forwarded"], "forward_age_ms": int((time.monotonic()-self.state["forwarded_at"])*1000)})
            if self.path.startswith("/v1/internal/identities/") and self.path.endswith("/sms-contact"):
                owner = self.path.split("/")[-2]
                value = self.state["contacts"].get(owner)
                if value and value.get("phone_verified") is False:
                    # Real Auth exposes no usable contact for unverified ownership.
                    # A forged HTTP200/false response is malformed and retries,
                    # not a legitimate eligibility-negative response.
                    return self.reply(409, {"phone_verified": False})
                return self.reply(200 if value else 404, value or {})
            if self.path == "/v1/users/resolve-phone" and self.command == "POST":
                phone = self.body()["phone_number"]
                value = next((v for v in self.state["contacts"].values() if v["phone_number"] == phone), None)
                return self.reply(200 if value else 404, dict(value, display_name="Synthetic SMS fixture") if value else {})
            if self.path.startswith("/v1/internal/wallets/"):
                suffix = self.path.removeprefix("/v1/internal/wallets/")
                if suffix.startswith("by-owner/"):
                    owner = suffix.split("/")[1]
                    value = next((v for v in self.state["wallets"].values() if v["owner_id"] == owner), None)
                else:
                    value = self.state["wallets"].get(suffix)
                return self.reply(200 if value else 404, value or {})
            self.reply(404, {})
        except (ValueError, KeyError, OSError):
            self.reply(503, {})

    def proxy(self):
        if self.command != "POST":
            return self.reply(404, {})
        if self.headers.get("Authorization") != "Bearer " + os.environ["SMS_SANDBOX_SEND_TOKEN"]:
            return self.reply(401, {})
        mode = self.state["mode"]
        if mode == "outage":
            return self.reply(503, {})
        code, body = request("POST", "http://sms-store:8080/api/messages", self.body(), {
            "Authorization": self.headers["Authorization"], "Idempotency-Key": self.headers.get("Idempotency-Key", ""),
            "Content-Type": "application/json"})
        with self.lock:
            self.state["forwarded"] += 1
            self.state["forwarded_at"] = time.monotonic()
        if mode in {"drop", "hold"} and code in {200, 201}:
            if mode == "hold":
                time.sleep(12)  # Enough for external kill before the production four-second HTTP timeout.
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()
            return
        self.reply(code, body or {})


if __name__ == "__main__":
    if sys.argv[1:] == ["request"]:
        item = json.load(sys.stdin)
        print(json.dumps(request(**item)))
    else:
        if os.environ.get("CI") != "true" or os.environ.get("ARMONEY_SMS_ACCEPTANCE_ISOLATED") != "true":
            raise SystemExit("Isolated CI fixture required")
        http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
