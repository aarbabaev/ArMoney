#!/usr/bin/env python3
"""Privileged finite quota bootstrap. Never used by Gateway request handling."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import socket
import ssl
import stat
import sys
import threading
import time

HOST = 'redis-quota'
PORT = 6379
BUDGET_SECONDS = 5.0
SCRIPT_ROOT = Path('/run/quota-scripts')
CREDENTIAL_ROOT = Path('/run/quota-init')
KEYS = ('armoney:quota:v1:meta', 'armoney:quota:v1:state', 'armoney:quota:v1:owners')
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
HEX32 = re.compile(r'[0-9a-f]{32}\Z')
DECIMAL = re.compile(rb'(0|[1-9][0-9]{0,15})\Z')


class Rejected(Exception):
    """Only fixed public failure codes may escape to the report."""


def read_file(path, limit):
    path = Path(path)
    for ancestor in (path, *path.parents):
        if ancestor.is_symlink() or (getattr(ancestor.lstat(), 'st_file_attributes', 0) & 1024):
            raise Rejected('unsafe_file')
    before_open = path.lstat()
    if not stat.S_ISREG(before_open.st_mode) or before_open.st_nlink != 1 or before_open.st_size > limit:
        raise Rejected('unsafe_file')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit or before.st_nlink != 1 or (before.st_dev, before.st_ino) != (before_open.st_dev, before_open.st_ino):
            raise Rejected('unsafe_file')
        value = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
        if len(value) > limit or (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
            raise Rejected('unsafe_file')
        return value


def verified_scripts(gate_hash, init_hash):
    if not HEX64.fullmatch(gate_hash) or not HEX64.fullmatch(init_hash):
        raise Rejected('invalid_provenance')
    gate = read_file(SCRIPT_ROOT / 'gate.lua', 16384)
    init = read_file(SCRIPT_ROOT / 'initialize.lua', 16384)
    if not gate or not init or hashlib.sha256(gate).hexdigest() != gate_hash or hashlib.sha256(init).hexdigest() != init_hash:
        raise Rejected('provenance_mismatch')
    return gate, init


def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise Rejected('deadline')
    return value


def resolve_once(host, port, deadline):
    # One finite process, one daemon resolver, no retries. The caller stops at
    # its deadline; Python cannot cancel the OS resolver underneath this thread.
    result = queue.Queue(maxsize=1)
    def resolve():
        try:
            result.put((True, socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
        except Exception:
            result.put((False, None))
    threading.Thread(target=resolve, daemon=True, name='quota-dns-once').start()
    try:
        ok, addresses = result.get(timeout=remaining(deadline))
    except queue.Empty:
        raise Rejected('deadline') from None
    if not ok or not addresses:
        raise Rejected('connect_failed')
    return addresses[0]  # A second address would be another attempt.


def tls_context():
    for name in ('ca.crt', 'certificate.crt', 'key.pem'):
        if not read_file(CREDENTIAL_ROOT / name, 16384):
            raise Rejected('unsafe_file')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    # Require an exact DNS SAN; never fall back to a matching legacy CN.
    context.hostname_checks_common_name = False
    context.load_verify_locations(cafile=str(CREDENTIAL_ROOT / 'ca.crt'))
    context.load_cert_chain(str(CREDENTIAL_ROOT / 'certificate.crt'), str(CREDENTIAL_ROOT / 'key.pem'))
    return context


def connect_once(deadline):
    context = tls_context()
    family, kind, protocol, _, address = resolve_once(HOST, PORT, deadline)
    raw = socket.socket(family, kind, protocol)
    try:
        raw.settimeout(remaining(deadline))
        raw.connect(address)
        raw.settimeout(remaining(deadline))
        stream = context.wrap_socket(raw, server_hostname=HOST, do_handshake_on_connect=False)
        try:
            stream.settimeout(remaining(deadline))
            stream.do_handshake()
            return Resp(stream, deadline)
        except BaseException:
            stream.close()
            raise
    except BaseException:
        raw.close()
        raise


class Resp:
    def __init__(self, stream, deadline):
        self.stream = stream
        self.deadline = deadline
        self.received = 0

    def close(self):
        self.stream.close()

    def read(self, length):
        if length < 0 or self.received + length > 4096:
            raise Rejected('response_bounds')
        result = bytearray()
        while len(result) < length:
            self.stream.settimeout(remaining(self.deadline))
            part = self.stream.recv(length - len(result))
            if not part:
                raise Rejected('response_closed')
            result.extend(part)
            self.received += len(part)
        return bytes(result)

    def line(self):
        value = bytearray()
        while len(value) <= 512:
            value.extend(self.read(1))
            if value.endswith(b'\r\n'):
                if b'\r' in value[:-2] or b'\n' in value[:-2]:
                    raise Rejected('response_protocol')
                return bytes(value[:-2])
        raise Rejected('response_bounds')

    def reply(self, depth=0):
        if depth > 2:
            raise Rejected('response_bounds')
        kind = self.read(1)
        value = self.line()
        if kind == b'-':
            raise Rejected('redis_rejected')  # Never expose Redis text.
        if kind == b'+':
            return value
        if kind == b':':
            if not DECIMAL.fullmatch(value):
                raise Rejected('response_protocol')
            return int(value)
        if kind == b'$':
            if value == b'-1':
                return None
            if not DECIMAL.fullmatch(value) or int(value) > 512:
                raise Rejected('response_bounds')
            result = self.read(int(value))
            if self.read(2) != b'\r\n':
                raise Rejected('response_protocol')
            return result
        if kind == b'*':
            if not DECIMAL.fullmatch(value) or int(value) > 16:
                raise Rejected('response_bounds')
            return [self.reply(depth + 1) for _ in range(int(value))]
        raise Rejected('response_protocol')

    def command(self, *parts):
        encoded = [part if isinstance(part, bytes) else str(part).encode('ascii') for part in parts]
        if len(encoded) > 16 or sum(map(len, encoded)) > 32768:
            raise Rejected('request_bounds')
        payload = b'*' + str(len(encoded)).encode() + b'\r\n' + b''.join(
            b'$' + str(len(part)).encode() + b'\r\n' + part + b'\r\n' for part in encoded)
        self.stream.settimeout(remaining(self.deadline))
        self.stream.sendall(payload)
        self.received = 0
        return self.reply()


def load_script(client, script):
    expected = hashlib.sha1(script).hexdigest().encode('ascii')
    if client.command('SCRIPT', 'LOAD', script) != expected:
        raise Rejected('script_sha_mismatch')
    return expected


def execute(mode, gate_hash, init_hash, boot_id=None, connector=connect_once):
    if mode not in ('bootstrap', 'restore-gate'):
        raise Rejected('invalid_mode')
    if (mode == 'bootstrap' and (not isinstance(boot_id, str) or not HEX32.fullmatch(boot_id))) or (mode == 'restore-gate' and boot_id is not None):
        raise Rejected('invalid_boot_id')
    # Every source/provenance/credential check precedes the first connection.
    gate, init = verified_scripts(gate_hash, init_hash)
    password = read_file(CREDENTIAL_ROOT / 'password', 64)
    if not re.fullmatch(rb'[0-9a-f]{64}', password):
        raise Rejected('invalid_credential')
    gate_sha = hashlib.sha1(gate).hexdigest().encode('ascii')
    deadline = time.monotonic() + BUDGET_SECONDS
    client = connector(deadline)
    try:
        if client.command('AUTH', 'initializer', password) != b'OK':
            raise Rejected('auth_rejected')
        if mode == 'restore-gate':
            meta = client.command('HMGET', KEYS[0], 'protocol', 'script_sha1')
            if meta != [b'1', gate_sha]:
                raise Rejected('restore_version_mismatch')
            load_script(client, gate)
            return {'status': 'artifact_restored', 'mode': mode, 'gate_sha256': gate_hash,
                    'init_sha256': init_hash, 'quota_readiness': 'not_asserted'}
        load_script(client, gate)
        init_sha = load_script(client, init)
        reply = client.command('EVALSHA', init_sha, '3', *KEYS, boot_id, gate_sha)
        if not isinstance(reply, list) or len(reply) != 4 or reply[0] != b'INITIALIZED' or reply[2] != boot_id.encode('ascii') or reply[3] != gate_sha:
            raise Rejected('initialization_reply')
        boundary = reply[1]
        if not isinstance(boundary, bytes) or not DECIMAL.fullmatch(boundary) or not (0 < int(boundary) <= 9007199254740991) or int(boundary) % 60000000 != 0:
            raise Rejected('initialization_reply')
        # Lua alone establishes that this boundary is in Redis's strict future;
        # the host clock is deliberately not a second window authority.
        return {'status': 'initialized_quarantined', 'mode': mode, 'gate_sha256': gate_hash,
                'init_sha256': init_hash, 'boot_id': boot_id,
                'not_before_us': boundary.decode('ascii'), 'quota_readiness': 'not_asserted'}
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', required=True, choices=('bootstrap', 'restore-gate'))
    parser.add_argument('--gate-sha256', required=True)
    parser.add_argument('--init-sha256', required=True)
    parser.add_argument('--boot-id')
    args = parser.parse_args()
    try:
        report = execute(args.mode, args.gate_sha256, args.init_sha256, args.boot_id)
        print(json.dumps(report, sort_keys=True))
        return 0
    except Rejected as error:
        code = str(error)
    except (OSError, ssl.SSLError, ValueError, UnicodeError):
        code = 'transport_or_file_failure'
    print(json.dumps({'status': 'rejected', 'code': code}, sort_keys=True))
    return 2


if __name__ == '__main__':
    sys.exit(main())
