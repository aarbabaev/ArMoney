"""Inner half of the trusted host-controller manual custody protocol; no Actions impersonation.

The receipt alone is not a sandbox or an attestation against hostile reviewed code.
Start-SsoProof.ps1 owns outer structural inspection and immutable resource identities.
This module additionally verifies source, actual inner daemon and exact project binding.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import threading
import time

HOST = 'unix:///run/inner-docker/docker.sock'
FILE = Path('/work/sso-proof-custody.json')
RUNNER = 'sha256:7cf4aea277ca4c4710b769b39aa91dac34d51c313cfddc0065d76acc718b7460'
MODES={'Baseline':'baseline-sso-rpc','Packaged':'packaged-sso-rpc','Historical':'historical-login-notice-sso'}
FIELDS = {'mode','purpose','version', 'execution_kind', 'project', 'acceptance_project', 'source_revision', 'source_archive_sha256',
    'compose_sha256', 'controller_sha256', 'source_bundle_sha256', 'daemon_container', 'runner_container',
    'daemon_image', 'runner_image', 'inner_daemon_id', 'docker_host', 'initial_empty', 'expires_at', 'github_ci_green'}


class Refused(Exception):
    pass


def need(condition):
    if not condition:
        raise Refused('Manual SSO custody refused') from None


def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def live_info():
    process = subprocess.Popen(['docker', '--host', HOST, 'info', '--format', '{{json .}}'],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    timer = threading.Timer(30, process.kill)
    timer.start()
    try:
        raw = process.stdout.read(65537)
        if len(raw) > 65536:
            process.kill()
        need(process.wait(timeout=5) == 0 and len(raw) <= 65536)
        return strict(raw)
    finally:
        timer.cancel()
        process.stdout.close()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


def validate(data, environment, root, source, info, initial=False, now=None):
    need(type(data) is dict and set(data) == FIELDS and type(data['version']) is int and data['version'] == 1)
    mode=environment.get('SSO_PROOF_MODE','Baseline')
    need(mode in MODES and data['mode']==mode and data['purpose']==MODES[mode])
    need(data['execution_kind'] == 'manual-owned-dind' and data['github_ci_green'] is False and data['initial_empty'] is True)
    need(environment.get('CI') == 'true' and environment.get('ARMONEY_DISPOSABLE_CI') == 'true'
        and environment.get('ARMONEY_SSO_ACCEPTANCE_ISOLATED') == 'true'
        and environment.get('GITHUB_ACTIONS') in (None, '') and environment.get('DOCKER_HOST') == HOST
        and not environment.get('DOCKER_CONTEXT') and not environment.get('COMPOSE_FILE'))
    need(root == Path('/work/ArMoney/ArMoney') and environment.get('ARMONEY_PROOF_WORKSPACE') == str(root)
        and not (root / '.env').exists() and not (root / 'compose.override.yaml').exists())
    need(type(data['project']) is str and re.fullmatch(r'armoney-sso-proof-[0-9a-f]{32}', data['project']) is not None)
    need(data['acceptance_project'] == 'armoney-rpc-ci-' + data['project'].removeprefix('armoney-sso-proof-'))
    need(data['source_revision'] == source[0] and data['source_archive_sha256'] == source[1])
    for name in ('source_archive_sha256', 'compose_sha256', 'controller_sha256', 'source_bundle_sha256'):
        need(type(data[name]) is str and re.fullmatch(r'[0-9a-f]{64}', data[name]) is not None)
    for name in ('daemon_container', 'runner_container'):
        need(type(data[name]) is str and re.fullmatch(r'[0-9a-f]{64}', data[name]) is not None)
    need(data['runner_image'] == RUNNER and type(data['daemon_image']) is str and re.fullmatch(r'sha256:[0-9a-f]{64}', data['daemon_image']) is not None)
    moment = time.time() if now is None else now
    need(type(data['expires_at']) is int and moment < data['expires_at'] <= moment + 260 * 60)
    need(data['docker_host'] == HOST and type(data['inner_daemon_id']) is str and re.fullmatch(r'[A-Za-z0-9:._-]{1,128}', data['inner_daemon_id']) is not None)
    need(type(info) is dict and info.get('ID') == data['inner_daemon_id']
        and 'io.armoney.sso-proof=' + data['project'] in (info.get('Labels') or [])
        and info.get('DockerRootDir') == '/var/lib/docker' and info.get('Driver') == 'overlay2')
    if initial:
        need(type(info.get('Containers')) is int and info['Containers'] == 0)
    return data


def admit(path, environment, root, source, initial=False):
    need(path == FILE and not path.is_symlink())
    details = path.lstat()
    need(stat.S_ISREG(details.st_mode) and details.st_uid == os.getuid() and details.st_nlink == 1
        and stat.S_IMODE(details.st_mode) == 0o600 and details.st_size <= 16384)
    data = strict(path.read_bytes())
    # Fixed source files and transferred bundle are checked without exposing bytes or names in diagnostics.
    for key, relative in (('compose_sha256', 'infra/local-ci/compose.sso-proof.yaml'),
                          ('controller_sha256', 'infra/local-ci/Start-SsoProof.ps1')):
        need(hashlib.sha256((root / relative).read_bytes()).hexdigest() == data.get(key))
    digest = hashlib.sha256()
    with Path('/work/source.bundle').open('rb') as incoming:
        while True:
            block = incoming.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
    need(digest.hexdigest() == data.get('source_bundle_sha256'))
    return validate(data, environment, root, source, live_info(), initial)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--initial-empty', action='store_true')
    args = parser.parse_args()
    try:
        root = Path.cwd().resolve()
        spec = importlib.util.spec_from_file_location('sso_source_guard', root / 'sso-service/provider/rpc-acceptance/run-acceptance.py')
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
        data = admit(FILE, os.environ, root, guard.current_source(), args.initial_empty)
        print(json.dumps({'execution_kind': 'manual-owned-dind', 'status': 'admitted',
            'source_revision': data['source_revision'], 'source_archive_sha256': data['source_archive_sha256'],
            'acceptance_project': data['acceptance_project'], 'github_ci_green': False}, separators=(',', ':')))
        return 0
    except Exception:
        print('{"execution_kind":"manual-owned-dind","status":"refused","github_ci_green":false}')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
