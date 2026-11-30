#!/usr/bin/env bash
set -euo pipefail
# Manual root-owned entrypoint; never selects the host/default Docker daemon.
python3 -B - <<'PY'
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

root = Path.cwd().resolve()
loader = importlib.util.spec_from_file_location('saga_acceptance', root / 'scripts/saga-smoke.py')
saga = importlib.util.module_from_spec(loader)
loader.loader.exec_module(saga)
HOST = saga.HOST
PINS = {
    'postgres': 'postgres@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94',
    'curl': 'curlimages/curl@sha256:463eaf6072688fe96ac64fa623fe73e1dbe25d8ad6c34404a669ad3ce1f104b6',
    'netadmin': saga.NETADMIN_DIGEST,
    'jre': 'eclipse-temurin@sha256:ccbad9e7cb84c27092b12c40a4143e5733e050db9c3784d84f632dcf423fb2ef',
}
ROLES = ('user', 'wallet', 'payment', 'ledger')
phase = 'PREFLIGHT'

def need(value):
    saga.need(value)

def command(args, timeout=60):
    result = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=timeout)
    need(result.returncode == 0)
    return result.stdout

def docker(*args, timeout=90):
    return command(['docker', '--host', HOST, *args], timeout)

def source(expected=None):
    revision = command(['git', 'rev-parse', 'HEAD']).strip()
    need(re.fullmatch('[a-f0-9]{40}', revision) is not None)
    need(not command(['git', 'status', '--porcelain', '--untracked-files=all']).strip())
    need(expected is None or revision == expected)
    return revision

def inspect_image(reference, digest=None, revision=None):
    rows = json.loads(docker('image', 'inspect', reference))
    need(type(rows) is list and len(rows) == 1)
    row = rows[0]
    need(re.fullmatch('sha256:[a-f0-9]{64}', row.get('Id', '')) is not None)
    need(row.get('Os') == 'linux' and row.get('Architecture') == 'amd64')
    if digest is not None:
        need(digest in (row.get('RepoDigests') or []))
    if revision is not None:
        need((row['Config'].get('Labels') or {}).get('io.armoney.saga.source-revision') == revision)
    return row['Id']

def copy_regular_tree(source_dir, destination):
    need(source_dir.is_dir() and not source_dir.is_symlink())
    for path in source_dir.rglob('*'):
        mode = path.lstat().st_mode
        need(not path.is_symlink() and (stat.S_ISREG(mode) or stat.S_ISDIR(mode)))
        if stat.S_ISREG(mode):
            need(path.stat().st_nlink == 1)
    shutil.copytree(source_dir, destination)

def bounded_acceptance(args, timeout=7200, grace=60):
    def cancel(signum, frame):
        raise KeyboardInterrupt()
    previous = signal.signal(signal.SIGTERM, cancel)
    try:
        return acceptance_process(args, timeout, grace)
    finally:
        signal.signal(signal.SIGTERM, previous)

def acceptance_process(args, timeout, grace):
    child = subprocess.Popen(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, start_new_session=True)
    timed_out = False
    cancelled = False
    forced = False
    try:
        stdout, _ = child.communicate(timeout=timeout)
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        timed_out = isinstance(error, subprocess.TimeoutExpired)
        cancelled = not timed_out
        # Python's SIGINT handler raises KeyboardInterrupt through the runner's
        # existing finally blocks, retaining its guarded cleanup ownership.
        try:
            child.send_signal(signal.SIGINT)
            stdout, _ = child.communicate(timeout=grace)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            forced = True
            child.kill()
            stdout, _ = child.communicate()
    return child.returncode, stdout, timed_out, cancelled, forced

try:
    token = uuid.uuid4().hex
    project = 'armoney-saga-test-' + token
    saga.K.guard('armoney-kafka-test-' + token, os.environ, root)
    revision = source()
    daemon_id = docker('info', '--format', '{{.ID}}').strip()
    need(0 < len(daemon_id) <= 128)
    phase = 'BUILD_ARTIFACTS'
    tasks = [':' + role + '-service:installDist' for role in ROLES]
    for role in saga.MAINS:
        tasks += [':' + role + '-service:sagaAcceptanceJar',
                  ':' + role + '-service:verifySagaAcceptanceIsolation']
    command(['bash', './gradlew', '--no-daemon', '--console=plain', *tasks], timeout=3600)
    source(revision)
    # All generated contexts, markers and reports stay outside the clean checkout.
    with tempfile.TemporaryDirectory(prefix='armoney-saga-build-', dir='/work') as temporary:
        directory = Path(temporary)
        need(not directory.is_relative_to(root))
        directory.chmod(0o700)
        artifacts = {}
        for role in saga.MAINS:
            jars = list((root / (role + '-service/build/libs')).glob('*-saga-acceptance.jar'))
            need(len(jars) == 1)
            artifacts[role] = {'path': str(jars[0]), 'sha256': hashlib.sha256(jars[0].read_bytes()).hexdigest()}
        spec_path = directory / 'fixture-spec.json'
        spec_path.write_text(json.dumps({'version': 1, 'source_revision': revision, 'artifacts': artifacts}))
        spec_path.chmod(0o600)
        # Reuse exact archive/class/normal-distribution admission before image builds.
        saga.fixture_spec(spec_path, revision)
        phase = 'PACKAGE_IMAGES'
        images = {role: inspect_image(pin, digest=pin) for role, pin in PINS.items()}
        base_id = images.pop('jre')
        for role in ROLES:
            source(revision)
            need(docker('info', '--format', '{{.ID}}').strip() == daemon_id)
            context = directory / role
            context.mkdir(mode=0o700)
            distribution = root / (role + '-service/build/install/' + role + '-service')
            need((distribution / ('bin/' + role + '-service')).is_file())
            copy_regular_tree(distribution, context / 'service')
            properties = root / 'infra/runtime/java-security.properties'
            need(properties.is_file() and not properties.is_symlink())
            shutil.copyfile(properties, context / 'java-security.properties')
            (context / '.dockerignore').write_text('**\n!Dockerfile\n!service/\n!service/**\n!java-security.properties\n')
            (context / 'Dockerfile').write_text(
                'FROM ' + PINS['jre'] + '\n'
                'WORKDIR /opt/service\n'
                'COPY --chown=1000:1000 service/ ./\n'
                'RUN mv bin/' + role + '-service bin/start-service\n'
                'COPY java-security.properties ./java-security.properties\n'
                'ENV JAVA_TOOL_OPTIONS="-Djava.security.properties=/opt/service/java-security.properties"\n'
                'USER 1000:1000\nEXPOSE 8080\n'
                'ENTRYPOINT ["/opt/service/bin/start-service"]\n')
            tag = 'armoney-saga-ci/' + role + ':' + revision + '-' + token
            need(inspect_image(PINS['jre'], digest=PINS['jre']) == base_id)
            docker('build', '--pull=false', '--network=none', '--label',
                   'io.armoney.saga.source-revision=' + revision, '--tag', tag, str(context), timeout=600)
            images[role] = inspect_image(tag, revision=revision)
        source(revision)
        need(docker('info', '--format', '{{.ID}}').strip() == daemon_id)
        marker = {'version': 1, 'project': project, 'kafka_project': 'armoney-kafka-test-' + token,
                  'bank_network': project + '_bank', 'kafka_network': 'armoney-kafka-test-' + token + '_kafka',
                  'docker_host': HOST, 'daemon_id': daemon_id, 'source_revision': revision, 'images': images}
        saga.guard(project, marker, os.environ, root)
        marker_path = directory / 'fixture-marker.json'
        marker_path.write_text(json.dumps(marker))
        marker_path.chmod(0o600)
        output_parent = Path('/artifacts/saga-ci')
        need(not Path('/artifacts').is_symlink() and not output_parent.is_symlink())
        output_parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        output = output_parent / (revision + '-' + token + '.json')
        # Persist custody before launch, so even forced termination retains the
        # exact owned projects, daemon and immutable images without credentials.
        payload = {'source_revision': revision, 'phase': 'ACCEPTANCE_PENDING',
                   'exit_code': None, 'reports': [], 'cleanup_verified': False,
                   'timed_out': False, 'cancelled': False, 'forced_kill': False,
                   'custody': marker, 'fixture_artifacts': artifacts}
        with output.open('x', encoding='utf-8') as stream:
            json.dump(payload, stream)
        output.chmod(0o600)
        phase = 'FULL_ACCEPTANCE'
        # Existing runner exclusively admits resources, funds fixtures and cleans up.
        returncode, stdout, timed_out, cancelled, forced = bounded_acceptance([sys.executable, '-B', str(root / 'scripts/saga-smoke.py'),
                                 '--project', project, '--fixture-marker', str(marker_path),
                                 '--fixture-spec', str(spec_path), '--suite', 'full'])
        reports = []
        for line in stdout.splitlines():
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if type(value) is dict and value.get('source_revision') == revision and 'cleanup_verified' in value:
                reports.append(value)
        # Persist only the runner's deliberately sanitized report, never raw logs/env.
        interrupted = timed_out or cancelled or forced
        payload.update({'phase': phase, 'exit_code': returncode, 'reports': reports,
                        'timed_out': timed_out, 'cancelled': cancelled, 'forced_kill': forced,
                        'cleanup_verified': not interrupted and len(reports) == 1 and reports[0].get('cleanup_verified') is True})
        with output.open('w', encoding='utf-8') as stream:
            json.dump(payload, stream)
        output.chmod(0o600)
        print('Saga sanitized report: ' + str(output), flush=True)
        need(not interrupted and returncode == 0 and len(reports) == 1)
        need(reports[0].get('full_matrix_verified') is True and reports[0]['cleanup_verified'] is True)
        print('PASS: isolated full Saga acceptance; independent review remains required', flush=True)
except Exception:
    print('Saga CI entrypoint FAILED at ' + phase + '; private diagnostics withheld', file=sys.stderr)
    raise SystemExit(1) from None
PY
