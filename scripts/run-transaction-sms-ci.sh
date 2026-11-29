#!/usr/bin/env bash
set -euo pipefail
# Root-owned disposable CI only. Official immutable images must be reviewed first.
python3 -B - <<'PY'
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import uuid
import zipfile

ROOT = Path.cwd().resolve()
HOST = 'unix:///run/inner-docker/docker.sock'
phase = 'PREFLIGHT'
PINS = {
    'postgres': 'postgres@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94',
    'python': 'python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e',
    'jre': 'eclipse-temurin@sha256:ccbad9e7cb84c27092b12c40a4143e5733e050db9c3784d84f632dcf423fb2ef',
}

def need(value):
    if not value:
        raise RuntimeError('Private SMS CI failure')

def preflight(env):
    need(env.get('CI') == 'true' and env.get('ARMONEY_DISPOSABLE_CI') == 'true')
    need(env.get('ARMONEY_SMS_ACCEPTANCE_ISOLATED') == 'true')
    need(env.get('DOCKER_HOST') == HOST and not env.get('DOCKER_CONTEXT'))
    need(ROOT.as_posix().startswith('/work/') and Path(env.get('GITHUB_WORKSPACE', '')).resolve() == ROOT)
    need(not any((ROOT / name).exists() for name in ('.env', 'compose.override.yaml', 'compose.override.yml', 'docker-compose.override.yml')))
    pins = {}
    for role, repository in (('postgres', 'postgres'), ('python', 'python'), ('jre', 'eclipse-temurin')):
        value = env.get('SMS_CI_' + role.upper() + '_IMAGE', PINS[role])
        need(re.fullmatch(re.escape(repository) + r'@sha256:[a-f0-9]{64}', value) is not None)
        need(value == PINS[role])
        pins[role] = value
    return pins

def command(args, timeout=90):
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    need(result.returncode == 0)
    return result.stdout

def docker(*args, timeout=90):
    return command(['docker', '--host', HOST, *args], timeout)

def source(expected=None):
    revision = command(['git', 'rev-parse', 'HEAD']).strip()
    need(re.fullmatch('[a-f0-9]{40}', revision) is not None)
    need(expected is None or expected == revision)
    need(not command(['git', 'status', '--porcelain', '--untracked-files=all']).strip())
    return revision

def image(reference, digest=None, revision=None):
    rows = json.loads(docker('image', 'inspect', reference))
    need(type(rows) is list and len(rows) == 1)
    row = rows[0]
    need(re.fullmatch('sha256:[a-f0-9]{64}', row.get('Id', '')) is not None)
    need(row.get('Os') == 'linux' and row.get('Architecture') == 'amd64')
    need(digest is None or digest in (row.get('RepoDigests') or []))
    need(revision is None or (row['Config'].get('Labels') or {}).get('io.armoney.sms.source-revision') == revision)
    return row['Id']

def classifier():
    path = ROOT / 'payment-service/build/libs/payment-service-0.1.0-sms-acceptance.jar'
    need(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1 and path.stat().st_size <= 2 * 1024**2)
    stem = 'com/arman/bank/paymentservice/infrastructure/PaymentSmsAcceptanceMain'
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        need(len(names) == len(set(names)))
        classes = {name for name in names if name.endswith('.class')}
        need(stem + '.class' in classes and all(name == stem + '.class' or name.startswith(stem + '$') for name in classes))
    libraries = list((ROOT / 'payment-service/build/install/payment-service/lib').glob('*.jar'))
    need(libraries)
    for library in libraries:
        need(library.is_file() and not library.is_symlink())
        with zipfile.ZipFile(library) as archive:
            need(not any(name.startswith(stem) for name in archive.namelist()))
    return hashlib.sha256(path.read_bytes()).hexdigest()

def bounded_acceptance(args, timeout=900, grace=60):
    def cancel(signum, frame):
        raise KeyboardInterrupt()
    previous = signal.signal(signal.SIGTERM, cancel)
    try:
        return acceptance_process(args, timeout, grace)
    finally:
        signal.signal(signal.SIGTERM, previous)

def acceptance_process(args, timeout, grace):
    child = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, start_new_session=True)
    timed_out = cancelled = forced = False
    try:
        stdout, _ = child.communicate(timeout=timeout)
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        timed_out = isinstance(error, subprocess.TimeoutExpired)
        cancelled = not timed_out
        try:
            child.send_signal(signal.SIGINT)
            stdout, _ = child.communicate(timeout=grace)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            forced = True
            os.killpg(child.pid, signal.SIGKILL)
            stdout, _ = child.communicate()
    return child.returncode, stdout, timed_out, cancelled, forced

try:
    pins = preflight(os.environ)
    revision = source()
    daemon = docker('info', '--format', '{{.ID}}').strip()
    need(0 < len(daemon) <= 128)
    phase = 'BUILD_ARTIFACTS'
    command(['bash', './gradlew', '--no-daemon', '--console=plain', ':payment-service:installDist',
             ':ledger-service:installDist', ':sms-sandbox:installDist', ':payment-service:smsAcceptanceJar',
             ':payment-service:verifySmsAcceptanceIsolation'], timeout=3600)
    source(revision)
    classifier_sha = classifier()
    token = uuid.uuid4().hex
    project = 'armoney-sms-acceptance-' + token
    output_parent = Path('/artifacts/transaction-sms-ci')
    need(not Path('/artifacts').is_symlink() and not output_parent.is_symlink())
    output_parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    output = output_parent / (revision + '-' + token + '.json')
    with tempfile.TemporaryDirectory(prefix='armoney-sms-build-', dir='/work') as temp:
        directory = Path(temp)
        need(not directory.is_relative_to(ROOT))
        directory.chmod(0o700)
        phase = 'PACKAGE_IMAGES'
        images = {role: image(pin, digest=pin) for role, pin in pins.items()}
        base = images.pop('jre')
        for role, module in (('payment', 'payment-service'), ('ledger', 'ledger-service'), ('sandbox', 'sms-sandbox')):
            source(revision)
            need(docker('info', '--format', '{{.ID}}').strip() == daemon)
            need(image(pins['jre'], digest=pins['jre']) == base)
            context = directory / role
            context.mkdir(mode=0o700)
            distribution = ROOT / module / 'build/install' / module
            need(distribution.is_dir() and not distribution.is_symlink() and (distribution / 'bin' / module).is_file())
            for path in distribution.rglob('*'):
                mode = path.lstat().st_mode
                need(not path.is_symlink() and (stat.S_ISDIR(mode) or (stat.S_ISREG(mode) and path.stat().st_nlink == 1)))
            shutil.copytree(distribution, context / 'service')
            properties = ROOT / 'infra/runtime/java-security.properties'
            need(properties.is_file() and not properties.is_symlink())
            shutil.copyfile(properties, context / 'java-security.properties')
            (context / '.dockerignore').write_text('**\n!Dockerfile\n!service/\n!service/**\n!java-security.properties\n')
            sandbox_data = 'RUN mkdir /data && chown 1000:1000 /data && chmod 700 /data\n' if role == 'sandbox' else ''
            (context / 'Dockerfile').write_text('FROM ' + pins['jre'] + '\nWORKDIR /opt/service\n'
                'COPY --chown=1000:1000 service/ ./\nCOPY java-security.properties ./java-security.properties\n'
                + sandbox_data + 'ENV JAVA_TOOL_OPTIONS="-Djava.security.properties=/opt/service/java-security.properties"\n'
                'USER 1000:1000\nEXPOSE 8080\nENTRYPOINT ["/opt/service/bin/' + module + '"]\n')
            tag = 'armoney-sms-ci/' + role + ':' + revision + '-' + token
            docker('build', '--pull=false', '--network=none', '--label', 'io.armoney.sms.source-revision=' + revision,
                   '--tag', tag, str(context), timeout=600)
            images[role] = image(tag, revision=revision)
        source(revision)
        need(classifier() == classifier_sha and docker('info', '--format', '{{.ID}}').strip() == daemon)
        marker = {'version': 1, 'project': project, 'docker_host': HOST, 'daemon_id': daemon,
                  'source_revision': revision, 'classifier_sha256': classifier_sha, 'images': images}
        loader = importlib.util.spec_from_file_location('sms_acceptance', ROOT / 'scripts/transaction-sms-acceptance.py')
        harness = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(harness)
        harness.guard(project, marker, os.environ, ROOT)
        marker_path = directory / 'marker.json'
        marker_path.write_text(json.dumps(marker))
        marker_path.chmod(0o600)
        payload = {'phase': 'ACCEPTANCE_PENDING', 'source_revision': revision, 'custody': marker,
                   'verified': False, 'cleanup': False, 'timed_out': False, 'cancelled': False, 'forced_kill': False, 'reports': []}
        with output.open('x') as stream:
            json.dump(payload, stream)
        output.chmod(0o600)
        phase = 'ACCEPTANCE'
        code, stdout, timed_out, cancelled, forced = bounded_acceptance([sys.executable, '-B',
            str(ROOT / 'scripts/transaction-sms-acceptance.py'), '--project', project, '--marker', str(marker_path)])
        reports = []
        for line in stdout.splitlines():
            try:
                report = json.loads(line)
            except ValueError:
                continue
            if type(report) is dict and report.get('source_revision') == revision and 'cleanup' in report:
                reports.append(report)
        interrupted = timed_out or cancelled or forced
        success = not interrupted and code == 0 and len(reports) == 1 and reports[0].get('verified') is True and reports[0].get('cleanup') is True
        payload.update({'phase': phase, 'exit_code': code, 'reports': reports, 'verified': success,
                        'cleanup': success, 'timed_out': timed_out, 'cancelled': cancelled, 'forced_kill': forced})
        with output.open('w') as stream:
            json.dump(payload, stream)
        print('Sanitized SMS CI report: ' + str(output), flush=True)
        need(success)
        print('PASS: isolated real-Ledger transaction SMS acceptance', flush=True)
except Exception:
    print('Transaction SMS CI FAILED at ' + phase + '; private diagnostics withheld', file=sys.stderr)
    raise SystemExit(1) from None
PY
