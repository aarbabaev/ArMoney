#!/usr/bin/env bash
set -euo pipefail
# Disposable root-owned actual-process proof; synthetic model response text only.
exec python3 -B - <<'PY'
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

ROOT = Path.cwd().resolve()
HOST = 'unix:///run/inner-docker/docker.sock'
JAVA = ('app-gateway', 'auth-service', 'user-service', 'wallet-service', 'payment-service', 'ledger-service')
DBS = ('auth-db', 'user-db', 'wallet-db', 'payment-db', 'ledger-db', 'assistant-db')
PINS = {
    'postgres': 'postgres@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94',
    'python': 'python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e',
    'jre': 'eclipse-temurin@sha256:ccbad9e7cb84c27092b12c40a4143e5733e050db9c3784d84f632dcf423fb2ef',
    'pgvector': 'pgvector/pgvector:pg17@sha256:ac08538c6f8b9904c33c8224c5e5706dbe760aca29db1d096972b4052c22a75d',
    'sdk': 'mcr.microsoft.com/dotnet/sdk:10.0@sha256:e70cdb7f80b0348f5cb85f19a8f670fca061f033d57eed12fa003d58b0e06317',
    'aspnet': 'mcr.microsoft.com/dotnet/aspnet:10.0@sha256:222759b391a1aaf241166672c8f99b2d4ada452e7b5319f3c6e8f265a37b5ad4',
}

def need(value):
    if not value:
        raise RuntimeError('Private assistant process proof failure')

def guard(env):
    need(env.get('CI') == 'true' and env.get('ARMONEY_DISPOSABLE_CI') == 'true')
    need(env.get('ARMONEY_ASSISTANT_PROCESS_ISOLATED') == 'true')
    need(env.get('DOCKER_HOST') == HOST and not env.get('DOCKER_CONTEXT'))
    need(ROOT.as_posix().startswith('/work/') and Path(env.get('GITHUB_WORKSPACE', '')).resolve() == ROOT)
    need(not any((ROOT / name).exists() for name in ('.env', 'compose.override.yaml', 'compose.override.yml', 'docker-compose.override.yml')))
    need(re.fullmatch('[a-f0-9]{64}', env.get('ASSISTANT_PROCESS_EXPECTED_ARCHIVE_SHA256', '')) is not None)

def command(args, timeout=90):
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    need(result.returncode == 0)
    return result.stdout

def docker(*args, timeout=90):
    return command(['docker', '--host', HOST, *args], timeout)

def source(expected=None):
    revision = command(['git', 'rev-parse', 'HEAD']).strip()
    need(re.fullmatch('[a-f0-9]{40}', revision) is not None and (expected is None or expected == revision))
    need(not command(['git', 'status', '--porcelain', '--untracked-files=all']).strip())
    return revision

def canonical_source(archive, revision, expected):
    command(['git', '-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'archive', '--format=tar', '--output=' + str(archive), revision])
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    need(re.fullmatch('[a-f0-9]{64}', expected) is not None and digest == expected)
    return digest

def image(reference, digest=None, revision=None):
    rows = json.loads(docker('image', 'inspect', reference))
    need(type(rows) is list and len(rows) == 1)
    row = rows[0]
    need(re.fullmatch('sha256:[a-f0-9]{64}', row.get('Id', '')) is not None)
    need(row.get('Os') == 'linux' and row.get('Architecture') == 'amd64')
    need(digest is None or digest in (row.get('RepoDigests') or []))
    need(revision is None or (row['Config'].get('Labels') or {}).get('io.armoney.assistant-process.source-revision') == revision)
    return row

def safe_extract(archive, directory):
    with tarfile.open(archive) as data:
        for member in data.getmembers():
            need(member.isfile() or member.isdir())
            need(not Path(member.name).is_absolute() and '..' not in Path(member.name).parts)
        data.extractall(directory, filter='data')

def copy_tree(origin, target):
    need(origin.is_dir() and not origin.is_symlink())
    for path in origin.rglob('*'):
        mode = path.lstat().st_mode
        need(not path.is_symlink() and (stat.S_ISDIR(mode) or (stat.S_ISREG(mode) and path.stat().st_nlink == 1)))
    shutil.copytree(origin, target)

def checker_result(raw):
    rows = []
    for line in raw.splitlines():
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if type(value) is dict:
            rows.append(value)
    need(len(rows) == 1)
    value = rows[0]
    need(set(value) == {'result', 'evidence', 'model', 'positive_turns', 'owners', 'http_requests', 'funding_or_transfers', 'managed_provider_authority'})
    need(value['result'] == 'passed' and value['evidence'] == 'real-Java-bank-and-CSharp-private-RPC')
    need(value['model'] == 'synthetic-response-text-only-not-model-quality' and value['positive_turns'] == 4 and value['owners'] == 2)
    need(type(value['http_requests']) is int and 0 < value['http_requests'] <= 150)
    need(value['funding_or_transfers'] is False and value['managed_provider_authority'] == 'not_tested_here')
    return value

class Runtime:
    def __init__(self, project, nonce, directory, envfile, images, revision, daemon):
        self.project, self.nonce, self.directory = project, nonce, directory
        self.revision, self.daemon, self.images = revision, daemon, images
        self.path = ROOT / 'compose.assistant-process-acceptance.yaml'
        self.compose_hash = hashlib.sha256(self.path.read_bytes()).digest()
        self.base = ['compose', '--project-name', project, '--project-directory', str(ROOT), '--env-file', str(envfile), '-f', str(self.path)]
        self.ids, self.volumes, self.networks, self.jobs = {}, {}, {}, {}
        self.config = json.loads(docker(*self.base, 'config', '--format', 'json'))
        need(set(self.config['services']) == set(JAVA) | set(DBS) | {'ai-assistant-service'})
        need(all(not row.get('ports') and not row.get('privileged') and not row.get('network_mode') and not row.get('build') for row in self.config['services'].values()))
        need(set(self.config['networks']) == {'bank'} and self.config['networks']['bank']['internal'] is True and not self.config['networks']['bank'].get('external'))
        need(all(not value.get('external') and value['name'].startswith(project + '_') for value in self.config['volumes'].values()))
        for kind in ('container', 'volume', 'network'):
            need(not docker(kind, 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + project).strip())
        need(not docker('ps', '-aq', '--filter', 'name=^/' + project + '-').strip())
        for kind in ('volume', 'network'):
            need(not any(name.startswith(project + '_') for name in docker(kind, 'ls', '--format', '{{.Name}}').splitlines()))

    def dc(self, *args, timeout=180):
        need(hashlib.sha256(self.path.read_bytes()).digest() == self.compose_hash)
        need(docker('info', '--format', '{{.ID}}').strip() == self.daemon)
        source(self.revision)
        if args[0] == 'start':
            self.admit()
        return docker(*self.base, *args, timeout=timeout)

    def inventory(self, shape=True):
        need(docker('info', '--format', '{{.ID}}').strip() == self.daemon)
        ids = docker('ps', '-aq', '--filter', 'label=com.docker.compose.project=' + self.project).split()
        rows = json.loads(docker('inspect', *ids)) if ids else []
        for row in rows:
            labels = row['Config'].get('Labels') or {}
            role = labels.get('com.docker.compose.service')
            need(role in self.config['services'] and labels.get('io.armoney.assistant-process') == self.nonce)
            need(row['Name'] == '/' + self.project + '-' + role + '-1')
            need(role not in self.ids or self.ids[role] == row['Id'])
            self.ids[role] = row['Id']
        for kind, known in (('volume', self.volumes), ('network', self.networks)):
            names = docker(kind, 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + self.project).split()
            for name in names:
                row = json.loads(docker(kind, 'inspect', name))[0]
                need(row['Labels'].get('io.armoney.assistant-process') == self.nonce)
                expected = {value['name'] for value in self.config[kind + 's'].values()}
                need(row['Name'] in expected)
                identity = row.get('Id', row.get('CreatedAt'))
                need(row['Name'] not in known or known[row['Name']] == identity)
                known[row['Name']] = identity
                if shape:
                    need(row.get('Scope') == 'local')
                    if kind == 'volume':
                        need(row.get('Driver') == 'local' and not row.get('Options'))
                    else:
                        need(row.get('Driver') == 'bridge' and row.get('Internal') is True)
        if shape:
            for row in rows:
                self.shape(row, self.config['services'][row['Config']['Labels']['com.docker.compose.service']])
        return rows

    def shape(self, row, spec):
        hc = row['HostConfig']
        need(row['Image'] == spec['image'] and not hc.get('Privileged') and not hc.get('PortBindings') and not hc.get('PublishAllPorts'))
        need(not any(hc.get(field) for field in ('Devices', 'DeviceRequests', 'VolumesFrom', 'CapAdd', 'PidMode', 'UTSMode', 'UsernsMode')))
        need(hc.get('IpcMode') in ('', 'private', None))
        need(set(row['NetworkSettings']['Networks']) == {self.project + '_bank'})
        need(hc['NetworkMode'] == self.project + '_bank')
        need(row['Config'].get('User', '') == spec.get('user', self.image_defaults(spec)['User']))
        need(hc.get('ReadonlyRootfs', False) == spec.get('read_only', False))
        defaults = self.image_defaults(spec)
        need(row['Config'].get('Entrypoint') == spec.get('entrypoint', defaults.get('Entrypoint')))
        need(row['Config'].get('Cmd') == spec.get('command', defaults.get('Cmd')))
        actual = [mount for mount in row['Mounts'] if mount['Type'] != 'tmpfs']
        wanted = spec.get('volumes', [])
        need(len(actual) == len(wanted) and len({mount['Destination'] for mount in actual}) == len(actual))
        for mount in actual:
            candidates = [value for value in wanted if value['target'] == mount['Destination']]
            need(len(candidates) == 1)
            value = candidates[0]
            need(mount['Type'] == value['type'] and mount['RW'] == (not value.get('read_only', False)))
            if value['type'] == 'bind':
                need(mount['Source'] == value['source'] and Path(value['source']).is_file() and not Path(value['source']).is_symlink())
            else:
                need(mount['Name'] == value['source'] and mount['Name'] in self.volumes)
                volume = json.loads(docker('volume', 'inspect', mount['Name']))[0]
                need(mount['Source'] == volume['Mountpoint'])
        # Only logical volume binds and the exact admitted individual file binds.
        allowed = {value['source'] + ':' + value['target'] + ':' + ('ro' if value.get('read_only') else 'rw') for value in wanted}
        need(all(value in allowed for value in hc.get('Binds') or []))
        need(set(hc.get('Tmpfs') or {}) == ({'/tmp'} if spec.get('tmpfs') else set()))

    def image_defaults(self, spec):
        return json.loads(docker('image', 'inspect', spec['image']))[0]['Config']

    def admit(self):
        rows = self.inventory()
        need(set(self.ids) == set(self.config['services']) and len(rows) == len(self.ids))

    def job(self, name, image_id, args, mounts=(), environment=None, entrypoint=None, timeout=180):
        source(self.revision)
        self.admit()
        full = self.project + '-' + name
        need(not docker('ps', '-aq', '--filter', 'name=^/' + full + '$').strip())
        create = ['create', '--name', full, '--network', self.project + '_bank', '--user', '1000:1000', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true', '--label', 'io.armoney.assistant-process=' + self.nonce, '--tmpfs', '/tmp:uid=1000,gid=1000,mode=1770']
        for origin, target in mounts:
            need(origin.is_file() and not origin.is_symlink())
            create += ['--mount', 'type=bind,source=' + str(origin) + ',target=' + target + ',readonly']
        if environment:
            create += ['--env-file', str(environment)]
        if entrypoint:
            create += ['--entrypoint', entrypoint]
        identity = docker(*create, image_id, *args).strip()
        need(re.fullmatch('[a-f0-9]{64}', identity) is not None)
        self.jobs[identity] = full
        row = json.loads(docker('inspect', identity))[0]
        need(row['Name'] == '/' + full and row['Image'] == image_id and row['Config']['Labels'].get('io.armoney.assistant-process') == self.nonce)
        hc = row['HostConfig']
        need(not hc['Privileged'] and not hc.get('PortBindings') and hc['ReadonlyRootfs'] and hc['NetworkMode'] == self.project + '_bank')
        need(row['Config']['User'] == '1000:1000' and not any(hc.get(k) for k in ('CapAdd', 'Devices', 'DeviceRequests', 'VolumesFrom', 'PidMode', 'UsernsMode', 'UTSMode')))
        need(len([m for m in row['Mounts'] if m['Type'] != 'tmpfs']) == len(mounts))
        for actual in row['Mounts']:
            if actual['Type'] != 'tmpfs':
                need(actual['Type'] == 'bind' and not actual['RW'] and (Path(actual['Source']), actual['Destination']) in mounts)
        need(row['Config']['Cmd'] == list(args))
        expected_entrypoint = [entrypoint] if entrypoint else json.loads(docker('image', 'inspect', image_id))[0]['Config'].get('Entrypoint')
        need(row['Config'].get('Entrypoint') == expected_entrypoint and set(row['NetworkSettings']['Networks']) == {self.project + '_bank'})
        need(set(hc.get('Tmpfs') or {}) == {'/tmp'} and hc.get('IpcMode') in ('', 'private', None))
        self.admit()
        result = docker('start', '-a', identity, timeout=timeout)
        state = json.loads(docker('inspect', identity))[0]['State']
        need(not state['Running'] and state['ExitCode'] == 0)
        docker('rm', identity)
        del self.jobs[identity]
        return result

    def cleanup(self):
        # Ownership-only re-admission permits removal of malformed created shapes.
        self.inventory(shape=False)
        union = set(docker('ps', '-aq', '--filter', 'label=io.armoney.assistant-process=' + self.nonce).split())
        need(union == set(self.ids.values()) | set(self.jobs))
        for identity, name in list(self.jobs.items()):
            row = json.loads(docker('inspect', identity))[0]
            need(row['Name'] == '/' + name and row['Config']['Labels'].get('io.armoney.assistant-process') == self.nonce)
            docker('rm', '-f', identity)
            del self.jobs[identity]
        for identity in self.ids.values():
            docker('rm', '-f', identity)
        for kind, known in (('volume', self.volumes), ('network', self.networks)):
            for name in known:
                docker(kind, 'rm', name)
        need(not docker('ps', '-aq', '--filter', 'label=com.docker.compose.project=' + self.project).strip())
        for kind in ('volume', 'network'):
            need(not docker(kind, 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + self.project).strip())

phase = 'PREFLIGHT'
runtime = None
report = None
output = None
scratch = None
audit = None
interrupted = False
def cancel(signum, frame):
    global interrupted
    interrupted = True
    raise KeyboardInterrupt()

try:
    guard(os.environ)
    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGINT, cancel)
    revision = source()
    daemon = docker('info', '--format', '{{.ID}}').strip()
    need(0 < len(daemon) <= 128)
    pinned = {role: image(pin, digest=re.sub(r':[^/@]+@', '@', pin))['Id'] for role, pin in PINS.items()}
    nonce = uuid.uuid4().hex
    project = 'assistant-qa-' + nonce
    parent = Path('/artifacts/assistant-process-ci')
    need(not Path('/artifacts').is_symlink() and not parent.is_symlink())
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    output = parent / (revision + '-' + nonce + '.json')
    report = {'source_revision': revision, 'result': 'failed', 'phase': phase, 'cleanup_verified': False,
              'normal_publish_fixture_absent': False, 'images': {}, 'checker': None,
              'timed_out': False, 'cancelled': False, 'forced_kill': False, 'funding_or_transfers': False,
              'custody': {'project': project, 'daemon': daemon}}
    output.write_text(json.dumps(report)); output.chmod(0o600)
    scratch = Path(tempfile.mkdtemp(prefix='armoney-assistant-process-', dir='/work'))
    scratch.chmod(0o700)
    need(not scratch.is_relative_to(ROOT))
    phase = 'CANONICAL_SOURCE'
    archive = scratch / 'source.tar'
    report['source_archive_sha256'] = canonical_source(archive, revision, os.environ['ASSISTANT_PROCESS_EXPECTED_ARCHIVE_SHA256'])
    context = scratch / 'source'
    context.mkdir()
    safe_extract(archive, context)
    phase = 'BUILD_JAVA'
    command(['bash', './gradlew', '--no-daemon', '--console=plain', *[':' + role + ':installDist' for role in JAVA]], timeout=3600)
    source(revision)
    phase = 'PACKAGE_JAVA'
    images = {}
    for role in JAVA:
        source(revision)
        dest = scratch / role
        dest.mkdir()
        copy_tree(ROOT / role / 'build/install' / role, dest / 'service')
        shutil.copyfile(ROOT / 'infra/runtime/java-security.properties', dest / 'java-security.properties')
        (dest / '.dockerignore').write_text('**\n!Dockerfile\n!service/\n!service/**\n!java-security.properties\n')
        (dest / 'Dockerfile').write_text('FROM ' + PINS['jre'] + '\nWORKDIR /opt/service\nCOPY --chown=1000:1000 service/ ./\nRUN mv bin/' + role + ' bin/start-service\nCOPY java-security.properties ./\nENV JAVA_TOOL_OPTIONS="-Djava.security.properties=/opt/service/java-security.properties"\nUSER 1000:1000\nENTRYPOINT ["/opt/service/bin/start-service"]\n')
        tag = 'armoney-assistant-process/' + role + ':' + revision + '-' + nonce
        docker('build', '--pull=false', '--network=none', '--label', 'io.armoney.assistant-process.source-revision=' + revision, '--tag', tag, str(dest), timeout=600)
        images[role] = image(tag, revision=revision)['Id']
    phase = 'BUILD_ASSISTANT'
    for role, dockerfile in (('normal-assistant', 'ai-assistant-service/Dockerfile'), ('fixture', 'ai-assistant-service/process-acceptance/Dockerfile')):
        tag = 'armoney-assistant-process/' + role + ':' + revision + '-' + nonce
        docker('build', '--pull=false', '--label', 'io.armoney.assistant-process.source-revision=' + revision,
               '--build-arg', 'CI_SOURCE_REVISION=' + revision, '--build-arg', 'CI_SOURCE_ARCHIVE_SHA256=' + report['source_archive_sha256'],
               '--tag', tag, '--file', str(context / dockerfile), str(context), timeout=1800)
        published = image(tag, revision=revision)
        if role == 'fixture':
            labels = published['Config'].get('Labels') or {}
            need(labels.get('org.armoney.fixture') == 'assistant-rpc-synthetic-provider-only')
            need(labels.get('org.armoney.fixture.source-revision') == revision and labels.get('org.armoney.fixture.source-archive-sha256') == report['source_archive_sha256'])
            report['fixture_source_attestation'] = {'source_revision': labels['org.armoney.fixture.source-revision'], 'source_archive_sha256': labels['org.armoney.fixture.source-archive-sha256'], 'image': published['Id']}
        images[role] = published['Id']
    # Inspect the actual normal publish filesystem, never infer absence from a csproj.
    phase = 'AUDIT_NORMAL_PUBLISH'
    audit_name = project + '-normal-audit'
    audit = docker('create', '--name', audit_name, '--network=none', '--label', 'io.armoney.assistant-process=' + nonce, images['normal-assistant']).strip()
    report['custody']['normal_audit_container'] = audit
    output.write_text(json.dumps(report))
    try:
        row = json.loads(docker('inspect', audit))[0]
        need(row['Name'] == '/' + audit_name and row['Image'] == images['normal-assistant'] and row['Config']['Labels']['io.armoney.assistant-process'] == nonce)
        need(row['HostConfig']['NetworkMode'] == 'none' and not row['HostConfig']['Privileged'] and not row['Mounts'])
        filesystem = scratch / 'normal-publish.tar'
        docker('export', '--output', str(filesystem), audit, timeout=180)
        with tarfile.open(filesystem) as data:
            need(not any('Assistant.ProcessFixture' in item.name for item in data.getmembers()))
            assembly = data.extractfile('app/Assistant.dll')
            need(assembly is not None and b'SyntheticModelText' not in assembly.read())
        report['normal_publish_fixture_absent'] = True
    finally:
        docker('rm', audit)
        audit = None
    report['images'] = images
    output.write_text(json.dumps(report))
    phase = 'GENERATE_TLS'
    tls = scratch / 'tls'
    command(['bash', 'infra/private-rpc/generate-local-credentials.sh', str(tls)], timeout=180)
    # The two runtime principals receive only individual PKCS12 files, never CA keys.
    for role in (*JAVA, 'ai-assistant-service'):
        for name in ('keystore.p12', 'truststore.p12'):
            need((tls / role / name).is_file() and not (tls / role / name).is_symlink())
    env = {'ASSISTANT_PROCESS_NONCE': nonce, 'ASSISTANT_PROCESS_ROOT': str(ROOT), 'ASSISTANT_PROCESS_TLS_DIR': str(tls),
           'ASSISTANT_PROCESS_INTERNAL_KEY': secrets.token_urlsafe(40), 'ASSISTANT_PROCESS_DB_PASSWORD': secrets.token_urlsafe(32),
           'ASSISTANT_PROCESS_OPERATOR_PASSWORD': secrets.token_urlsafe(32), 'ASSISTANT_PROCESS_RUNTIME_PASSWORD': secrets.token_urlsafe(32),
           'GATEWAY_ASSISTANT_KEY': secrets.token_urlsafe(40), 'ASSISTANT_GATEWAY_KEY': secrets.token_urlsafe(40),
           'RPC_TLS_KEYSTORE_PASSWORD': (tls / 'secrets/keystore-password').read_text(),
           'RPC_TLS_TRUSTSTORE_PASSWORD': (tls / 'secrets/truststore-password').read_text(),
           'ASSISTANT_PROCESS_POSTGRES_IMAGE': pinned['postgres'], 'ASSISTANT_PROCESS_PGVECTOR_IMAGE': pinned['pgvector'],
           'ASSISTANT_PROCESS_FIXTURE_IMAGE': images['fixture']}
    for role in JAVA:
        env['ASSISTANT_PROCESS_' + role.upper().replace('-', '_') + '_IMAGE'] = images[role]
    envfile = scratch / 'runtime.env'
    envfile.write_text(''.join(key + '=' + value + '\n' for key, value in env.items())); envfile.chmod(0o600)
    runtime = Runtime(project, nonce, scratch, envfile, images, revision, daemon)
    report['custody']['jobs'] = runtime.jobs
    phase = 'CREATE_RUNTIME'
    runtime.dc('create')
    runtime.admit()
    report['custody'].update(containers=runtime.ids, volumes=runtime.volumes, networks=runtime.networks)
    output.write_text(json.dumps(report))
    runtime.dc('start', *DBS)
    deadline = time.monotonic() + 150
    while True:
        runtime.admit()
        states = [json.loads(docker('inspect', runtime.ids[role]))[0]['State'] for role in DBS]
        if all(state.get('Health', {}).get('Status') == 'healthy' for state in states):
            break
        need(time.monotonic() < deadline)
        time.sleep(2)
    phase = 'INGEST_LEXICAL_POLICY'
    operator_env = scratch / 'operator.env'
    operator_env.write_text('ASSISTANT_INGESTION_DATABASE_URL=Host=assistant-db;Database=assistant;Username=assistant_operator;Password=' + env['ASSISTANT_PROCESS_OPERATOR_PASSWORD'] + ';Timeout=5;Command Timeout=5\nASSISTANT_RETRIEVAL_MODE=lexical\n'); operator_env.chmod(0o600)
    corpus = ROOT / 'ai-assistant-service/policies'
    policy_mounts = tuple((corpus / name, '/policies/' + name) for name in ('demo.json', 'demo.md'))
    for operation in (('operator', 'migrate'), ('operator', 'stage', '/policies/demo.json'), ('operator', 'activate', 'demo-main-112b01d-ft-v1')):
        runtime.job('operator', images['normal-assistant'], ('/app/Assistant.dll', *operation), policy_mounts, operator_env, 'dotnet')
    phase = 'START_APPLICATIONS'
    runtime.dc('start', *JAVA, 'ai-assistant-service')
    # Gateway health does not imply downstream readiness. All real processes must report ready.
    probe = scratch / 'probe.py'
    probe.write_text("import time,urllib.request\nroles=" + repr([*JAVA, 'ai-assistant-service']) + "\nend=time.monotonic()+120\nfor role in roles:\n while True:\n  try:\n   assert urllib.request.urlopen('http://'+role+':8080/health/ready',timeout=3).status==200\n   break\n  except Exception:\n   if time.monotonic()>end:raise SystemExit(1)\n   time.sleep(1)\n")
    runtime.job('readiness', pinned['python'], ('python', '/probe.py'), ((probe, '/probe.py'),), timeout=150)
    phase = 'CHECK_REAL_PROCESSES'
    marker = scratch / 'checker-marker.json'
    marker.write_text(json.dumps({'disposable': True, 'compose_project': project, 'gateway_origin': 'http://app-gateway:8080'})); marker.chmod(0o644)
    check_mounts = ((ROOT / 'ai-assistant-service/process-acceptance/check.py', '/proof/ai-assistant-service/process-acceptance/check.py'),
                    (ROOT / 'scripts/assistant-smoke.py', '/proof/scripts/assistant-smoke.py'),
                    (corpus / 'demo.json', '/proof/ai-assistant-service/policies/demo.json'),
                    (corpus / 'demo.md', '/proof/ai-assistant-service/policies/demo.md'), (marker, '/proof/marker.json'))
    raw = runtime.job('checker', pinned['python'], ('python', '-B', '/proof/ai-assistant-service/process-acceptance/check.py', '--base', 'http://app-gateway:8080', '--disposable-marker', '/proof/marker.json'), check_mounts, timeout=600)
    report['checker'] = checker_result(raw)
    source(revision)
    report['result'] = 'passed'
except (Exception, KeyboardInterrupt) as error:
    if report is not None:
        report['result'] = 'failed'
        report['cancelled'] = interrupted
        report['timed_out'] = isinstance(error, subprocess.TimeoutExpired)
finally:
    if report is not None:
        report['phase'] = phase
        if runtime is not None:
            try:
                runtime.cleanup()
                report['cleanup_verified'] = True
            except (Exception, KeyboardInterrupt):
                report['cleanup_verified'] = False
        else:
            report['cleanup_verified'] = audit is None
        if interrupted or not report['cleanup_verified']:
            report['result'] = 'failed'
        output.write_text(json.dumps(report))
        print('Assistant sanitized process report: ' + str(output), flush=True)
    # Keep external private scratch on failure for root-owned diagnosis; it is
    # removed with this disposable outer workspace, never recursive host cleanup.
need(report is not None and report['result'] == 'passed' and report['cleanup_verified'])
print('PASS: real Java/C# assistant process proof; synthetic model text only; not GitHub CI success')
PY
